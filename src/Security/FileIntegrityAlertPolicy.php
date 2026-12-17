<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use BastionSecurityWP\FileIntegrityBaseline;
use BastionSecurityWP\FileIntegrityDelta;
use BastionSecurityWP\FileIntegrityScanner;
use Closure;
use Throwable;

/**
 * Decision layer of the file change tripwire: compares a fresh capture with the
 * stored baseline, decides which changes were already reported, and sends at
 * most one message per cycle.
 *
 * This is a tripwire, never an integrity guarantee. A change is not proof of a
 * compromise and an unchanged result is not proof that the site is clean.
 *
 * A change is identified by its path and its hash, so a file that changes again
 * after being reported is a new finding. Acknowledging a finding marks it known,
 * which suppresses its alert until the acknowledgement is cleared; the known
 * list is bounded so a mass change cannot grow the stored option without limit.
 * The manifest rolls: check() seeds it when it does not exist, and after every
 * comparison cycle it refreshes the hash slice that was hashed and stores the
 * rotation cursor. The roll is never withheld: an alert attempt whose delivery
 * failed keeps its findings in the stored result as `pending` — bounded, deduped
 * by fingerprint, retried on every subsequent cycle until delivered or
 * acknowledged, cleared on delivery — so a mail outage cannot freeze the whole
 * rotation. Nothing else moves the manifest: an administrator's capture replaces
 * it wholesale.
 *
 * Every changed finding of a cycle carries a signals list: the bounded
 * suspicious-code heuristic over the file's content, or the single
 * `content-unverified` marker when the content could not be read, did not
 * exist or exceeded the heuristic byte bound. A signal is a reason to review
 * the file, never a verdict of compromise, and it never changes the status,
 * the recipients, the retry logic or the fingerprint.
 */
final class FileIntegrityAlertPolicy
{
    public const OPTION_NAME = 'bastion_security_wp_file_integrity_alerts';
    public const RESULT_OPTION_NAME = 'bastion_security_wp_file_integrity_alert_result';

    public const SCHEMA_VERSION = 1;
    public const RESULT_SCHEMA_VERSION = 5;

    /** The closed set of refusal causes a `scan_unavailable` result names. */
    public const CAUSE_SCAN_FAILED = 'scan_failed';
    public const CAUSE_SURFACE_UNREADABLE = 'surface_unreadable';
    public const CAUSE_PATHS_MISSING = 'paths_missing';
    public const CAUSE_SURFACE_ABSENT = 'surface_absent';
    public const CAUSE_SURFACE_UNKNOWN = 'surface_unknown';

    /** @var list<string> */
    private const CAUSE_CODES = [
        self::CAUSE_SCAN_FAILED,
        self::CAUSE_SURFACE_UNREADABLE,
        self::CAUSE_PATHS_MISSING,
        self::CAUSE_SURFACE_ABSENT,
        self::CAUSE_SURFACE_UNKNOWN,
    ];

    public const MAX_RECIPIENTS = 50;
    public const MAX_KNOWN = 200;
    public const MAX_LISTED_FINDINGS = 50;
    public const MAX_PATH_BYTES = 400;
    public const MAX_SIGNALS = 8;

    /** The signal a changed finding carries when its content could not be verified, instead of an empty list that would read as clean. */
    public const SIGNAL_CONTENT_UNVERIFIED = 'content-unverified';

    /**
     * The closed set of signal codes a finding may carry: the heuristic's own
     * codes plus the unverified-content marker.
     *
     * @var list<string>
     */
    private const SIGNAL_CODES = [
        'assert', 'base64_decode', 'content-unverified', 'create_function', 'eval',
        'gzinflate', 'obfuscated_blob', 'preg_replace_e', 'remote_include',
    ];

    /**
     * The action a cycle fires so a site can deliver its findings through a
     * transport `wp_mail` does not reach. It fires once per cycle with findings
     * while alerting is enabled, whether the mail transport accepted the message
     * or not, and it carries the same findings the mail body lists.
     */
    public const FINDINGS_HOOK = 'cerrojo_security_toolkit_file_integrity_findings';

    /** Fingerprint separator between a path and its hash. */
    private const SEPARATOR = '|';

    /** The documented stored-result key order, with the rotation progress keys, the pending retries, the untrackable-path count, the enumerated-path count, the refusal cause and its surfaces. */
    private const RESULT_KEYS = [
        'schema', 'status', 'checked_at', 'baseline_files', 'added', 'removed', 'changed',
        'notified', 'suppressed', 'hashed', 'remaining', 'pass_complete',
        'truncated', 'unreadable', 'skipped', 'findings', 'findings_total',
        'pending', 'untracked', 'enumerated', 'cause', 'cause_surfaces',
    ];

    /** The schema-3 and schema-4 stored-result key order: no refusal cause or cause surfaces yet. */
    private const SCHEMA_FOUR_RESULT_KEYS = [
        'schema', 'status', 'checked_at', 'baseline_files', 'added', 'removed', 'changed',
        'notified', 'suppressed', 'hashed', 'remaining', 'pass_complete',
        'truncated', 'unreadable', 'skipped', 'findings', 'findings_total',
        'pending', 'untracked', 'enumerated',
    ];

    /** The schema-2 stored-result key order (progress keys, no pending, no footprint count, no enumeration count). */
    private const SCHEMA_TWO_RESULT_KEYS = [
        'schema', 'status', 'checked_at', 'baseline_files', 'added', 'removed', 'changed',
        'notified', 'suppressed', 'hashed', 'remaining', 'pass_complete',
        'truncated', 'unreadable', 'skipped', 'findings', 'findings_total',
    ];

    /** The pre-rotation stored-result key order (schema 1, no progress keys). */
    private const LEGACY_RESULT_KEYS = [
        'schema', 'status', 'checked_at', 'baseline_files', 'added', 'removed', 'changed',
        'notified', 'suppressed', 'truncated', 'unreadable', 'skipped', 'findings', 'findings_total',
    ];

    /** @var Closure(): mixed */
    private Closure $readOption;

    /** @var Closure(string, array<mixed>): bool */
    private Closure $writeOption;

    /** @var Closure(?string): array{files: array<mixed>, ...} the scan seam: one rotation cycle, seeded by the stored cursor */
    private Closure $scan;

    /** @var Closure(list<string>, string, string): bool */
    private Closure $mail;

    /** @var Closure(string, array<string, mixed>): void */
    private Closure $dispatch;

    /** @var Closure(): int */
    private Closure $clock;

    /** @var Closure(): string */
    private Closure $siteName;

    /** @var Closure(string, string): void */
    private Closure $notifyWebhooks;

    /** @var Closure(): string */
    private Closure $contentDir;

    /** @var Closure(string): ?string */
    private Closure $readContent;

    /** @var Closure(string): array<mixed> */
    private Closure $heuristic;

    /**
     * @param callable(?string $cursor = null, ?array $surfaces = null): array<string, mixed> $scan one rotation cycle of the scanner; the cursor is the baseline's stored rotation position and the surfaces are the stored watched-surface selection
     * @param callable(string): ?string $readContent reads at most SuspiciousCodeHeuristic::HEURISTIC_BYTES bytes of the resolved absolute path, or null on any failure
     * @param callable(string): array<mixed> $heuristic the suspicious-code scan of one file's content
     */
    public function __construct(
        private readonly FileIntegrityBaseline $baseline,
        ?callable $scan = null,
        ?callable $readOption = null,
        ?callable $writeOption = null,
        ?callable $mail = null,
        ?callable $clock = null,
        ?callable $dispatch = null,
        ?callable $siteName = null,
        ?callable $notifyWebhooks = null,
        ?callable $contentDir = null,
        ?callable $readContent = null,
        ?callable $heuristic = null,
    ) {
        $this->scan = Closure::fromCallable($scan ?? static fn (?string $cursor = null): array => []);
        $this->readOption = Closure::fromCallable($readOption ?? static fn (string $name): mixed => \get_option($name, null));
        $this->writeOption = Closure::fromCallable($writeOption ?? static fn (string $name, array $value): bool => (bool) \update_option($name, $value, false));
        $this->mail = Closure::fromCallable($mail ?? static fn (array $to, string $subject, string $message): bool => (bool) \wp_mail($to, $subject, $message));
        $this->clock = Closure::fromCallable($clock ?? static fn (): int => \time());
        $this->dispatch = Closure::fromCallable($dispatch ?? static function (string $hook, array $payload): void {
            \do_action($hook, $payload);
        });
        $this->siteName = Closure::fromCallable($siteName ?? static fn (): string => (string) \wp_specialchars_decode((string) \get_bloginfo('name'), ENT_QUOTES));
        $this->notifyWebhooks = Closure::fromCallable($notifyWebhooks ?? static function (string $event, string $text): void {});
        $this->contentDir = Closure::fromCallable($contentDir ?? static fn (): string => \defined('WP_CONTENT_DIR') ? (string) \constant('WP_CONTENT_DIR') : '');
        $this->readContent = Closure::fromCallable($readContent ?? static function (string $path): ?string {
            try {
                if (! \is_file($path)) {
                    return null;
                }

                $size = \filesize($path);
                if (! \is_int($size) || $size > SuspiciousCodeHeuristic::HEURISTIC_BYTES) {
                    return null;
                }

                $content = \file_get_contents($path, false, null, 0, SuspiciousCodeHeuristic::HEURISTIC_BYTES);

                return \is_string($content) ? $content : null;
            } catch (Throwable) {
                return null;
            }
        });
        $this->heuristic = Closure::fromCallable($heuristic ?? static fn (string $content): array => (new SuspiciousCodeHeuristic())->scan($content));
    }

    /**
     * The translated reason phrase for a refusal cause code, or '' when the
     * cycle named no cause or the code is unknown. The panel and the CLI render
     * this same label.
     */
    public static function causeLabel(string $cause): string
    {
        return match ($cause) {
            self::CAUSE_SCAN_FAILED => __('the scan failed', 'cerrojo-security-toolkit'),
            self::CAUSE_SURFACE_UNREADABLE => __('a watched surface could not be read', 'cerrojo-security-toolkit'),
            self::CAUSE_PATHS_MISSING => __('the scan returned no path list', 'cerrojo-security-toolkit'),
            self::CAUSE_SURFACE_ABSENT => __('a watched surface is absent while its stored entries remain', 'cerrojo-security-toolkit'),
            self::CAUSE_SURFACE_UNKNOWN => __('the presence of a watched surface could not be confirmed', 'cerrojo-security-toolkit'),
            default => '',
        };
    }

    /**
     * The readable label of a signal code, translated in the plugin text
     * domain. The alert email and the panel render the same labels.
     */
    public static function signalLabel(string $code): string
    {
        return match ($code) {
            'assert' => __('assert()', 'cerrojo-security-toolkit'),
            'base64_decode' => __('base64_decode()', 'cerrojo-security-toolkit'),
            self::SIGNAL_CONTENT_UNVERIFIED => __('content not verified', 'cerrojo-security-toolkit'),
            'create_function' => __('create_function()', 'cerrojo-security-toolkit'),
            'eval' => __('eval()', 'cerrojo-security-toolkit'),
            'gzinflate' => __('gzinflate()', 'cerrojo-security-toolkit'),
            'obfuscated_blob' => __('obfuscated blob', 'cerrojo-security-toolkit'),
            'preg_replace_e' => __('preg_replace /e', 'cerrojo-security-toolkit'),
            'remote_include' => __('remote include', 'cerrojo-security-toolkit'),
            default => $code,
        };
    }

    /**
     * Stored configuration summary for the panel. A malformed option reads as
     * the disabled default instead of as whatever the bytes claim.
     *
     * @return array{enabled: bool, recipients: list<string>, known: int}
     */
    public function state(): array
    {
        $config = $this->readConfiguration();

        return [
            'enabled' => $config['enabled'],
            'recipients' => $config['recipients'],
            'known' => count($config['known']),
        ];
    }

    public function isEnabled(): bool
    {
        return $this->readConfiguration()['enabled'];
    }

    /**
     * The watched-surface selection this policy compares: a subset of
     * FileIntegrityScanner::SURFACES in canonical order. A stored option that is
     * absent, unreadable, or keeps no valid surface reads as the default of
     * every surface, so an unusable value can never silently shrink the watched
     * set. A stored selection that predates the `uploads` surface stays exactly
     * as stored: it keeps watching its own surfaces and is never migrated.
     *
     * @return list<string>
     */
    public function surfaces(): array
    {
        try {
            $stored = ($this->readOption)(FileIntegrityScanner::SURFACES_OPTION_NAME);
        } catch (Throwable) {
            return FileIntegrityScanner::SURFACES;
        }

        return FileIntegrityScanner::normalizeSurfaces($stored) ?? FileIntegrityScanner::SURFACES;
    }

    /**
     * Replace the watched-surface selection. Unknown names are dropped; a save
     * with no remaining valid surface is refused before anything is written,
     * because at least one surface must stay selected. The accepted selection is
     * stored as the canonical ordered subset of SURFACES.
     *
     * @return string surfaces_saved|unchanged|surfaces_required|write_failed
     */
    public function setSurfaces(mixed $raw): string
    {
        $parsed = FileIntegrityScanner::normalizeSurfaces($raw);
        if ($parsed === null) {
            return 'surfaces_required';
        }

        if ($this->surfaces() === $parsed) {
            return 'unchanged';
        }

        try {
            if ((bool) ($this->writeOption)(FileIntegrityScanner::SURFACES_OPTION_NAME, $parsed)) {
                return 'surfaces_saved';
            }

            // update_option() answers false when the stored value is already
            // identical, which is the state this write asked for.
            return $this->surfaces() === $parsed ? 'surfaces_saved' : 'write_failed';
        } catch (Throwable) {
            return 'write_failed';
        }
    }

    /** Whether this exact path and hash pair was already reported or acknowledged. */
    public function isKnown(string $path, string $hash): bool
    {
        return in_array(self::fingerprint($path, $hash), $this->readConfiguration()['known'], true);
    }

    /**
     * Enable or disable alerting and replace the recipient list.
     *
     * The list is comma or newline separated, as the panel and README say. One
     * invalid entry rejects the whole write: quietly enabling alerting with the
     * addresses that happened to parse would leave the administrator believing
     * every address they typed is watched.
     *
     * @return string enabled|disabled|unchanged|invalid_recipients|recipients_required|write_failed
     */
    public function setConfiguration(bool $enabled, string $recipientInput): string
    {
        $config = $this->readConfiguration();
        $parsed = self::parseRecipients($recipientInput);

        if ($parsed['invalid'] > 0) {
            return 'invalid_recipients';
        }

        if ($enabled && $parsed['recipients'] === []) {
            return 'recipients_required';
        }

        $unchanged = $config['enabled'] === $enabled && $config['recipients'] === $parsed['recipients'];
        if ($unchanged) {
            return 'unchanged';
        }

        $next = [
            'schema' => self::SCHEMA_VERSION,
            'enabled' => $enabled,
            'recipients' => $parsed['recipients'],
            'known' => $config['known'],
        ];

        return $this->writeConfiguration($next) ? ($enabled ? 'enabled' : 'disabled') : 'write_failed';
    }

    /**
     * Send one test message to the configured recipients through the tool's own
     * mail seam without touching the stored cycle result, baseline or config.
     *
     * @return string accepted|not_accepted|error|no_recipients
     */
    public function sendTestEmail(): string
    {
        $recipients = $this->state()['recipients'];
        if ($recipients === []) {
            return 'no_recipients';
        }

        $sender = new AlertTestMailSender(mail: $this->mail, clock: $this->clock, siteName: $this->siteName);

        return $sender->send($recipients, __('File change tripwire', 'cerrojo-security-toolkit'));
    }

    /**
     * Mark these path-and-hash findings as known, so they stop alerting. The
     * oldest entries are dropped once the bound is reached.
     *
     * @param array<string, string> $findings path => hash
     * @return string acknowledged|nothing_to_acknowledge|write_failed
     */
    public function acknowledge(array $findings): string
    {
        $additions = [];
        foreach ($findings as $path => $hash) {
            $fingerprint = self::fingerprint((string) $path, (string) $hash);
            if ($fingerprint === null) {
                continue;
            }

            $additions[$fingerprint] = true;
        }

        if ($additions === []) {
            return 'nothing_to_acknowledge';
        }

        $config = $this->readConfiguration();
        $known = self::boundKnown(array_merge($config['known'], array_keys($additions)));

        $next = [
            'schema' => self::SCHEMA_VERSION,
            'enabled' => $config['enabled'],
            'recipients' => $config['recipients'],
            'known' => $known,
        ];

        return $this->writeConfiguration($next) ? 'acknowledged' : 'write_failed';
    }

    /**
     * Forget every acknowledgement, so every current change alerts again.
     *
     * @return string cleared|write_failed
     */
    public function clearAcknowledgements(): string
    {
        $config = $this->readConfiguration();

        $next = [
            'schema' => self::SCHEMA_VERSION,
            'enabled' => $config['enabled'],
            'recipients' => $config['recipients'],
            'known' => [],
        ];

        return $this->writeConfiguration($next) ? 'cleared' : 'write_failed';
    }

    /**
     * One independent cycle: read the stored baseline, scan the next rotation
     * slice of the selected surfaces (starting after the baseline's stored
     * cursor), then either seed the baseline when there is none, or compare the
     * complete enumerated path set against the previous entries of the selected
     * surfaces and report the changes that are not known yet. The merged
     * manifest is stored after the delta is computed, with this cycle's
     * rotation cursor; entries of deselected surfaces are frozen in place.
     *
     * The returned array is exactly what gets stored, so the panel shows the
     * cycle's own outcome instead of a recomputation.
     *
     * @return array<string, mixed>
     */
    public function check(?int $now = null): array
    {
        $at = $now ?? ($this->clock)();
        if (! is_int($at) || $at < 1) {
            $at = 0;
        }

        $surfaces = $this->surfaces();

        // The undelivered findings of the previous cycle are retried on every
        // compared cycle until they are delivered or acknowledged, so a mail
        // outage cannot silence the finding after the manifest rolls under it.
        $pendingPrev = $this->pendingOfLastResult();

        try {
            $previous = $this->baseline->read();
        } catch (Throwable) {
            $previous = null;
        }

        // A manifest that does not verify is not evidence, and it is not absent
        // either: comparing against it would trust a rewritten list, and
        // re-capturing over it would launder that list into a freshly signed
        // manifest. A present option that read() cannot validate is the same
        // event — a manifest that was rewritten, not a site without one — so it
        // is refused too instead of being re-seeded over.
        $trust = is_array($previous) ? ($previous['trust'] ?? 'legacy') : null;
        if ($trust === null && $this->baseline->exists()) {
            $trust = 'unreadable';
        }

        if ($trust === 'legacy' || $trust === 'tampered' || $trust === 'unreadable') {
            $status = $trust === 'legacy' ? 'baseline_unsigned' : 'baseline_tampered';
            $refused = self::withPending(self::emptyResult($status, $at), $pendingPrev);
            $refused['baseline_files'] = is_array($previous['files'] ?? null) ? count($previous['files']) : 0;

            $this->alertUntrustedBaseline($status, $trust);

            return $this->record($refused);
        }

        try {
            $scan = ($this->scan)(is_string($previous['cursor'] ?? null) ? $previous['cursor'] : null, $surfaces);
        } catch (Throwable) {
            $scan = null;
        }

        if (! is_array($scan) || ! is_array($scan['files'] ?? null)) {
            return $this->record(self::refusedResult('scan_unavailable', $at, $pendingPrev, self::CAUSE_SCAN_FAILED));
        }

        // A surface that could not be enumerated makes the capture partial. The
        // empty-or-partial file map must never be compared against a baseline: it
        // would report every known file as removed while claiming full coverage.
        $failedSurfaces = is_array($scan['failed_surfaces'] ?? null) ? $scan['failed_surfaces'] : [];
        if ($failedSurfaces !== []) {
            $partial = self::refusedResult('scan_unavailable', $at, $pendingPrev, self::CAUSE_SURFACE_UNREADABLE, $failedSurfaces);
            $partial['unreadable'] = count($failedSurfaces);

            return $this->record($partial);
        }

        // The complete enumerated path set drives both the coverage of the merge
        // and the path-level delta. A scan without it cannot be compared: the hash
        // slice alone would report every known path outside the slice as removed.
        $enumeratedPaths = is_array($scan['paths'] ?? null) ? self::listOf($scan['paths']) : null;
        if ($enumeratedPaths === null) {
            $refused = self::refusedResult('scan_unavailable', $at, $pendingPrev, self::CAUSE_PATHS_MISSING);
            $refused['unreadable'] = count(self::listOf($scan['unreadable'] ?? []));
            $refused['skipped'] = count(self::listOf($scan['skipped'] ?? []));

            return $this->record($refused);
        }

        // A selected surface the scan explicitly reports absent cannot prove
        // that its previously watched entries are gone: their absence from this
        // enumeration is unverifiable, not a removal, so a cycle holding such
        // entries refuses instead of comparing. An absent surface with no
        // stored entries proves nothing either way and the remaining surfaces
        // still compare, so a site without an uploads directory keeps its
        // tripwire working.
        $presence = is_array($scan['surfaces'] ?? null) ? $scan['surfaces'] : [];
        $absentSurfaces = [];
        foreach ($surfaces as $surface) {
            $state = is_array($presence[$surface] ?? null) ? $presence[$surface] : null;
            if ($state !== null && ($state['exists'] ?? null) === false) {
                $absentSurfaces[$surface] = true;
            }
        }

        // The comparison only sees the previous entries of the selected surfaces;
        // entries of deselected surfaces are frozen in the manifest and are never
        // reported removed while their surface is not watched.
        $previousFiles = [];
        $absentEntries = false;
        $absentEntrySurfaces = [];

        // The storable set is judged on every path this cycle's manifest state
        // involves: the enumeration, the previous entries of the selected
        // surfaces, and the frozen entries. A movement outside its first
        // MAX_PATHS sorted keys cannot be held by the manifest, so it is never
        // reported and never alerted — that is what stops a path beyond the
        // footprint guard from being re-reported added on every cycle (rule A).
        // The manifest this cycle writes is exactly the enumeration plus the frozen
        // entries of the surfaces it does not watch. A path outside that write set
        // can never be stored, so its movements would be noise; a removal is the
        // exception, because a path that left the site is absent from the write set
        // by definition and is precisely what a tripwire must still report.
        $writeSet = [];
        foreach ($enumeratedPaths as $path) {
            $writeSet[$path] = true;
        }

        if (is_array($previous)) {
            foreach ($previous['files'] as $path => $hash) {
                if (! is_string($path) || $path === '') {
                    continue;
                }

                $surface = FileIntegrityBaseline::surfaceOf($path);
                if ($surface !== null && in_array($surface, $surfaces, true)) {
                    if (isset($absentSurfaces[$surface])) {
                        $absentEntries = true;
                        $absentEntrySurfaces[$surface] = true;

                        continue;
                    }

                    $previousFiles[$path] = $hash;
                    continue;
                }

                // Frozen: the capture keeps it, so it counts against the footprint
                // guard, and it is never reported as removed while unwatched.
                $writeSet[$path] = true;
            }
        }

        if ($absentEntries) {
            $refused = self::refusedResult('scan_unavailable', $at, $pendingPrev, self::CAUSE_SURFACE_ABSENT, array_keys($absentEntrySurfaces));
            $refused['unreadable'] = count(self::listOf($scan['unreadable'] ?? []));
            $refused['skipped'] = count(self::listOf($scan['skipped'] ?? []));

            return $this->record($refused);
        }

        // A selected surface the previous manifest never covered is first-watch:
        // its current paths are absorbed with the hash this cycle produced (or
        // null until their turn) instead of appearing together as one burst of
        // additions. A covered surface compares exactly as before, including when
        // its stored entries were removed and later repopulated.
        if (is_array($previous)) {
            $coveredSurfaces = [];
            if (is_array($previous['surfaces'] ?? null)) {
                foreach ($previous['surfaces'] as $surface) {
                    if (is_string($surface)) {
                        $coveredSurfaces[$surface] = true;
                    }
                }
            }

            foreach ($previous['files'] as $path => $hash) {
                if (! is_string($path)) {
                    continue;
                }

                $surface = FileIntegrityBaseline::surfaceOf($path);
                if ($surface !== null) {
                    $coveredSurfaces[$surface] = true;
                }
            }

            $firstWatch = [];
            foreach ($surfaces as $surface) {
                if (! isset($coveredSurfaces[$surface])) {
                    $firstWatch[$surface] = true;
                }
            }

            if ($firstWatch !== []) {
                $scanFiles = is_array($scan['files'] ?? null) ? $scan['files'] : [];
                foreach ($enumeratedPaths as $path) {
                    $surface = FileIntegrityBaseline::surfaceOf($path);
                    if ($surface === null || ! isset($firstWatch[$surface])) {
                        continue;
                    }

                    $hash = $scanFiles[$path] ?? null;
                    $previousFiles[$path] = is_string($hash) ? $hash : null;
                }
            }
        }

        ksort($writeSet, SORT_STRING);
        $storable = array_fill_keys(array_slice(array_keys($writeSet), 0, FileIntegrityBaseline::MAX_PATHS), true);
        $untracked = max(0, count($writeSet) - FileIntegrityBaseline::MAX_PATHS);

        // An empty enumerated set against a stored manifest was refused
        // outright, which also hid a real wipe (rule C). A surface that exists
        // and enumerated nothing proves its watched paths are gone; a surface
        // that is absent, threw, or whose presence is unknown proves nothing,
        // so the refusal stands there.
        if ($enumeratedPaths === [] && count($previousFiles) > 0 && ! self::everySelectedSurfaceExists($scan, $surfaces)) {
            $refused = self::refusedResult('scan_unavailable', $at, $pendingPrev, self::CAUSE_SURFACE_UNKNOWN, self::unprovenSurfaces($scan, $surfaces));
            $refused['unreadable'] = count(self::listOf($scan['unreadable'] ?? []));
            $refused['skipped'] = count(self::listOf($scan['skipped'] ?? []));

            return $this->record($refused);
        }

        // The stored manifest this cycle will write is bounded by the footprint
        // guard over every path it involves, so bounded coverage comes from that
        // judgement, not from the enumeration alone (see the decision on the
        // written map, extended to the previous entries whose removal or change
        // this cycle would have to report).
        $coverage = [
            'truncated' => $untracked > 0,
            'untracked' => $untracked,
            'unreadable' => self::listOf($scan['unreadable'] ?? []),
            'skipped' => self::listOf($scan['skipped'] ?? []),
        ];

        $progress = static function (array $result) use ($scan, $enumeratedPaths, $untracked): array {
            $result['hashed'] = self::intOf($scan['hashed'] ?? null);
            $result['remaining'] = self::intOf($scan['remaining'] ?? null);
            $result['pass_complete'] = ($scan['pass_complete'] ?? null) === true;
            $result['untracked'] = $untracked;
            $result['enumerated'] = count($enumeratedPaths);

            return $result;
        };

        if ($previous === null) {
            // Seeding stores the complete enumeration (null hashes until a path's
            // turn), so the next cycles roll the manifest forward.
            $seeded = $this->baseline->capture((array) $scan['files'], $enumeratedPaths, self::cursorOf($scan), $at > 0 ? $at : null, $surfaces);
            $manifest = $seeded ? $this->baseline->read() : null;

            $result = self::emptyResult($seeded ? 'baseline_created' : 'baseline_unavailable', $at);
            $result['baseline_files'] = is_array($manifest) ? count($manifest['files']) : 0;
            $result = $progress($result);
            $result['untracked'] = is_array($manifest) ? max(0, (int) $manifest['total'] - count($manifest['files'])) : 0;
            $result['truncated'] = is_array($manifest) ? (bool) $manifest['truncated'] : false;
            $result['unreadable'] = count($coverage['unreadable']);
            $result['skipped'] = count($coverage['skipped']);

            return $this->record($result);
        }

        $delta = FileIntegrityDelta::compare($previousFiles, (array) $scan['files'], $enumeratedPaths);
        // A movement whose path the manifest cannot hold is never reported and
        // never alerted: outside the storable set the delta is silent (rule A).
        $delta = self::scopeToStorable($delta, $storable);
        // The heuristic runs on this cycle's new findings only: a changed file
        // carries its signals, an addition and a removal carry an empty list.
        $movements = $this->attachSignals(self::flatten($delta), $surfaces);
        $config = $this->readConfiguration();

        // The findings of this cycle plus the pending retries of the previous
        // one make up the alert attempt. An entry whose fingerprint became known
        // meanwhile is dropped here: it is acknowledged, not delivered.
        $attemptMap = [];
        $suppressed = 0;
        $suppressedKeys = [];
        foreach ($movements as $finding) {
            $key = self::attemptKey($finding);
            $fingerprint = self::fingerprint($finding['path'], $finding['hash']);
            if ($fingerprint !== null && in_array($fingerprint, $config['known'], true)) {
                if (! isset($suppressedKeys[$key])) {
                    ++$suppressed;
                    $suppressedKeys[$key] = true;
                }

                continue;
            }

            $attemptMap[$key] = $finding;
        }

        foreach ($pendingPrev as $finding) {
            $key = self::attemptKey($finding);
            $fingerprint = self::fingerprint($finding['path'], $finding['hash']);
            if ($fingerprint !== null && in_array($fingerprint, $config['known'], true)) {
                if (! isset($suppressedKeys[$key])) {
                    ++$suppressed;
                    $suppressedKeys[$key] = true;
                }

                continue;
            }

            // A finding a retry already carries stays authoritative for its
            // recorded shape; a fresh movement of the same path and hash keeps
            // its own entry. The heuristic does not run again on a retry, so a
            // retried finding carries an empty signals list.
            $attemptMap[$key] ??= [
                'path' => $finding['path'],
                'change' => $finding['change'],
                'hash' => $finding['hash'],
                'signals' => [],
            ];
        }

        $attempt = array_values($attemptMap);

        $status = 'checked';
        $notified = 0;
        $delivered = false;
        $pending = [];

        if ($config['enabled'] && $attempt !== []) {
            if ($config['recipients'] === []) {
                $status = 'no_recipients';
            } else {
                $delivered = $this->send($config['recipients'], $attempt, $delta, $coverage, $at, $surfaces);
                $status = $delivered ? 'checked' : 'mail_failed';
                $notified = $delivered ? count($attempt) : 0;
            }

            // Fired before the acknowledgement bookkeeping, so a subscriber sees
            // the findings even when the mail transport failed and the finding
            // therefore stays pending.
            $this->dispatchFindings($attempt, $delta, $coverage, $surfaces, $at, $delivered, $config['recipients']);

            if ($delivered) {
                // Only a delivered alert becomes known; an undelivered one is
                // kept pending below instead of vanishing.
                $added = [];
                foreach ($attempt as $finding) {
                    $fingerprint = self::fingerprint($finding['path'], $finding['hash']);
                    if ($fingerprint !== null) {
                        $added[] = $fingerprint;
                    }
                }

                $this->writeConfiguration([
                    'schema' => self::SCHEMA_VERSION,
                    'enabled' => $config['enabled'],
                    'recipients' => $config['recipients'],
                    'known' => self::boundKnown(array_merge($config['known'], $added)),
                ]);
            } else {
                // The roll is never withheld (rule B): an undelivered finding is
                // kept pending — bounded and deduped by fingerprint — and retried
                // on the next cycle instead of freezing the rotation for the
                // whole outage.
                $pending = self::boundPending([...$pendingPrev, ...$attempt]);
            }
        }

        // The merged rolling manifest is stored after the delta is computed, so
        // the comparison always sees the state the previous cycle stored. The
        // roll is never withheld: an outage that held it would freeze the cursor
        // and stop hashing content outside the current wedge for the whole
        // outage. The undelivered finding lives in the pending list instead.
        $this->baseline->capture((array) $scan['files'], $enumeratedPaths, self::cursorOf($scan), $at > 0 ? $at : null, $surfaces);

        $result = [
            'schema' => self::RESULT_SCHEMA_VERSION,
            'status' => $status,
            'checked_at' => $at,
            'baseline_files' => count($previous['files']),
            'added' => count($delta['added']),
            'removed' => count($delta['removed']),
            'changed' => count($delta['changed']),
            'notified' => $notified,
            'suppressed' => $suppressed,
            'hashed' => self::intOf($scan['hashed'] ?? null),
            'remaining' => self::intOf($scan['remaining'] ?? null),
            'pass_complete' => ($scan['pass_complete'] ?? null) === true,
            'truncated' => $coverage['truncated'],
            'unreadable' => count($coverage['unreadable']),
            'skipped' => count($coverage['skipped']),
            'findings' => array_slice($movements, 0, self::MAX_LISTED_FINDINGS),
            'findings_total' => count($movements),
            'pending' => $pending,
            'untracked' => $untracked,
            'enumerated' => count($enumeratedPaths),
            'cause' => '',
            'cause_surfaces' => [],
        ];

        return $this->record($result);
    }

    /**
     * The stored outcome of the last cycle, or null when the option is absent
     * or does not validate completely. A result stored before the pending/
     * footprint keys (schema 1 with no progress keys, schema 2 with progress
     * keys only) is upgraded instead of being discarded, so an upgrade does not
     * blank the panel section; a schema-1 or schema-2 result reads with
     * `pending => []`, `untracked => 0` and `enumerated => 0`. A result stored
     * before the signals list (schema 1, 2 or 3, whose findings carried three
     * keys) reads with `signals => []` on every finding, because no heuristic
     * ran when it was stored; pending retries keep their three-key shape. A
     * schema-3 or schema-4 result reads with `cause => ''` and
     * `cause_surfaces => []`, keeping the schema it was stored with.
     *
     * @return array<string, mixed>|null
     */
    public function lastResult(): ?array
    {
        try {
            $stored = ($this->readOption)(self::RESULT_OPTION_NAME);
        } catch (Throwable) {
            return null;
        }

        if (! is_array($stored)) {
            return null;
        }

        $storedKeys = array_keys($stored);
        $appended = ['pending' => [], 'untracked' => 0, 'enumerated' => 0, 'cause' => '', 'cause_surfaces' => []];

        if ($storedKeys === self::RESULT_KEYS) {
            if ($stored['schema'] !== self::RESULT_SCHEMA_VERSION) {
                return null;
            }
        } elseif ($storedKeys === self::SCHEMA_FOUR_RESULT_KEYS) {
            if (! in_array($stored['schema'], [3, 4], true)) {
                return null;
            }

            if ($stored['schema'] === 3) {
                // A schema-3 result predates the signals list on each finding;
                // the upgrade adds an empty list so an upgraded site keeps its
                // stored result instead of blanking the panel section.
                $stored = self::withFindingSignals($stored);
                if ($stored === null) {
                    return null;
                }
            }

            // A schema-3 or schema-4 result predates the refusal cause keys;
            // the upgrade appends them at their documented positions.
            $stored = array_merge($stored, ['cause' => '', 'cause_surfaces' => []]);
        } elseif ($storedKeys === self::SCHEMA_TWO_RESULT_KEYS) {
            if ($stored['schema'] !== 2) {
                return null;
            }

            // A schema-2 result predates the pending, footprint and enumeration
            // keys; the upgrade appends them at their documented positions.
            $stored = self::withFindingSignals(array_merge($stored, $appended));
            if ($stored === null) {
                return null;
            }
        } elseif ($storedKeys === self::LEGACY_RESULT_KEYS) {
            if ($stored['schema'] !== 1) {
                return null;
            }

            // A result stored before rotation carried no progress keys; the
            // upgrade fills them at their documented positions.
            $stored = self::withFindingSignals(array_merge(
                array_slice($stored, 0, 9, true),
                ['hashed' => 0, 'remaining' => 0, 'pass_complete' => false],
                array_slice($stored, 9, null, true),
                $appended,
            ));
            if ($stored === null) {
                return null;
            }
        } else {
            return null;
        }

        if (! self::isStatus($stored['status'])) {
            return null;
        }

        if (
            ! is_string($stored['cause'])
            || ($stored['cause'] !== '' && ! in_array($stored['cause'], self::CAUSE_CODES, true))
            || ! self::isCauseSurfaceList($stored['cause_surfaces'])
        ) {
            return null;
        }

        foreach (['checked_at', 'baseline_files', 'added', 'removed', 'changed', 'notified', 'suppressed', 'hashed', 'remaining', 'unreadable', 'skipped', 'findings_total', 'untracked', 'enumerated'] as $key) {
            if (! is_int($stored[$key]) || $stored[$key] < 0) {
                return null;
            }
        }

        if (! is_bool($stored['truncated']) || ! is_bool($stored['pass_complete']) || ! is_array($stored['findings']) || count($stored['findings']) > self::MAX_LISTED_FINDINGS) {
            return null;
        }

        if (! is_array($stored['pending']) || count($stored['pending']) > self::MAX_LISTED_FINDINGS) {
            return null;
        }

        foreach ($stored['findings'] as $finding) {
            if (! is_array($finding) || array_keys($finding) !== ['path', 'change', 'hash', 'signals']) {
                return null;
            }

            if (! self::isFinding($finding) || ! self::isSignalList($finding['signals'])) {
                return null;
            }
        }

        foreach ($stored['pending'] as $finding) {
            if (! is_array($finding) || array_keys($finding) !== ['path', 'change', 'hash']) {
                return null;
            }

            if (! self::isFinding($finding)) {
                return null;
            }
        }

        return $stored;
    }

    /**
     * Add the empty signals list to the three-key findings of a result stored
     * before the heuristic existed. A result whose findings are not all
     * three-key shapes is not upgraded at all (null), so a malformed shape is
     * refused instead of being upgraded into an accepted one.
     *
     * @param array<string, mixed> $result
     * @return array<string, mixed>|null
     */
    private static function withFindingSignals(array $result): ?array
    {
        if (! is_array($result['findings'] ?? null)) {
            return null;
        }

        $findings = [];
        foreach ($result['findings'] as $finding) {
            if (! is_array($finding) || array_keys($finding) !== ['path', 'change', 'hash']) {
                return null;
            }

            $finding['signals'] = [];
            $findings[] = $finding;
        }

        $result['findings'] = $findings;

        return $result;
    }

    /**
     * The path/change/hash validity of one listed finding, shared by findings
     * and pending retries so a malformed shape is refused on both.
     *
     * @param array<string, mixed> $finding
     */
    private static function isFinding(array $finding): bool
    {
        if (! in_array($finding['change'] ?? null, ['added', 'removed', 'changed'], true)) {
            return false;
        }

        if (! is_string($finding['path'] ?? null) || ! is_string($finding['hash'] ?? null)) {
            return false;
        }

        if (self::fingerprint($finding['path'], $finding['hash']) === null) {
            // A path whose content was never hashed has no fingerprint. It is
            // listed so the count and the list agree. A removal of such a path
            // cannot be fingerprinted for acknowledgement, and it cannot
            // re-alert because the manifest no longer holds it.
            return ($finding['change'] === 'added' || $finding['change'] === 'removed') && $finding['hash'] === '';
        }

        return true;
    }

    /**
     * Whether a signals list is one of the shapes a finding may carry: at most
     * MAX_SIGNALS codes from the closed set, or the single unverified marker on
     * its own. Anything else is refused rather than read as a clean scan.
     */
    private static function isSignalList(mixed $signals): bool
    {
        if (! is_array($signals) || ! array_is_list($signals) || count($signals) > self::MAX_SIGNALS) {
            return false;
        }

        foreach ($signals as $code) {
            if (! is_string($code) || ! in_array($code, self::SIGNAL_CODES, true)) {
                return false;
            }
        }

        if (in_array(self::SIGNAL_CONTENT_UNVERIFIED, $signals, true)) {
            return $signals === [self::SIGNAL_CONTENT_UNVERIFIED];
        }

        return true;
    }

    /**
     * Whether a stored cause_surfaces value is a list of unique known surface
     * names in the canonical order the scanner defines.
     */
    private static function isCauseSurfaceList(mixed $surfaces): bool
    {
        if (! is_array($surfaces) || ! array_is_list($surfaces)) {
            return false;
        }

        $selected = [];
        foreach ($surfaces as $surface) {
            if (! is_string($surface) || ! in_array($surface, FileIntegrityScanner::SURFACES, true) || isset($selected[$surface])) {
                return false;
            }

            $selected[$surface] = true;
        }

        return $surfaces === self::canonicalSurfaces($surfaces);
    }

    /**
     * @param list<string> $recipients
     * @param list<array{path: string, change: string, hash: string, signals: list<string>}> $reported the findings of this cycle plus the pending retries of the previous one
     * @param array{added: array<string, string>, removed: array<string, string>, changed: array<string, array{from: string, to: string}>} $delta
     * @param array{truncated: bool, untracked: int, unreadable: list<string>, skipped: list<string>} $coverage
     */
    private function send(array $recipients, array $reported, array $delta, array $coverage, int $at, array $surfaces): bool
    {
        $count = count($reported);
        $subject = sprintf(
            _n(
                'Cerrojo: %d watched code file changed',
                'Cerrojo: %d watched code files changed',
                $count,
                'cerrojo-security-toolkit',
            ),
            $count,
        );

        $lines = [
            sprintf(
                __('Cerrojo compared the watched code files (%s) with the stored baseline.', 'cerrojo-security-toolkit'),
                implode(', ', $surfaces),
            ),
            '',
            sprintf(__('Added: %d', 'cerrojo-security-toolkit'), count($delta['added'])),
            sprintf(__('Changed: %d', 'cerrojo-security-toolkit'), count($delta['changed'])),
            sprintf(__('Removed: %d', 'cerrojo-security-toolkit'), count($delta['removed'])),
            '',
            sprintf(
                __('Files reported now (showing up to %d of %d):', 'cerrojo-security-toolkit'),
                self::MAX_LISTED_FINDINGS,
                $count,
            ),
        ];

        foreach (array_slice($reported, 0, self::MAX_LISTED_FINDINGS) as $finding) {
            $line = sprintf('- %-8s %s', $finding['change'], $finding['path']);
            $signals = is_array($finding['signals'] ?? null) ? $finding['signals'] : [];
            if ($signals !== []) {
                $labels = [];
                foreach ($signals as $code) {
                    if (is_string($code)) {
                        $labels[] = self::signalLabel($code);
                    }
                }

                if ($labels !== []) {
                    $line .= ' — ' . sprintf(__('signals: %s', 'cerrojo-security-toolkit'), implode(', ', $labels));
                }
            }

            $lines[] = $line;
        }

        if ($count > self::MAX_LISTED_FINDINGS) {
            $lines[] = sprintf(__('... and %d more.', 'cerrojo-security-toolkit'), $count - self::MAX_LISTED_FINDINGS);
        }

        $lines[] = '';
        $lines[] = self::coverageLine($coverage);
        $lines[] = '';
        $lines[] = __('This is a tripwire, not an integrity guarantee: a change is not proof of a compromise, and an unchanged list is not proof that the site is clean. Review the file before restoring or removing anything.', 'cerrojo-security-toolkit');

        $message = implode("\n", $lines);
        try {
            $delivered = (bool) ($this->mail)($recipients, $subject, $message);
        } catch (Throwable) {
            $delivered = false;
        }

        // After the email attempt, delivered or not: a throwing seam must never
        // alter the stored result, the email behavior or the return value.
        try {
            ($this->notifyWebhooks)('file_integrity_tripwire', $message);
        } catch (Throwable) {
            // The webhook hand-off is optional; its failure never changes the tripwire cycle.
        }

        return $delivered;
    }

    /**
     * Tell the configured recipients that the stored baseline cannot be used.
     *
     * Sent once per untrusted state, not once per cycle: the stored result keeps
     * the status, and an unattended refusal must not mail every day. A legacy
     * manifest mails too, because silence here would make a schema downgrade the
     * cheapest way to stop the tripwire: the refusal is visible in the panel and
     * the message asks for the one action that restores the comparison. The send
     * is not recorded in the result, which reports the refused cycle itself.
     */
    private function alertUntrustedBaseline(string $status, string $reason): void
    {
        try {
            $last = $this->lastResult();
            if (is_array($last) && ($last['status'] ?? null) === $status) {
                return;
            }

            $config = $this->readConfiguration();
        } catch (Throwable) {
            return;
        }

        if (! $config['enabled'] || $config['recipients'] === []) {
            return;
        }

        if ($reason === 'legacy') {
            $subject = __('Cerrojo: the stored file-integrity baseline predates signing', 'cerrojo-security-toolkit');
            $message = implode("\n", [
                __('Cerrojo keeps a signed baseline of the watched code files. The stored baseline was written before Cerrojo signed it, so this cycle refused to compare and did not overwrite it.', 'cerrojo-security-toolkit'),
                '',
                __('Capture a new baseline from Cerrojo Security Toolkit > File integrity to restore the comparison. Its hashes are not reused, so expect the next full pass to re-hash every watched file.', 'cerrojo-security-toolkit'),
            ]);
        } else {
            $subject = __('Cerrojo: the stored file-integrity baseline did not verify', 'cerrojo-security-toolkit');
            $message = implode("\n", [
                __('Cerrojo keeps a signed baseline of the watched code files. The stored baseline failed its signature check or could not be read, so this cycle refused to compare and did not overwrite it.', 'cerrojo-security-toolkit'),
                '',
                __('This happens when the site salts in wp-config.php change, and also when the stored baseline was rewritten outside Cerrojo. Open Cerrojo Security Toolkit > File integrity, review what changed, and capture a new baseline to restore the comparison.', 'cerrojo-security-toolkit'),
            ]);
        }

        try {
            ($this->mail)($config['recipients'], $subject, $message);
        } catch (Throwable) {
            // A failed untrusted-baseline alert does not change the refused cycle.
        }

        try {
            ($this->notifyWebhooks)('file_integrity_tripwire', $message);
        } catch (Throwable) {
            // The webhook hand-off is optional; its failure never changes the refused cycle.
        }
    }

    /**
     * Hands the cycle's findings to integrators through a WordPress action, so a
     * site can deliver them where `wp_mail` does not reach (a chat webhook, a log
     * shipper, a monitoring endpoint).
     *
     * A subscriber that throws is not the tripwire failing: the finding was
     * already computed, and the cycle keeps its recorded outcome and its pending
     * retries.
     *
     * @param list<array{path: string, change: string, hash: string, signals: list<string>}> $findings
     * @param array{added: array<string, string>, removed: array<string, string>, changed: array<string, array{from: string, to: string}>} $delta
     * @param array{truncated: bool, untracked: int, unreadable: list<string>, skipped: list<string>} $coverage
     * @param list<string> $recipients
     * @param list<string> $surfaces
     */
    private function dispatchFindings(array $findings, array $delta, array $coverage, array $surfaces, int $at, bool $delivered, array $recipients): void
    {
        try {
            ($this->dispatch)(self::FINDINGS_HOOK, [
                'checked_at' => $at,
                'recipients' => $recipients,
                'delivered' => $delivered,
                'findings' => $findings,
                'delta' => $delta,
                'coverage' => $coverage,
                'surfaces' => $surfaces,
            ]);
        } catch (Throwable) {
            // A subscriber's failure must not cost the cycle its recorded outcome.
        }
    }

    /**
     * @param array{truncated: bool, untracked: int, unreadable: list<string>, skipped: list<string>} $coverage
     */
    private static function coverageLine(array $coverage): string
    {
        if (! $coverage['truncated'] && $coverage['unreadable'] === [] && $coverage['skipped'] === []) {
            return __('Coverage: complete for the watched surfaces.', 'cerrojo-security-toolkit');
        }

        $parts = [];
        if ($coverage['truncated']) {
            $parts[] = sprintf(
                __('the footprint guard leaves %d watched path(s) untracked, so their movements were not compared', 'cerrojo-security-toolkit'),
                $coverage['untracked'],
            );
        }

        if ($coverage['unreadable'] !== []) {
            $parts[] = sprintf(
                __('%d file(s) could not be read and are unverifiable, not unchanged: %s', 'cerrojo-security-toolkit'),
                count($coverage['unreadable']),
                self::listPaths($coverage['unreadable']),
            );
        }

        if ($coverage['skipped'] !== []) {
            $parts[] = sprintf(
                __('%d file(s) were skipped for exceeding the size bound: %s', 'cerrojo-security-toolkit'),
                count($coverage['skipped']),
                self::listPaths($coverage['skipped']),
            );
        }

        return sprintf(__('Coverage: incomplete — %s.', 'cerrojo-security-toolkit'), implode('; ', $parts));
    }

    /** @param list<string> $paths */
    private static function listPaths(array $paths): string
    {
        $shown = array_slice($paths, 0, 5);
        $suffix = count($paths) > 5 ? ' ' . sprintf(__('and %d more', 'cerrojo-security-toolkit'), count($paths) - 5) : '';

        return implode(', ', $shown) . $suffix;
    }

    /**
     * @param array{added: array<string, string>, removed: array<string, string>, changed: array<string, array{from: string, to: string}>} $delta
     * @return list<array{path: string, change: string, hash: string, signals: list<string>}>
     */
    private static function flatten(array $delta): array
    {
        $findings = [];
        foreach (['added', 'changed', 'removed'] as $change) {
            foreach ($delta[$change] as $path => $value) {
                $hash = $change === 'changed' ? $value['to'] : $value;
                $findings[] = ['path' => (string) $path, 'change' => $change, 'hash' => (string) $hash, 'signals' => []];
            }
        }

        return $findings;
    }

    /**
     * Attach the suspicious-code signals to this cycle's new findings: every
     * changed file is scanned over its bounded content (read through the
     * seams), while an addition and a removal have no content to scan.
     *
     * @param list<array{path: string, change: string, hash: string, signals: list<string>}> $findings
     * @param list<string> $surfaces
     * @return list<array{path: string, change: string, hash: string, signals: list<string>}>
     */
    private function attachSignals(array $findings, array $surfaces): array
    {
        foreach ($findings as $index => $finding) {
            if ($finding['change'] !== 'changed') {
                continue;
            }

            $findings[$index]['signals'] = $this->signalsFor($finding['path'], $surfaces);
        }

        return $findings;
    }

    /**
     * The signals of one changed file: the heuristic over its bounded content,
     * or the single unverified marker when the content could not be read, did
     * not exist, exceeded the heuristic byte bound, or the scan failed. A file
     * that could not be verified is never reported as a clean scan, and no
     * failure here ever aborts the cycle.
     *
     * @param list<string> $surfaces
     * @return list<string>
     */
    private function signalsFor(string $path, array $surfaces): array
    {
        $unverified = [self::SIGNAL_CONTENT_UNVERIFIED];

        $absolute = $this->resolveContentPath($path, $surfaces);
        if ($absolute === null) {
            return $unverified;
        }

        try {
            $content = ($this->readContent)($absolute);
        } catch (Throwable) {
            return $unverified;
        }

        if (! is_string($content) || strlen($content) > SuspiciousCodeHeuristic::HEURISTIC_BYTES) {
            return $unverified;
        }

        try {
            $signals = ($this->heuristic)($content);
        } catch (Throwable) {
            return $unverified;
        }

        if (! is_array($signals)) {
            return $unverified;
        }

        $normalized = self::normalizeSignals($signals);
        if ($normalized === [] && $signals !== []) {
            // A scan that returned something other than known codes verified nothing.
            return $unverified;
        }

        return $normalized;
    }

    /**
     * The absolute path of a changed watched file whose content the heuristic
     * may read, or null when no file may be read: the path must name a file
     * under one of the selected surfaces, carry no traversal and no empty
     * segment, and stay inside the content directory.
     *
     * @param list<string> $surfaces
     */
    public function resolveContentPath(string $path, array $surfaces): ?string
    {
        if (! self::isSafePath($path)) {
            return null;
        }

        $surface = FileIntegrityBaseline::surfaceOf($path);
        if ($surface === null || ! in_array($surface, $surfaces, true)) {
            return null;
        }

        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.' || $segment === '..') {
                return null;
            }
        }

        try {
            $root = rtrim((string) ($this->contentDir)(), "/\\");
        } catch (Throwable) {
            return null;
        }

        if ($root === '') {
            return null;
        }

        return $root . '/' . $path;
    }

    /**
     * Keep only codes from the closed set, unique, sorted and bounded, so a
     * seam returning anything else can never store a shape the panel and the
     * read validation do not know.
     *
     * @param array<mixed> $signals
     * @return list<string>
     */
    private static function normalizeSignals(array $signals): array
    {
        $kept = [];
        foreach ($signals as $code) {
            if (is_string($code) && $code !== self::SIGNAL_CONTENT_UNVERIFIED && in_array($code, self::SIGNAL_CODES, true)) {
                $kept[$code] = true;
            }
        }

        $codes = array_keys($kept);
        sort($codes, SORT_STRING);

        return array_slice($codes, 0, self::MAX_SIGNALS);
    }

    /** @return array<string, mixed> */
    private static function emptyResult(string $status, int $at): array
    {
        return [
            'schema' => self::RESULT_SCHEMA_VERSION,
            'status' => $status,
            'checked_at' => $at,
            'baseline_files' => 0,
            'added' => 0,
            'removed' => 0,
            'changed' => 0,
            'notified' => 0,
            'suppressed' => 0,
            'hashed' => 0,
            'remaining' => 0,
            'pass_complete' => false,
            'truncated' => false,
            'unreadable' => 0,
            'skipped' => 0,
            'findings' => [],
            'findings_total' => 0,
            'pending' => [],
            'untracked' => 0,
            'enumerated' => 0,
            'cause' => '',
            'cause_surfaces' => [],
        ];
    }

    /** Keep the pending retries of the previous cycle on a refused result: the refusal compares nothing and stores no manifest, so the retry chain stays open. */
    private static function withPending(array $result, array $pending): array
    {
        $result['pending'] = $pending;

        return $result;
    }

    /**
     * The stored shape of a refused cycle, with the cause code and the known
     * surfaces involved kept in canonical order.
     *
     * @param list<array{path: string, change: string, hash: string}> $pending
     * @param array<mixed> $surfaces
     * @return array<string, mixed>
     */
    private static function refusedResult(string $status, int $at, array $pending, string $cause, array $surfaces = []): array
    {
        $result = self::withPending(self::emptyResult($status, $at), $pending);
        $result['cause'] = $cause;
        $result['cause_surfaces'] = self::canonicalSurfaces($surfaces);

        return $result;
    }

    /**
     * Keep only known surface names from a raw list, unique and in canonical
     * SURFACES order, so a seam returning anything else can never store a
     * surface list the read validation does not know.
     *
     * @param array<mixed> $surfaces
     * @return list<string>
     */
    private static function canonicalSurfaces(array $surfaces): array
    {
        $selected = [];
        foreach ($surfaces as $surface) {
            if (is_string($surface) && in_array($surface, FileIntegrityScanner::SURFACES, true)) {
                $selected[$surface] = true;
            }
        }

        return array_values(array_filter(
            FileIntegrityScanner::SURFACES,
            static fn (string $surface): bool => isset($selected[$surface]),
        ));
    }

    /**
     * The selected surfaces whose presence this scan did not prove: a missing
     * surface state or one that does not report `exists => true`.
     *
     * @param array<string, mixed> $scan
     * @param list<string> $surfaces
     * @return list<string>
     */
    private static function unprovenSurfaces(array $scan, array $surfaces): array
    {
        $progress = is_array($scan['surfaces'] ?? null) ? $scan['surfaces'] : [];
        $unproven = [];
        foreach ($surfaces as $surface) {
            $state = is_array($progress[$surface] ?? null) ? $progress[$surface] : null;
            if ($state === null || ($state['exists'] ?? null) !== true) {
                $unproven[] = $surface;
            }
        }

        return $unproven;
    }

    /**
     * The pending findings of the last stored cycle, or an empty list when the
     * stored result does not validate or predates the pending key (a schema-1
     * or schema-2 result reads with `pending => []`). Each entry is re-validated
     * here so a retried attempt never carries an unusable shape into the alert.
     *
     * @return list<array{path: string, change: string, hash: string}>
     */
    private function pendingOfLastResult(): array
    {
        try {
            $previous = $this->lastResult();
        } catch (Throwable) {
            return [];
        }

        if ($previous === null || ! is_array($previous['pending'] ?? null)) {
            return [];
        }

        $pending = [];
        foreach ($previous['pending'] as $finding) {
            if (
                is_array($finding)
                && in_array($finding['change'] ?? null, ['added', 'removed', 'changed'], true)
                && is_string($finding['path'] ?? null)
                && is_string($finding['hash'] ?? null)
            ) {
                $pending[] = ['path' => $finding['path'], 'change' => $finding['change'], 'hash' => $finding['hash']];
            }
        }

        return $pending;
    }

    /**
     * Whether every selected surface is reported as present by this scan. An
     * absent surface proves nothing about the watched paths under it, and a
     * scan that says nothing about presence proves nothing at all, so a wipe
     * requires every selected surface to exist.
     *
     * @param array<string, mixed> $scan
     * @param list<string> $surfaces
     */
    private static function everySelectedSurfaceExists(array $scan, array $surfaces): bool
    {
        $progress = is_array($scan['surfaces'] ?? null) ? $scan['surfaces'] : [];
        foreach ($surfaces as $surface) {
            $state = is_array($progress[$surface] ?? null) ? $progress[$surface] : null;
            if ($state === null || ($state['exists'] ?? null) !== true) {
                return false;
            }
        }

        return true;
    }

    /**
     * Scope a computed delta to the storable set: a movement naming a path the
     * manifest cannot hold is dropped, so a path beyond the footprint guard is
     * never re-reported added on every cycle (rule A). Order inside each
     * category is preserved.
     *
     * @param array{added: array<string, string>, removed: array<string, string>, changed: array<string, array{from: string, to: string}>} $delta
     * @param array<string, true> $storable
     * @return array{added: array<string, string>, removed: array<string, string>, changed: array<string, array{from: string, to: string}>}
     */
    private static function scopeToStorable(array $delta, array $storable): array
    {
        // A movement whose path the written manifest cannot hold is never reported
        // and never alerted. Removals are the exception: a path that left the site
        // is absent from that manifest by definition, and its removal is the
        // evidence the manifest would otherwise lose.
        foreach (['added', 'changed'] as $category) {
            $entries = is_array($delta[$category] ?? null) ? $delta[$category] : [];
            $kept = [];
            foreach ($entries as $path => $value) {
                if (is_string($path) && isset($storable[$path])) {
                    $kept[$path] = $value;
                }
            }

            $delta[$category] = $kept;
        }

        return $delta;
    }

    /**
     * A retry key for an alert attempt: the fingerprint of a finding whose
     * content hash is known, or the finding's own shape when it has none — a
     * movement reported without a hash cannot be fingerprinted, but it must
     * still not duplicate itself across cycles.
     *
     * @param array{path: string, change: string, hash: string} $finding
     */
    private static function attemptKey(array $finding): string
    {
        // The change kind is part of the identity: a removal left undelivered and
        // a later addition of the same path and content are two different events,
        // and collapsing them would swallow the removal that never went out.
        return $finding['path'] . self::SEPARATOR . $finding['change'] . self::SEPARATOR . $finding['hash'];
    }

    /**
     * Bound the pending list: unique by retry key, keeping the most recent
     * MAX_LISTED_FINDINGS findings and dropping the oldest first, mirroring
     * the known list's bound. Pending entries keep the three-key shape
     * (path, change, hash) so pending retries stay compatible across schemas.
     *
     * @param list<array{path: string, change: string, hash: string}> $findings
     * @return list<array{path: string, change: string, hash: string}>
     */
    private static function boundPending(array $findings): array
    {
        $unique = [];
        foreach ($findings as $finding) {
            $unique[self::attemptKey($finding)] = [
                'path' => $finding['path'],
                'change' => $finding['change'],
                'hash' => $finding['hash'],
            ];
        }

        $list = array_values($unique);

        return array_slice($list, max(0, count($list) - self::MAX_LISTED_FINDINGS));
    }

    /**
     * @param array<string, mixed> $result
     * @return array<string, mixed>
     */
    private function record(array $result): array
    {
        try {
            ($this->writeOption)(self::RESULT_OPTION_NAME, $result);
        } catch (Throwable) {
            // A failed record never turns a completed cycle into an exception.
        }

        return $result;
    }

    /**
     * @return array{enabled: bool, recipients: list<string>, known: list<string>}
     */
    private function readConfiguration(): array
    {
        $empty = ['enabled' => false, 'recipients' => [], 'known' => []];

        try {
            $stored = ($this->readOption)(self::OPTION_NAME);
        } catch (Throwable) {
            return $empty;
        }

        if (! is_array($stored) || array_keys($stored) !== ['schema', 'enabled', 'recipients', 'known']) {
            return $empty;
        }

        if ($stored['schema'] !== self::SCHEMA_VERSION || ! is_bool($stored['enabled'])) {
            return $empty;
        }

        $recipients = [];
        if (is_array($stored['recipients']) && count($stored['recipients']) <= self::MAX_RECIPIENTS) {
            foreach ($stored['recipients'] as $recipient) {
                if (! is_string($recipient) || filter_var($recipient, FILTER_VALIDATE_EMAIL) === false) {
                    return $empty;
                }

                $recipients[] = $recipient;
            }
        } else {
            return $empty;
        }

        $known = [];
        if (is_array($stored['known']) && count($stored['known']) <= self::MAX_KNOWN) {
            foreach ($stored['known'] as $fingerprint) {
                if (! is_string($fingerprint) || ! self::isFingerprint($fingerprint)) {
                    return $empty;
                }

                $known[] = $fingerprint;
            }
        } else {
            return $empty;
        }

        return ['enabled' => $stored['enabled'], 'recipients' => $recipients, 'known' => $known];
    }

    /** @param array<string, mixed> $config */
    private function writeConfiguration(array $config): bool
    {
        try {
            if ((bool) ($this->writeOption)(self::OPTION_NAME, $config)) {
                return true;
            }

            // update_option() answers false when the stored value is already
            // identical, which is the state this write asked for. Confirm what is
            // stored instead of reporting a failure that never happened.
            return $this->readConfiguration() === [
                'enabled' => $config['enabled'],
                'recipients' => $config['recipients'],
                'known' => $config['known'],
            ];
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * @return array{recipients: list<string>, invalid: int}
     */
    private static function parseRecipients(string $input): array
    {
        $recipients = [];
        $invalid = 0;

        $candidates = preg_split('/[\r\n,]+/', $input);
        foreach (is_array($candidates) ? $candidates : [] as $candidate) {
            $candidate = trim($candidate);
            if ($candidate === '') {
                continue;
            }

            if (filter_var($candidate, FILTER_VALIDATE_EMAIL) === false) {
                ++$invalid;
                continue;
            }

            if (count($recipients) >= self::MAX_RECIPIENTS) {
                ++$invalid;
                continue;
            }

            if (! in_array($candidate, $recipients, true)) {
                $recipients[] = $candidate;
            }
        }

        return ['recipients' => $recipients, 'invalid' => $invalid];
    }

    /**
     * Keep the most recent MAX_KNOWN entries, dropping the oldest first.
     *
     * @param list<string> $known
     * @return list<string>
     */
    private static function boundKnown(array $known): array
    {
        $unique = array_values(array_unique($known));

        return array_slice($unique, max(0, count($unique) - self::MAX_KNOWN));
    }

    private static function fingerprint(string $path, string $hash): ?string
    {
        if (! self::isSafePath($path) || preg_match('/^[0-9a-f]{64}$/D', $hash) !== 1) {
            return null;
        }

        return $path . self::SEPARATOR . $hash;
    }

    private static function isFingerprint(mixed $fingerprint): bool
    {
        if (! is_string($fingerprint)) {
            return false;
        }

        $position = strrpos($fingerprint, self::SEPARATOR);
        if ($position === false) {
            return false;
        }

        return self::fingerprint(substr($fingerprint, 0, $position), substr($fingerprint, $position + 1)) !== null;
    }

    private static function isSafePath(mixed $path): bool
    {
        return is_string($path)
            && $path !== ''
            && strlen($path) <= self::MAX_PATH_BYTES
            && ! str_starts_with($path, '/')
            && ! str_contains($path, '\\')
            && ! str_contains($path, '..');
    }

    private static function isStatus(mixed $status): bool
    {
        return is_string($status) && in_array($status, [
            'baseline_created',
            'baseline_unavailable',
            'baseline_unsigned',
            'baseline_tampered',
            'scan_unavailable',
            'checked',
            'mail_failed',
            'no_recipients',
        ], true);
    }

    private static function countOf(mixed $list): int
    {
        return is_array($list) ? count($list) : 0;
    }

    /** A rotation progress count from the scan; anything else reads as zero. */
    private static function intOf(mixed $value): int
    {
        return is_int($value) && $value >= 0 ? $value : 0;
    }

    /** The rotation cursor the scan produced, or null when none was visited. */
    private static function cursorOf(array $scan): ?string
    {
        return is_string($scan['next_cursor'] ?? null) ? $scan['next_cursor'] : null;
    }

    /** @return list<string> */
    private static function listOf(mixed $list): array
    {
        if (! is_array($list)) {
            return [];
        }

        $out = [];
        foreach ($list as $value) {
            if (is_string($value)) {
                $out[] = $value;
            }
        }

        return $out;
    }
}
