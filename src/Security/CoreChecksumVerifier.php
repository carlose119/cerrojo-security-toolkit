<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use Closure;
use Throwable;

/**
 * Stateless WordPress core checksum verification against the official
 * WordPress.org checksum manifest for the exact core version and the installed
 * core package's locale.
 *
 * The manifest locale comes from the installed core package: the global
 * `$wp_local_package` when it is a non-empty string, otherwise `en_US`. The
 * site or interface locale (`get_locale()`) never selects the manifest. When
 * the installed package locale is not `en_US` and WordPress.org answers
 * `checksums: false` for it, the same run requests the `en_US` manifest once;
 * only `checksums: false` triggers that fallback, so a transport failure,
 * non-200 status or invalid body keeps its status and makes no second request.
 * On that fallback `wp-includes/version.php` is not compared and is reported as
 * skipped (not verified), never as a match or a change, because its hash
 * carries the package's `$wp_local_package`.
 *
 * One single-slice run (`run()`) is one bounded slice: it starts at the stored
 * index cursor, visits at most 150 manifest entries and hashes at most 8 MiB,
 * and stops at the slice boundary so the next run continues exactly where this
 * one stopped. A time-budgeted run (`runBudgeted()`) holds one lock and one
 * manifest download for several consecutive slices, checking the budget
 * between slices and persisting the state after every slice, and stops when
 * the current pass completes instead of crossing into a new one.
 * The only stored state is the pass cursor and its accumulated findings, one
 * option validated fail-closed on every read; a malformed stored value reads
 * as absent, and the stored `locale` is the locale of the manifest actually
 * used so an older state restarts the pass on the next successful run.
 *
 * This is a comparison, not a guarantee and not a repair: it never writes,
 * moves, deletes, quarantines or restores a core file, and it never caches the
 * manifest. Entries under `wp-content/` are not compared, counted in the
 * total or reported, though every manifest entry is still validated first: one
 * unsafe path or bad hash refuses the whole manifest, and a manifest with
 * nothing left to compare is `manifest_invalid`. A file that is missing,
 * unreadable (md5 or size probe fails) or above the per-file bound is reported
 * as what it is and is never treated as a match. Only files listed in the
 * manifest are compared: a file the manifest does not name is never reported,
 * and a matching manifest file is not proof that the site is clean.
 *
 * The manifest itself is fetched on every run and validated fail-closed: an
 * unreachable endpoint or a non-200 status is `manifest_unavailable`, and a
 * body that is not a JSON object with a non-empty checksum map of safe relative
 * paths mapped to lowercase md5 hashes is `manifest_invalid`. Neither status
 * compares a single local file, and both keep the stored cursor and the
 * accumulated findings of the pass untouched. `manifest_not_served` remains
 * only when no usable manifest is published for the version: the `en_US`
 * fallback also answers `checksums: false`.
 *
 * An option-based lock (`bastion_security_wp_core_integrity_lock`) keeps two
 * runs from overlapping: a run that finds the lock held returns STATUS_BUSY
 * without fetching a manifest, probing a file or writing the state option,
 * and the lock is released only by the run that took it — the release deletes
 * the option only while it still holds that run's own ownership token. A run
 * that cannot take the lock re-reads it: a non-empty value is another run's
 * lock (STATUS_BUSY), an empty one means the run could not be recorded
 * (STATUS_NOT_RECORDED). No run outcome but the stored state is ever written.
 */
final class CoreChecksumVerifier
{
    /** The one stored option: the pass cursor plus the findings accumulated in this pass. */
    public const STATE_OPTION_NAME = 'bastion_security_wp_core_integrity_state';
    public const SCHEMA_VERSION = 1;
    public const MANIFEST_ENDPOINT = 'https://api.wordpress.org/core/checksums/1.0/';
    /** A run visits at most this many manifest entries; the remainder waits for the next run. */
    public const MAX_FILES_PER_RUN = 150;
    /** A run hashes at most this many bytes; the entry that would overflow it stays unvisited. */
    public const MAX_BYTES_PER_RUN = 8388608;
    /** A file larger than this is skipped as unverifiable, never compared. */
    public const MAX_FILE_BYTES = 8388608;
    /** Each stored list is bounded; the category total keeps the real count. */
    public const MAX_LIST_ENTRIES = 50;
    /** The option-based lock that keeps two verification runs from overlapping. */
    /** Seconds after which a stranded lock is treated as stale and replaced by a new run. */
    public const LOCK_STALE_SECONDS = 600;
    public const LOCK_OPTION = 'bastion_security_wp_core_integrity_lock';

    public const STATUS_CHECKED = 'checked';
    public const STATUS_MANIFEST_UNAVAILABLE = 'manifest_unavailable';
    public const STATUS_MANIFEST_INVALID = 'manifest_invalid';
    /** WordPress.org answered but publishes no checksum manifest for this core version, even in en_US (`checksums: false`). */
    public const STATUS_MANIFEST_NOT_SERVED = 'manifest_not_served';
    /** Returned when another run holds the lock; never stored. */
    public const STATUS_BUSY = 'busy';
    /** Returned when the lock could not be taken while the lock option reads back empty; never stored. */
    public const STATUS_NOT_RECORDED = 'not_recorded';

    /** The stored key order of the state; any other shape is not this schema. */
    private const STATE_KEYS = [
        'schema',
        'core_version',
        'locale',
        'cursor',
        'total',
        'hashed_this_run',
        'pass_complete',
        'changed',
        'missing',
        'unreadable',
        'skipped',
        'last_run_at',
        'status',
    ];
    private const RECORD_KEYS = ['total', 'items'];
    private const CHANGED_ITEM_KEYS = ['path', 'expected', 'actual'];
    private const STATUSES = [self::STATUS_CHECKED, self::STATUS_MANIFEST_UNAVAILABLE, self::STATUS_MANIFEST_INVALID, self::STATUS_MANIFEST_NOT_SERVED];
    /** The installed core package locale when it declares none, and the fallback manifest locale. */
    private const DEFAULT_LOCALE = 'en_US';
    private const HTTP_TIMEOUT = 15;
    private const USER_AGENT_NAME = 'Cerrojo Security Toolkit';

    private Closure $http;
    private Closure $version;
    private Closure $locale;
    private Closure $root;
    private Closure $exists;
    private Closure $sizeOf;
    private Closure $md5;
    private Closure $clock;
    private Closure $readOption;
    private Closure $writeOption;
    private Closure $pluginVersion;
    private Closure $lockAcquire;
    private Closure $lockRead;
    private Closure $lockRelease;

    public function __construct(
        ?callable $http = null,
        ?callable $version = null,
        ?callable $locale = null,
        ?callable $root = null,
        ?callable $exists = null,
        ?callable $sizeOf = null,
        ?callable $md5 = null,
        ?callable $clock = null,
        ?callable $readOption = null,
        ?callable $writeOption = null,
        ?callable $pluginVersion = null,
        ?callable $lockAcquire = null,
        ?callable $lockRead = null,
        ?callable $lockRelease = null,
    ) {
        $this->http = Closure::fromCallable($http ?? static fn (string $url, array $args): mixed => \function_exists('wp_remote_get') ? \wp_remote_get($url, $args) : null);
        $this->version = Closure::fromCallable($version ?? static fn (): string => \function_exists('get_bloginfo') ? (string) \get_bloginfo('version') : '');
        $this->locale = Closure::fromCallable($locale ?? static function (): string {
            $package = $GLOBALS['wp_local_package'] ?? null;

            return is_string($package) && $package !== '' ? $package : self::DEFAULT_LOCALE;
        });
        $this->root = Closure::fromCallable($root ?? static fn (): string => \defined('ABSPATH') ? (string) \constant('ABSPATH') : '');
        $this->exists = Closure::fromCallable($exists ?? static fn (string $path): bool => \file_exists($path));
        $this->sizeOf = Closure::fromCallable($sizeOf ?? static fn (string $path): int|false => \filesize($path));
        $this->md5 = Closure::fromCallable($md5 ?? static fn (string $path): string|false => \md5_file($path));
        $this->clock = Closure::fromCallable($clock ?? static fn (): int => \time());
        $this->readOption = Closure::fromCallable($readOption ?? static fn (): mixed => \get_option(self::STATE_OPTION_NAME, null));
        $this->writeOption = Closure::fromCallable($writeOption ?? static fn (array $value): bool => \update_option(self::STATE_OPTION_NAME, $value));
        $this->pluginVersion = Closure::fromCallable($pluginVersion ?? static function (): string {
            if (! \function_exists('get_file_data')) {
                return '';
            }

            $data = \get_file_data(\dirname(__DIR__, 2) . '/cerrojo-security-toolkit.php', ['Version' => 'Version']);

            return is_array($data) && is_string($data['Version'] ?? null) ? $data['Version'] : '';
        });
        // Without the option API (no WordPress runtime) there is no shared
        // lock to take: the run proceeds without one instead of locking out.
        $this->lockAcquire = Closure::fromCallable($lockAcquire ?? static fn (string $name, string $token): bool => \function_exists('add_option') ? (bool) \add_option($name, $token, '', false) : true);
        $this->lockRead = Closure::fromCallable($lockRead ?? static fn (string $name): mixed => \function_exists('get_option') ? \get_option($name) : false);
        $this->lockRelease = Closure::fromCallable($lockRelease ?? static fn (string $name, string $token): bool => \function_exists('get_option') && \function_exists('delete_option') && \get_option($name) === $token ? (bool) \delete_option($name) : false);
    }

    /**
     * The stored state when its shape validates completely, or null when it is
     * absent or malformed. A read never writes and never throws: a malformed or
     * unusable stored value reads as absent (fail closed), so the next run
     * starts a fresh pass instead of trusting a half-written record.
     *
     * @return array{schema: int, core_version: string, locale: string, cursor: int, total: int, hashed_this_run: int, pass_complete: bool, changed: array{total: int, items: list<array{path: string, expected: string, actual: string}>}, missing: array{total: int, items: list<string>}, unreadable: array{total: int, items: list<string>}, skipped: array{total: int, items: list<string>}, last_run_at: int, status: string}|null
     */
    public function read(): ?array
    {
        try {
            return self::validate(($this->readOption)());
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * One bounded verification run over the official manifest, guarded by the
     * option-based lock with ownership. A run that finds the lock held (or
     * cannot confirm a failed acquisition against an empty lock) returns
     * STATUS_BUSY or STATUS_NOT_RECORDED without fetching, probing or writing
     * anything; an acquired lock is always released when the run ends, and the
     * release only deletes the option while it still holds this run's token.
     *
     * @return array{schema?: int, status: string}
     */
    public function run(): array
    {
        return $this->withLock(fn (): array => $this->runLocked());
    }

    /**
     * A time-budgeted run: one lock and one manifest download serve several
     * consecutive bounded slices. The budget is checked between slices, the
     * state is persisted after every slice so an interrupted run loses at most
     * one slice, and the run stops when the current pass completes instead of
     * crossing into a new pass.
     *
     * @return array<string, mixed>
     */
    public function runBudgeted(int $budgetSeconds): array
    {
        return $this->withLock(fn (): array => $this->runBudgetedLocked($budgetSeconds));
    }

    /**
     * Run the work under the existing option lock with ownership, releasing it
     * after whatever outcome and never releasing a foreign token.
     *
     * @param callable(): array<string, mixed> $work
     * @return array<string, mixed>
     */
    private function withLock(callable $work): array
    {
        $held = $this->lockHeld();
        if (is_string($held) && $held !== '') {
            return ['status' => self::STATUS_BUSY];
        }

        $token = $this->newToken();
        if ($token === null || ! $this->acquireLock($token)) {
            return $this->busyOrNotRecorded();
        }

        try {
            return $work();
        } finally {
            $this->releaseLock($token);
        }
    }

    /**
     * The lock value when it is live, or null when it is absent, empty, or has
     * gone stale. A lock acquired longer than LOCK_STALE_SECONDS ago belongs to
     * a run that can no longer release it (a fatal error, a timeout kill or a
     * process kill never reach the finally block), so it is treated as stale:
     * the new run deletes it before taking a fresh token, which restores the
     * baseline behavior where a crashed run's transient expired on its own.
     */
    private function lockHeld(): ?string
    {
        try {
            $held = ($this->lockRead)(self::LOCK_OPTION);
        } catch (Throwable) {
            return null;
        }

        if (! is_string($held) || $held === '') {
            return null;
        }

        try {
            $age = ($this->clock)() - self::lockAcquiredAt($held);
        } catch (Throwable) {
            $age = 0;
        }

        if (is_int($age) && $age > self::LOCK_STALE_SECONDS) {
            try {
                ($this->lockRelease)(self::LOCK_OPTION, $held);
            } catch (Throwable) {
            }

            return null;
        }

        return $held;
    }

    /** Seconds since the epoch when this lock token was taken. */
    private static function lockAcquiredAt(string $token): int
    {
        $dash = strrpos($token, '-');
        if ($dash === false || ! preg_match('~^\d+$~', substr($token, $dash + 1))) {
            return 0;
        }

        return (int) substr($token, $dash + 1);
    }

    /** A fresh ownership token for one run, or null when it cannot be generated. */
    private function newToken(): ?string
    {
        try {
            $now = ($this->clock)();
            $token = \bin2hex(\random_bytes(16));
        } catch (Throwable) {
            return null;
        }

        if (! is_int($now) || $now < 1) {
            $now = 0;
        }

        return is_string($token) && $token !== '' ? $token . '-' . (string) $now : null;
    }

    /**
     * Re-read the lock after a failed acquisition: a non-empty string means
     * another run holds it (busy); anything else means the run could not be
     * recorded, so it reports that instead of claiming a completed pass.
     *
     * @return array{status: string}
     */
    private function busyOrNotRecorded(): array
    {
        try {
            $held = ($this->lockRead)(self::LOCK_OPTION);
        } catch (Throwable) {
            $held = null;
        }

        if (is_string($held) && $held !== '') {
            return ['status' => self::STATUS_BUSY];
        }

        return ['status' => self::STATUS_NOT_RECORDED];
    }

    /**
     * Take the option lock for this run with an ownership token. A throwing
     * seam or an acquisition that returns false or throws means this run must
     * not proceed.
     */
    private function acquireLock(?string $token): bool
    {
        if ($token === null) {
            return false;
        }

        try {
            return (bool) ($this->lockAcquire)(self::LOCK_OPTION, $token);
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Release the lock after a run, whatever its outcome. The release seam
     * deletes the option only while it still holds this run's own token, so a
     * lock taken over by a later run is left untouched.
     *
     * @param string $token
     */
    private function releaseLock(string $token): void
    {
        try {
            ($this->lockRelease)(self::LOCK_OPTION, $token);
        } catch (Throwable) {
            // The release fails closed; the ownership check never deletes
            // another run's token.
        }
    }

    /**
     * One bounded verification run over the official manifest.
     *
     * The run fetches the manifest every time (nothing is cached) for the
     * installed package locale; when that locale is not en_US and the answer is
     * `checksums: false`, it requests the en_US manifest once in the same run.
     * It then visits the sorted comparable manifest entries from the stored
     * cursor index: at most MAX_FILES_PER_RUN entries and at most
     * MAX_BYTES_PER_RUN hashed bytes, stopping before the entry that would
     * overflow the byte budget so that entry is the next run's first one. Every
     * visited entry is classified exactly once: missing, skipped (above
     * MAX_FILE_BYTES, or `wp-includes/version.php` on the en_US fallback),
     * unreadable (the size or md5 probe failed) or hashed (matched when the md5
     * equals the manifest's, changed with both hashes when it differs).
     *
     * Findings accumulate within a pass; the pass completes when the cursor
     * reaches the end of the manifest, and the following run starts a new pass
     * that clears them. A run whose core version or manifest locale actually
     * used differs from the stored one restarts the pass, and so does a
     * manifest whose filtered entry count differs from the stored pass, because
     * the stored index no longer names the same entry. Because the fallback is
     * re-decided identically on every run, a multi-run fallback pass resumes
     * from its stored cursor and keeps its accumulated findings.
     *
     * A manifest failure (unreachable, non-200, unusable shape, or nothing left
     * to compare after excluding `wp-content/`), or a core root that cannot be
     * resolved, keeps the stored cursor and accumulated findings untouched and
     * records only the failure status and the run timestamp; nothing is
     * compared and no local file is probed.
     *
     * @return array{schema: int, core_version: string, locale: string, cursor: int, total: int, hashed_this_run: int, pass_complete: bool, changed: array{total: int, items: list<array{path: string, expected: string, actual: string}>}, missing: array{total: int, items: list<string>}, unreadable: array{total: int, items: list<string>}, skipped: array{total: int, items: list<string>}, last_run_at: int, status: string}
     */
    private function runLocked(): array
    {
        $context = $this->preparePass();
        if (isset($context['failure'])) {
            return $this->persist($context['failure']);
        }

        return $this->persist($this->runSlice($context, $context['previous'], (int) $context['now'], 0));
    }

    /**
     * Run consecutive bounded slices under the lock already taken, stopping
     * when the current pass completes or when the budget is spent between
     * slices, and persisting the state after every slice.
     *
     * @param array<string, mixed> $context
     * @return array<string, mixed>
     */
    private function runBudgetedLocked(int $budgetSeconds): array
    {
        $context = $this->preparePass();
        if (isset($context['failure'])) {
            return $this->persist($context['failure']);
        }

        $startedAt = (int) $context['now'];
        $sliceNow = $startedAt;
        $previous = $context['previous'];
        $hashedBefore = 0;

        while (true) {
            $state = $this->persist($this->runSlice($context, $previous, $sliceNow, $hashedBefore));
            if (($state['pass_complete'] ?? false) === true) {
                return $state;
            }

            try {
                $current = (int) ($this->clock)();
            } catch (Throwable) {
                return $state;
            }

            if ($current < 1) {
                $current = $sliceNow;
            }

            if (($current - $startedAt) >= $budgetSeconds) {
                return $state;
            }

            $sliceNow = $current;
            $hashedBefore = (int) $state['hashed_this_run'];
            $previous = $state;
        }
    }

    /** The current run timestamp, clamped to at least one second. */
    private function currentTime(): int
    {
        try {
            $clock = (int) ($this->clock)();
            if ($clock >= 1) {
                return $clock;
            }
        } catch (Throwable) {
            // Fall through to the documented baseline timestamp.
        }

        return 1;
    }

    /**
     * Resolve everything a run needs before its slices: clock, stored state,
     * version, locale, root and the manifest (fetched once, plus at most the
     * single en_US fallback request, for the whole run).
     *
     * @return array<string, mixed>
     */
    private function preparePass(): array
    {
        $now = $this->currentTime();

        $previous = $this->read();

        $version = '';
        $locale = '';
        $root = '';
        try {
            $version = (string) ($this->version)();
            $locale = (string) ($this->locale)();
            $root = rtrim((string) ($this->root)(), "/\\");
        } catch (Throwable) {
            return ['failure' => $this->fail($previous, $version, $locale, $now, self::STATUS_MANIFEST_UNAVAILABLE)];
        }

        if ($version === '' || $locale === '' || $root === '') {
            // Without the exact core version, the locale, and the core root no
            // manifest comparison can be performed; reporting every file as
            // missing would be a false report, so the run fails closed.
            return ['failure' => $this->fail($previous, $version, $locale, $now, self::STATUS_MANIFEST_UNAVAILABLE)];
        }

        $manifest = $this->fetchManifest($version, $locale);
        $manifestLocale = $locale;
        $fallback = false;
        if ($manifest['status'] === self::STATUS_MANIFEST_NOT_SERVED && $locale !== self::DEFAULT_LOCALE) {
            // No manifest is published for this installed package locale: ask
            // for the en_US manifest once in the same run. Any other failure
            // keeps its own status and makes no second request.
            $manifest = $this->fetchManifest($version, self::DEFAULT_LOCALE);
            $manifestLocale = self::DEFAULT_LOCALE;
            $fallback = true;
        }

        if ($manifest['status'] !== null) {
            return ['failure' => $this->fail($previous, $version, $locale, $now, $manifest['status'])];
        }

        $checksums = $manifest['checksums'];
        $paths = array_keys($checksums);

        return [
            'now' => $now,
            'previous' => $previous,
            'version' => $version,
            'locale' => $locale,
            'manifestLocale' => $manifestLocale,
            'fallback' => $fallback,
            'checksums' => $checksums,
            'paths' => $paths,
            'total' => count($paths),
            'root' => $root,
        ];
    }

    /**
     * Compare one bounded slice against the manifest already prepared for the
     * run, accumulating its findings on the stored pass state.
     *
     * @param array<string, mixed> $context
     * @param array<string, mixed>|null $previous
     * @return array<string, mixed>
     */
    private function runSlice(array $context, ?array $previous, int $now, int $hashedBefore): array
    {
        $version = (string) $context['version'];
        $manifestLocale = (string) $context['manifestLocale'];
        $fallback = (bool) $context['fallback'];
        $checksums = $context['checksums'];
        $paths = $context['paths'];
        $total = (int) $context['total'];
        $root = (string) $context['root'];

        $restart = $previous === null
            || $previous['core_version'] !== $version
            || $previous['locale'] !== $manifestLocale
            || $previous['total'] !== $total
            || $previous['pass_complete'];

        $cursor = $restart ? 0 : $previous['cursor'];
        $records = $restart ? self::emptyRecords() : [
            'changed' => $previous['changed'],
            'missing' => $previous['missing'],
            'unreadable' => $previous['unreadable'],
            'skipped' => $previous['skipped'],
        ];

        $hashedThisRun = 0;
        $bytes = 0;
        $visited = 0;

        while ($cursor < $total && $visited < self::MAX_FILES_PER_RUN) {
            $relative = (string) $paths[$cursor];
            $expected = $checksums[$relative];

            if ($fallback && $relative === 'wp-includes/version.php') {
                // The en_US manifest carries the en_US package's
                // $wp_local_package, so its version.php hash cannot verify a
                // site running another package locale. Report it as skipped,
                // never as a match or a change, and probe no local file.
                self::append($records['skipped'], $relative);
                ++$visited;
                ++$cursor;

                continue;
            }

            $absolute = $root . '/' . $relative;

            try {
                if (! (bool) ($this->exists)($absolute)) {
                    self::append($records['missing'], $relative);
                } else {
                    $size = ($this->sizeOf)($absolute);
                    if (! is_int($size) || $size < 0) {
                        self::append($records['unreadable'], $relative);
                    } elseif ($size > self::MAX_FILE_BYTES) {
                        self::append($records['skipped'], $relative);
                    } elseif ($bytes + $size > self::MAX_BYTES_PER_RUN) {
                        // The byte budget is exhausted. The entry stays
                        // unvisited so the next run resumes exactly at it.
                        break;
                    } else {
                        $actual = ($this->md5)($absolute);
                        if (! self::isMd5($actual)) {
                            self::append($records['unreadable'], $relative);
                        } else {
                            $bytes += $size;
                            ++$hashedThisRun;
                            if ($actual !== $expected) {
                                self::appendChanged($records['changed'], $relative, $expected, $actual);
                            }
                        }
                    }
                }
            } catch (Throwable) {
                self::append($records['unreadable'], $relative);
            }

            ++$visited;
            ++$cursor;
        }

        return [
            'schema' => self::SCHEMA_VERSION,
            'core_version' => $version,
            'locale' => $manifestLocale,
            'cursor' => $cursor,
            'total' => $total,
            'hashed_this_run' => ($restart ? 0 : $hashedBefore) + $hashedThisRun,
            'pass_complete' => $cursor >= $total,
            'changed' => $records['changed'],
            'missing' => $records['missing'],
            'unreadable' => $records['unreadable'],
            'skipped' => $records['skipped'],
            'last_run_at' => $now,
            'status' => self::STATUS_CHECKED,
        ];
    }

    /**
     * Fetch and validate the manifest for the exact version and locale.
     *
     * A transport failure (the seam throws, returns anything but a response
     * array, or the HTTP status is not 200) is `manifest_unavailable`; a
     * reachable 200 whose body is not a JSON object carrying a non-empty
     * checksum map of safe relative paths and lowercase md5 hashes is
     * `manifest_invalid`. Both refuse the manifest wholesale: one malformed
     * entry rejects the response instead of being silently dropped, because a
     * partially trusted manifest would report a file as unverifiable when it
     * was simply not compared. Every entry is validated before `wp-content/`
     * entries are excluded from the comparable map; a manifest with nothing
     * left to compare is `manifest_invalid`.
     *
     * @return array{status: ?string, checksums: array<string, string>}
     */
    private function fetchManifest(string $version, string $locale): array
    {
        $pluginVersion = '';
        try {
            $pluginVersion = (string) ($this->pluginVersion)();
        } catch (Throwable) {
            $pluginVersion = '';
        }

        $userAgent = self::USER_AGENT_NAME . ($pluginVersion === '' ? '' : '/' . $pluginVersion);
        $url = self::MANIFEST_ENDPOINT . '?version=' . rawurlencode($version) . '&locale=' . rawurlencode($locale);

        try {
            $response = ($this->http)($url, [
                'timeout' => self::HTTP_TIMEOUT,
                'sslverify' => true,
                'user-agent' => $userAgent,
            ]);
        } catch (Throwable) {
            return ['status' => self::STATUS_MANIFEST_UNAVAILABLE, 'checksums' => []];
        }

        if (! is_array($response)) {
            return ['status' => self::STATUS_MANIFEST_UNAVAILABLE, 'checksums' => []];
        }

        $code = $response['response']['code'] ?? null;
        if ($code !== 200) {
            return ['status' => self::STATUS_MANIFEST_UNAVAILABLE, 'checksums' => []];
        }

        $body = $response['body'] ?? null;
        if (! is_string($body)) {
            return ['status' => self::STATUS_MANIFEST_INVALID, 'checksums' => []];
        }

        $decoded = json_decode($body, true);
        if (! is_array($decoded) || $decoded === [] || array_is_list($decoded)) {
            return ['status' => self::STATUS_MANIFEST_INVALID, 'checksums' => []];
        }

        $checksums = $decoded['checksums'] ?? null;
        if ($checksums === false) {
            // WordPress.org answers HTTP 200 with `checksums: false` when it
            // publishes no manifest for this core version and locale.
            return ['status' => self::STATUS_MANIFEST_NOT_SERVED, 'checksums' => []];
        }

        if (! is_array($checksums) || $checksums === []) {
            return ['status' => self::STATUS_MANIFEST_INVALID, 'checksums' => []];
        }

        $valid = [];
        foreach ($checksums as $path => $hash) {
            if (! self::isSafePath($path) || ! self::isMd5($hash)) {
                return ['status' => self::STATUS_MANIFEST_INVALID, 'checksums' => []];
            }

            $valid[(string) $path] = $hash;
        }

        ksort($valid, SORT_STRING);

        $comparable = [];
        foreach ($valid as $path => $hash) {
            if (str_starts_with((string) $path, 'wp-content/')) {
                continue;
            }

            $comparable[(string) $path] = $hash;
        }

        if ($comparable === []) {
            return ['status' => self::STATUS_MANIFEST_INVALID, 'checksums' => []];
        }

        return ['status' => null, 'checksums' => $comparable];
    }

    /**
     * The state of a run that could not compare anything: the stored cursor
     * and accumulated findings of the pass are kept exactly as they were, and
     * only the status and the run timestamp change. Without a stored state, a
     * fresh fail-closed record is written so the panel can report the failure.
     *
     * @param array<string, mixed>|null $previous
     * @return array<string, mixed>
     */
    private function fail(?array $previous, string $version, string $locale, int $now, string $status): array
    {
        if ($previous !== null) {
            $state = $previous;
            $state['status'] = $status;
            $state['last_run_at'] = $now;
            $state['hashed_this_run'] = 0;

            return $state;
        }

        return [
            'schema' => self::SCHEMA_VERSION,
            'core_version' => $version === '' ? 'unknown' : $version,
            'locale' => $locale === '' ? 'unknown' : $locale,
            'cursor' => 0,
            'total' => 0,
            'hashed_this_run' => 0,
            'pass_complete' => false,
            'changed' => ['total' => 0, 'items' => []],
            'missing' => ['total' => 0, 'items' => []],
            'unreadable' => ['total' => 0, 'items' => []],
            'skipped' => ['total' => 0, 'items' => []],
            'last_run_at' => $now,
            'status' => $status,
        ];
    }

    /**
     * Write the state through the option seam and return it. A failing write
     * does not turn the run's own outcome into a different one; the panel
     * renders whatever the store actually holds.
     *
     * @param array<string, mixed> $state
     * @return array<string, mixed>
     */
    private function persist(array $state): array
    {
        try {
            ($this->writeOption)($state);
        } catch (Throwable) {
            // The run still reports what it observed; nothing is claimed stored.
        }

        return $state;
    }

    /** @return array<string, array{total: int, items: list<mixed>}> */
    private static function emptyRecords(): array
    {
        return [
            'changed' => ['total' => 0, 'items' => []],
            'missing' => ['total' => 0, 'items' => []],
            'unreadable' => ['total' => 0, 'items' => []],
            'skipped' => ['total' => 0, 'items' => []],
        ];
    }

    /**
     * Count one finding and keep its path while the list is below the bound.
     * The total always counts every finding, so a bounded list and its total
     * can never disagree.
     *
     * @param array{total: int, items: list<string>} $record
     */
    private static function append(array &$record, string $value): void
    {
        ++$record['total'];
        if (count($record['items']) < self::MAX_LIST_ENTRIES) {
            $record['items'][] = $value;
        }
    }

    /** @param array{total: int, items: list<array{path: string, expected: string, actual: string}>} $record */
    private static function appendChanged(array &$record, string $path, string $expected, string $actual): void
    {
        ++$record['total'];
        if (count($record['items']) < self::MAX_LIST_ENTRIES) {
            $record['items'][] = ['path' => $path, 'expected' => $expected, 'actual' => $actual];
        }
    }

    /**
     * Validate a stored value into the documented state shape, or null when
     * any field is missing, extra, or out of bounds.
     *
     * @return array{schema: int, core_version: string, locale: string, cursor: int, total: int, hashed_this_run: int, pass_complete: bool, changed: array{total: int, items: list<array{path: string, expected: string, actual: string}>}, missing: array{total: int, items: list<string>}, unreadable: array{total: int, items: list<string>}, skipped: array{total: int, items: list<string>}, last_run_at: int, status: string}|null
     */
    private static function validate(mixed $stored): ?array
    {
        if (! is_array($stored) || array_keys($stored) !== self::STATE_KEYS) {
            return null;
        }

        if ($stored['schema'] !== self::SCHEMA_VERSION) {
            return null;
        }

        $coreVersion = $stored['core_version'];
        $locale = $stored['locale'];
        if (! is_string($coreVersion) || $coreVersion === '' || ! is_string($locale) || $locale === '') {
            return null;
        }

        $cursor = $stored['cursor'];
        $total = $stored['total'];
        $hashed = $stored['hashed_this_run'];
        $complete = $stored['pass_complete'];
        $lastRunAt = $stored['last_run_at'];
        $status = $stored['status'];

        if (! is_int($cursor) || $cursor < 0 || ! is_int($total) || $total < 0 || $cursor > $total) {
            return null;
        }

        if (! is_int($hashed) || $hashed < 0 || ! is_bool($complete)) {
            return null;
        }

        // A complete pass has visited every manifest entry, so its cursor is at
        // the end; an incomplete pass may sit anywhere before it.
        if ($complete && $cursor !== $total) {
            return null;
        }

        if (! is_int($lastRunAt) || $lastRunAt < 1) {
            return null;
        }

        if (! is_string($status) || ! in_array($status, self::STATUSES, true)) {
            return null;
        }

        $records = [];
        foreach (['changed', 'missing', 'unreadable', 'skipped'] as $name) {
            $record = $stored[$name];
            if (! is_array($record) || array_keys($record) !== self::RECORD_KEYS) {
                return null;
            }

            $recordTotal = $record['total'];
            $items = $record['items'];
            if (! is_int($recordTotal) || $recordTotal < 0) {
                return null;
            }

            if (! is_array($items) || ! array_is_list($items)) {
                return null;
            }

            if (count($items) > self::MAX_LIST_ENTRIES || count($items) > $recordTotal) {
                return null;
            }

            if ($name === 'changed') {
                foreach ($items as $item) {
                    if (! is_array($item) || array_keys($item) !== self::CHANGED_ITEM_KEYS) {
                        return null;
                    }

                    if (! self::isSafePath($item['path']) || ! self::isMd5($item['expected']) || ! self::isMd5($item['actual'])) {
                        return null;
                    }
                }
            } else {
                foreach ($items as $item) {
                    if (! self::isSafePath($item)) {
                        return null;
                    }
                }
            }

            $records[$name] = ['total' => $recordTotal, 'items' => $items];
        }

        return [
            'schema' => self::SCHEMA_VERSION,
            'core_version' => $coreVersion,
            'locale' => $locale,
            'cursor' => $cursor,
            'total' => $total,
            'hashed_this_run' => $hashed,
            'pass_complete' => $complete,
            'changed' => $records['changed'],
            'missing' => $records['missing'],
            'unreadable' => $records['unreadable'],
            'skipped' => $records['skipped'],
            'last_run_at' => $lastRunAt,
            'status' => $status,
        ];
    }

    /**
     * A manifest path is a relative path traversable by `/` only: non-empty,
     * no leading separator, no backslash, no drive letter and no `..` segment.
     * Anything else could name a file outside the core root, so it refuses the
     * whole manifest.
     */
    private static function isSafePath(mixed $path): bool
    {
        if (! is_string($path) || $path === '' || str_starts_with($path, '/') || str_contains($path, '\\')) {
            return false;
        }

        if (preg_match('/^[A-Za-z]:/', $path) === 1) {
            return false;
        }

        foreach (explode('/', $path) as $segment) {
            if ($segment === '..') {
                return false;
            }
        }

        return true;
    }

    /** A manifest hash or a computed md5 is exactly 32 lowercase hexadecimal characters. */
    private static function isMd5(mixed $hash): bool
    {
        return is_string($hash) && preg_match('/^[0-9a-f]{32}$/D', $hash) === 1;
    }
}
