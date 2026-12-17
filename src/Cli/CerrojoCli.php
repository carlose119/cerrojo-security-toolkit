<?php

declare(strict_types=1);

namespace BastionSecurityWP\Cli;

use BastionSecurityWP\FileIntegrityBaseline;
use BastionSecurityWP\FileIntegrityScanner;
use BastionSecurityWP\Security\FileIntegrityAlertPolicy;
use BastionSecurityWP\Security\HeaderResponseVerifier;
use BastionSecurityWP\Security\SecurityHeadersPolicy;
use BastionSecurityWP\SiteHealthDiagnostics;
use Closure;
use Throwable;

/**
 * WP-CLI surface for agencies and automation: `wp cerrojo status`, `scan`,
 * `baseline` and `headers`.
 *
 * Every WordPress and WP-CLI dependency is a guarded, injectable closure so the
 * class loads and constructs without WordPress or WP-CLI, and so every command
 * is exercised by the unit suite through the same seams. Only `baseline`
 * mutates stored state and it refuses without `--yes`; `status` and `headers`
 * are read-only and never write an option.
 */
final class CerrojoCli
{
    /** The stored statuses that mean a comparison or a seed happened. */
    private const COMPARED_STATUSES = ['checked', 'baseline_created', 'no_recipients', 'mail_failed'];

    /** @var Closure(string): mixed */
    private Closure $line;

    /** @var Closure(string): mixed */
    private Closure $success;

    /** @var Closure(string): mixed */
    private Closure $warning;

    /** @var Closure(string): mixed */
    private Closure $error;

    /** @var Closure(): array<mixed> */
    private Closure $reports;

    /** @var Closure(): bool */
    private Closure $tripwireEnabled;

    /** @var Closure(): array<string, mixed> */
    private Closure $tripwireCheck;

    /** @var Closure(?string, ?array<string>): array<string, mixed> */
    private Closure $scannerScan;

    /** @var Closure(): ?array<string, mixed> */
    private Closure $baselineRead;

    /** @var Closure(array<string, mixed>, array<mixed>, ?string, ?int, ?array<string>): bool */
    private Closure $baselineCapture;

    /** @var Closure(): mixed */
    private Closure $headersPolicy;

    /** @var Closure(bool, mixed, bool): array<string, mixed> */
    private Closure $resolveHeaders;

    /** @var Closure(array<string, string>): array<string, mixed> */
    private Closure $headersVerifier;

    /** @var Closure(): bool */
    private Closure $httpsReady;

    /** @var Closure(array<string, mixed>): bool */
    private Closure $confirm;

    /** @var Closure(): array<string, mixed> */
    private Closure $assocArgs;

    public function __construct(
        ?callable $line = null,
        ?callable $success = null,
        ?callable $warning = null,
        ?callable $error = null,
        ?callable $reports = null,
        ?callable $tripwireEnabled = null,
        ?callable $tripwireCheck = null,
        ?callable $scannerScan = null,
        ?callable $baselineRead = null,
        ?callable $baselineCapture = null,
        ?callable $headersPolicy = null,
        ?callable $resolveHeaders = null,
        ?callable $headersVerifier = null,
        ?callable $httpsReady = null,
        ?callable $confirm = null,
        ?callable $assocArgs = null,
    ) {
        $this->line = Closure::fromCallable($line ?? static function (string $message): void {
            self::writeCli('log', $message);
        });
        $this->success = Closure::fromCallable($success ?? static function (string $message): void {
            self::writeCli('success', $message);
        });
        $this->warning = Closure::fromCallable($warning ?? static function (string $message): void {
            self::writeCli('warning', $message);
        });
        $this->error = Closure::fromCallable($error ?? static function (string $message): void {
            self::writeCli('error', $message);
        });
        $this->reports = Closure::fromCallable($reports ?? static fn (): array => (new SiteHealthDiagnostics())->reports());
        $this->tripwireEnabled = Closure::fromCallable(
            $tripwireEnabled ?? static fn (): bool => (new FileIntegrityAlertPolicy(new FileIntegrityBaseline()))->isEnabled(),
        );
        $this->tripwireCheck = Closure::fromCallable($tripwireCheck ?? static function (): array {
            $scanner = new FileIntegrityScanner();

            return (new FileIntegrityAlertPolicy(new FileIntegrityBaseline(), $scanner->scan(...)))->check();
        });
        $this->scannerScan = Closure::fromCallable(
            $scannerScan ?? static fn (?string $cursor = null, ?array $surfaces = null): array => (new FileIntegrityScanner())->scan($cursor, $surfaces),
        );
        $this->baselineRead = Closure::fromCallable(
            $baselineRead ?? static fn (): ?array => (new FileIntegrityBaseline())->read(),
        );
        $this->baselineCapture = Closure::fromCallable(
            $baselineCapture ?? static fn (array $hashes, array $paths, ?string $cursor = null, ?int $now = null, ?array $surfaces = null): bool => (new FileIntegrityBaseline())->capture($hashes, $paths, $cursor, $now, $surfaces),
        );
        $this->headersPolicy = Closure::fromCallable(
            $headersPolicy ?? static fn (): SecurityHeadersPolicy => new SecurityHeadersPolicy(),
        );
        $this->resolveHeaders = Closure::fromCallable(
            $resolveHeaders ?? static fn (bool $baselineEnabled, mixed $enabledGroupIds, bool $httpsReady): array => SecurityHeadersPolicy::resolveHeaders($baselineEnabled, $enabledGroupIds, $httpsReady),
        );
        $this->headersVerifier = Closure::fromCallable(
            $headersVerifier ?? static fn (array $expectedHeaders): array => (new HeaderResponseVerifier())->verify($expectedHeaders),
        );
        $this->httpsReady = Closure::fromCallable($httpsReady ?? static function (): bool {
            try {
                if (! \function_exists('is_ssl') || ! \is_ssl() || ! \function_exists('get_option')) {
                    return false;
                }

                $home = \get_option('home', '');
                $site = \get_option('siteurl', '');

                return is_string($home) && is_string($site)
                    && str_starts_with(strtolower($home), 'https://')
                    && str_starts_with(strtolower($site), 'https://');
            } catch (Throwable) {
                return false;
            }
        });
        $this->confirm = Closure::fromCallable(
            $confirm ?? static fn (array $assoc): bool => (bool) ($assoc['yes'] ?? false),
        );
        $this->assocArgs = Closure::fromCallable($assocArgs ?? static fn (): array => []);
    }

    public static function register(): void
    {
        if (! self::wpCliAvailable()) {
            return;
        }

        \WP_CLI::add_command('cerrojo', new self());
    }

    // Plain-text diagnostics summary: one label/status line per report and the count.
    public function status(array $args = [], array $assocArgs = []): int
    {
        try {
            $reports = ($this->reports)();
        } catch (Throwable) {
            ($this->error)(__('The Site Health reports could not be read.', 'cerrojo-security-toolkit'));

            return 1;
        }

        $items = is_array($reports) ? $reports : [];
        $count = 0;

        foreach ($items as $report) {
            if (! is_array($report)) {
                continue;
            }

            $label = is_string($report['label'] ?? null) ? $report['label'] : '';
            $state = is_string($report['status'] ?? null) ? $report['status'] : '';
            ($this->line)(sprintf(__('%1$s: %2$s', 'cerrojo-security-toolkit'), $label, $state));
            ++$count;
        }

        ($this->line)(sprintf(__('Total reports: %d', 'cerrojo-security-toolkit'), $count));

        return 0;
    }

    // One tripwire cycle; refuses to run when alerting is disabled and exits 1
    // for every status that did not compare or seed.
    public function scan(array $args = [], array $assocArgs = []): int
    {
        try {
            $enabled = (bool) ($this->tripwireEnabled)();
        } catch (Throwable) {
            $enabled = false;
        }

        if (! $enabled) {
            ($this->warning)(__('Tripwire alerting is disabled; nothing was run.', 'cerrojo-security-toolkit'));

            return 1;
        }

        try {
            $result = ($this->tripwireCheck)();
        } catch (Throwable) {
            ($this->error)(__('The tripwire cycle could not be completed.', 'cerrojo-security-toolkit'));

            return 1;
        }

        if (! is_array($result)) {
            ($this->error)(__('The tripwire cycle could not be completed.', 'cerrojo-security-toolkit'));

            return 1;
        }

        $status = is_string($result['status'] ?? null) && $result['status'] !== ''
            ? $result['status']
            : __('unknown', 'cerrojo-security-toolkit');

        ($this->line)(sprintf(__('Status: %s', 'cerrojo-security-toolkit'), $status));

        $cause = is_string($result['cause'] ?? null) ? $result['cause'] : '';
        $reason = FileIntegrityAlertPolicy::causeLabel($cause);
        if ($reason !== '') {
            $selected = [];
            if (is_array($result['cause_surfaces'] ?? null)) {
                foreach ($result['cause_surfaces'] as $surface) {
                    if (is_string($surface) && in_array($surface, FileIntegrityScanner::SURFACES, true)) {
                        $selected[$surface] = true;
                    }
                }
            }

            $surfaces = array_values(array_filter(
                FileIntegrityScanner::SURFACES,
                static fn (string $surface): bool => isset($selected[$surface]),
            ));

            ($this->line)($surfaces === []
                ? sprintf(__('Reason: %s', 'cerrojo-security-toolkit'), $reason)
                : sprintf(__('Reason: %1$s (%2$s)', 'cerrojo-security-toolkit'), $reason, implode(', ', $surfaces)));
        }

        ($this->line)(sprintf(
            __('Added: %d, removed: %d, changed: %d', 'cerrojo-security-toolkit'),
            self::countOf($result['added'] ?? null),
            self::countOf($result['removed'] ?? null),
            self::countOf($result['changed'] ?? null),
        ));

        return in_array($status, self::COMPARED_STATUSES, true) ? 0 : 1;
    }

    // Mutating command: refuses without --yes before any read, scan or capture.
    public function baseline(array $args = [], array $assocArgs = []): int
    {
        $extra = [];
        try {
            $provided = ($this->assocArgs)();
            if (is_array($provided)) {
                $extra = $provided;
            }
        } catch (Throwable) {
            $extra = [];
        }

        $assoc = array_merge($extra, $assocArgs);

        try {
            $approved = (bool) ($this->confirm)($assoc);
        } catch (Throwable) {
            $approved = false;
        }

        if (! $approved) {
            ($this->error)(__('Refusing to replace the baseline without --yes.', 'cerrojo-security-toolkit'));

            return 1;
        }

        $surfaces = $this->surfaces();

        $previous = null;
        try {
            $previous = ($this->baselineRead)();
        } catch (Throwable) {
            $previous = null;
        }

        $cursor = is_array($previous) && is_string($previous['cursor'] ?? null) ? $previous['cursor'] : null;

        try {
            $scan = ($this->scannerScan)($cursor, $surfaces);
        } catch (Throwable) {
            $scan = null;
        }

        $files = is_array($scan) ? ($scan['files'] ?? null) : null;
        $paths = is_array($scan) ? ($scan['paths'] ?? null) : null;

        if (! is_array($files) || ! is_array($paths)) {
            ($this->error)(__('The file scan did not return a usable capture.', 'cerrojo-security-toolkit'));

            return 1;
        }

        $nextCursor = is_string($scan['next_cursor'] ?? null) ? $scan['next_cursor'] : null;

        try {
            $captured = (bool) ($this->baselineCapture)($files, $paths, $nextCursor, null, $surfaces);
        } catch (Throwable) {
            $captured = false;
        }

        if (! $captured) {
            ($this->error)(__('The baseline could not be captured.', 'cerrojo-security-toolkit'));

            return 1;
        }

        ($this->success)(__('Baseline captured.', 'cerrojo-security-toolkit'));

        return 0;
    }

    // Read-only header verification: computes the expected set from the policy
    // state, makes at most one request, and writes no option.
    public function headers(array $args = [], array $assocArgs = []): int
    {
        try {
            $policy = ($this->headersPolicy)();
            $baselineEnabled = (bool) $policy->isEnabled();
            $enabledGroupIds = $policy->enabledGroupIds();
        } catch (Throwable) {
            ($this->error)(__('The security header policy could not be read.', 'cerrojo-security-toolkit'));

            return 1;
        }

        try {
            $httpsReady = (bool) ($this->httpsReady)();
        } catch (Throwable) {
            $httpsReady = false;
        }

        try {
            $expected = ($this->resolveHeaders)($baselineEnabled, $enabledGroupIds, $httpsReady);
        } catch (Throwable) {
            ($this->error)(__('The security header policy could not be read.', 'cerrojo-security-toolkit'));

            return 1;
        }

        if (! is_array($expected) || $expected === []) {
            ($this->warning)(__('No Cerrojo security header is currently configured, so no request was made.', 'cerrojo-security-toolkit'));

            return 1;
        }

        try {
            $result = ($this->headersVerifier)($expected);
        } catch (Throwable) {
            ($this->error)(__('The verification request returned an unusable result.', 'cerrojo-security-toolkit'));

            return 1;
        }

        if (! is_array($result)) {
            ($this->error)(__('The verification request returned an unusable result.', 'cerrojo-security-toolkit'));

            return 1;
        }

        if (($result['reachable'] ?? false) !== true) {
            $transportError = is_string($result['error'] ?? null) ? trim($result['error']) : '';
            ($this->error)(sprintf(
                __('The verification request did not reach the site: %s', 'cerrojo-security-toolkit'),
                $transportError === '' ? __('unknown transport error', 'cerrojo-security-toolkit') : $transportError,
            ));

            return 1;
        }

        $status = is_int($result['status'] ?? null) ? $result['status'] : 0;
        ($this->line)(sprintf(__('HTTP status: %d', 'cerrojo-security-toolkit'), $status));

        $headers = is_array($result['headers'] ?? null) ? $result['headers'] : [];
        $failed = $headers === [];

        foreach ($headers as $name => $entry) {
            if (! is_string($name) || ! is_array($entry)) {
                $failed = true;

                continue;
            }

            $state = is_string($entry['state'] ?? null) ? $entry['state'] : '';
            $expectedValue = is_string($entry['expected'] ?? null) ? $entry['expected'] : '';
            $observed = is_string($entry['observed'] ?? null) ? $entry['observed'] : '';

            ($this->line)(sprintf(
                __('%1$s: %2$s (expected %3$s, observed %4$s)', 'cerrojo-security-toolkit'),
                $name,
                $state,
                $expectedValue,
                $observed,
            ));

            if ($state !== HeaderResponseVerifier::MATCHES) {
                $failed = true;
            }
        }

        return $failed ? 1 : 0;
    }

    /** @return list<string> */
    private function surfaces(): array
    {
        try {
            return (new FileIntegrityAlertPolicy(new FileIntegrityBaseline()))->surfaces();
        } catch (Throwable) {
            return FileIntegrityScanner::SURFACES;
        }
    }

    private static function countOf(mixed $value): int
    {
        return is_int($value) && $value > 0 ? $value : 0;
    }

    private static function wpCliAvailable(): bool
    {
        return \defined('WP_CLI')
            && \WP_CLI
            && \class_exists('WP_CLI')
            && \method_exists('WP_CLI', 'add_command');
    }

    private static function writeCli(string $method, string $message): void
    {
        if (! self::wpCliAvailable() || ! \method_exists('WP_CLI', $method)) {
            return;
        }

        \WP_CLI::{$method}($message);
    }
}
