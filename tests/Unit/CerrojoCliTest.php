<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use BastionSecurityWP\Cli\CerrojoCli;
use BastionSecurityWP\FileIntegrityScanner;
use BastionSecurityWP\Security\HeaderResponseVerifier;
use BastionSecurityWP\Security\SecurityHeadersPolicy;
use Closure;
use PHPUnit\Framework\TestCase;

final class CerrojoCliTest extends TestCase
{
    /** @return array<string, list<string>> */
    private function emptyOutput(): array
    {
        return ['line' => [], 'success' => [], 'warning' => [], 'error' => []];
    }

    /**
     * @param array<string, list<string>> $out
     * @return array<string, Closure>
     */
    private function outputSeams(array &$out): array
    {
        $make = static function (string $channel) use (&$out): Closure {
            return static function (string $message) use (&$out, $channel): void {
                $out[$channel][] = $message;
            };
        };

        return [
            'line' => $make('line'),
            'success' => $make('success'),
            'warning' => $make('warning'),
            'error' => $make('error'),
        ];
    }

    /** @param array<string, list<string>> $out */
    private function assertNoOutputOn(array $out, string ...$channels): void
    {
        foreach ($channels as $channel) {
            self::assertSame([], $out[$channel], 'Expected no output on the ' . $channel . ' channel.');
        }
    }

    /** @return array<string, mixed> */
    private function report(string $label, string $status): array
    {
        return [
            'label' => $label,
            'status' => $status,
            'description' => '<p>Evidence</p>',
            'actions' => '',
            'test' => 'cerrojo_test',
        ];
    }

    public function testRegisterReturnsImmediatelyWithoutWpCli(): void
    {
        self::assertFalse(defined('WP_CLI'));
        self::assertFalse(class_exists('WP_CLI'));

        CerrojoCli::register();

        self::assertFalse(class_exists('WP_CLI'));
    }

    public function testConstructorWithoutArgumentsDoesNotRequireWordPress(): void
    {
        self::assertInstanceOf(CerrojoCli::class, new CerrojoCli());
    }

    public function testStatusPrintsOneLinePerReportAndCountAndWritesNothing(): void
    {
        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $mutationCalls = 0;
        $reportCalls = 0;

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            reports: function () use (&$reportCalls): array {
                ++$reportCalls;

                return [
                    $this->report('Cerrojo: HTTPS and admin transport posture', 'good'),
                    $this->report('Cerrojo: File editor posture', 'recommended'),
                ];
            },
            tripwireCheck: static function () use (&$mutationCalls): array {
                ++$mutationCalls;

                return [];
            },
            baselineCapture: static function () use (&$mutationCalls): bool {
                ++$mutationCalls;

                return true;
            },
        );

        self::assertSame(0, $cli->status());
        self::assertSame(1, $reportCalls);
        self::assertSame(0, $mutationCalls, 'Status must not run any mutating operation.');
        self::assertSame([
            'Cerrojo: HTTPS and admin transport posture: good',
            'Cerrojo: File editor posture: recommended',
            'Total reports: 2',
        ], $out['line']);
        $this->assertNoOutputOn($out, 'success', 'warning', 'error');
    }

    public function testScanDisabledWarnsExitsOneAndDoesNotRunTheCycle(): void
    {
        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $checks = 0;

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            tripwireEnabled: static fn (): bool => false,
            tripwireCheck: static function () use (&$checks): array {
                ++$checks;

                return ['status' => 'checked', 'added' => 1, 'removed' => 0, 'changed' => 0];
            },
        );

        self::assertSame(1, $cli->scan());
        self::assertSame(0, $checks);
        self::assertSame(['Tripwire alerting is disabled; nothing was run.'], $out['warning']);
        $this->assertNoOutputOn($out, 'line', 'success', 'error');
    }

    /** @return iterable<string, array{string}> */
    public static function comparedStatuses(): iterable
    {
        yield 'checked' => ['checked'];
        yield 'baseline_created' => ['baseline_created'];
        yield 'no_recipients' => ['no_recipients'];
        yield 'mail_failed' => ['mail_failed'];
    }

    /** @return iterable<string, array{string}> */
    public static function refusedStatuses(): iterable
    {
        yield 'scan_unavailable' => ['scan_unavailable'];
        yield 'baseline_unavailable' => ['baseline_unavailable'];
        yield 'baseline_unsigned' => ['baseline_unsigned'];
        yield 'baseline_tampered' => ['baseline_tampered'];
    }

    /** @dataProvider comparedStatuses */
    public function testScanComparedCyclePrintsStatusAndCountsAndExitsZero(string $status): void
    {
        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $checks = 0;

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            tripwireEnabled: static fn (): bool => true,
            tripwireCheck: static function () use (&$checks, $status): array {
                ++$checks;

                return ['status' => $status, 'added' => 3, 'removed' => 2, 'changed' => 1];
            },
        );

        self::assertSame(0, $cli->scan());
        self::assertSame(1, $checks);
        self::assertSame(['Status: ' . $status, 'Added: 3, removed: 2, changed: 1'], $out['line']);
        $this->assertNoOutputOn($out, 'warning', 'error');
    }

    /** @dataProvider refusedStatuses */
    public function testScanRefusedCycleExitsOneAndNeverClaimsSuccess(string $status): void
    {
        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            tripwireEnabled: static fn (): bool => true,
            tripwireCheck: static fn (): array => ['status' => $status, 'added' => 0, 'removed' => 0, 'changed' => 0],
        );

        self::assertSame(1, $cli->scan());
        self::assertSame(['Status: ' . $status, 'Added: 0, removed: 0, changed: 0'], $out['line']);
        $this->assertNoOutputOn($out, 'success', 'warning', 'error');
    }

    public function testScanRefusedCyclePrintsTheStoredReasonAndItsSurfaces(): void
    {
        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            tripwireEnabled: static fn (): bool => true,
            tripwireCheck: static fn (): array => [
                'status' => 'scan_unavailable',
                'added' => 0,
                'removed' => 0,
                'changed' => 0,
                'cause' => 'surface_unreadable',
                'cause_surfaces' => ['themes'],
            ],
        );

        self::assertSame(1, $cli->scan());
        self::assertSame([
            'Status: scan_unavailable',
            'Reason: a watched surface could not be read (themes)',
            'Added: 0, removed: 0, changed: 0',
        ], $out['line']);
        $this->assertNoOutputOn($out, 'success', 'warning', 'error');

        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            tripwireEnabled: static fn (): bool => true,
            tripwireCheck: static fn (): array => [
                'status' => 'scan_unavailable',
                'added' => 0,
                'removed' => 0,
                'changed' => 0,
                'cause' => 'scan_failed',
                'cause_surfaces' => [],
            ],
        );

        self::assertSame(1, $cli->scan());
        self::assertSame([
            'Status: scan_unavailable',
            'Reason: the scan failed',
            'Added: 0, removed: 0, changed: 0',
        ], $out['line']);
        $this->assertNoOutputOn($out, 'success', 'warning', 'error');
    }

    public function testBaselineWithoutYesRefusesBeforeAnyReadScanOrCapture(): void
    {
        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $calls = ['read' => 0, 'scan' => 0, 'capture' => 0];

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            scannerScan: static function () use (&$calls): array {
                ++$calls['scan'];

                return [];
            },
            baselineRead: static function () use (&$calls): ?array {
                ++$calls['read'];

                return null;
            },
            baselineCapture: static function () use (&$calls): bool {
                ++$calls['capture'];

                return true;
            },
        );

        self::assertSame(1, $cli->baseline());
        self::assertSame(['Refusing to replace the baseline without --yes.'], $out['error']);
        self::assertSame(['read' => 0, 'scan' => 0, 'capture' => 0], $calls);
        $this->assertNoOutputOn($out, 'line', 'success', 'warning');
    }

    public function testBaselineWithYesCapturesTheScannedSet(): void
    {
        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $scanCalls = [];
        $captureCalls = [];
        $files = ['plugins/a.php' => str_repeat('a', 64)];
        $paths = ['plugins/a.php', 'themes/b.php'];

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            scannerScan: static function (?string $cursor = null, ?array $surfaces = null) use (&$scanCalls, $files, $paths): array {
                $scanCalls[] = [$cursor, $surfaces];

                return ['files' => $files, 'paths' => $paths, 'next_cursor' => 'themes/b.php'];
            },
            baselineRead: static fn (): ?array => ['cursor' => 'plugins/old.php'],
            baselineCapture: static function (array $hashes, array $arrayPaths, ?string $cursor = null, ?int $now = null, ?array $surfaces = null) use (&$captureCalls): bool {
                $captureCalls[] = [$hashes, $arrayPaths, $cursor, $now, $surfaces];

                return true;
            },
            confirm: static fn (array $assoc): bool => (bool) ($assoc['yes'] ?? false),
            assocArgs: static fn (): array => ['yes' => true],
        );

        self::assertSame(0, $cli->baseline());
        self::assertSame([['plugins/old.php', FileIntegrityScanner::SURFACES]], $scanCalls);
        self::assertSame([[$files, $paths, 'themes/b.php', null, FileIntegrityScanner::SURFACES]], $captureCalls);
        self::assertSame(['Baseline captured.'], $out['success']);
        $this->assertNoOutputOn($out, 'line', 'warning', 'error');
    }

    public function testBaselineWithYesReportsCaptureFailureAndScanFailureHonestly(): void
    {
        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $captures = 0;

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            scannerScan: static fn (): array => [
                'files' => ['plugins/a.php' => str_repeat('a', 64)],
                'paths' => ['plugins/a.php'],
                'next_cursor' => 'plugins/a.php',
            ],
            baselineRead: static fn (): ?array => null,
            baselineCapture: static function () use (&$captures): bool {
                ++$captures;

                return false;
            },
        );

        self::assertSame(1, $cli->baseline([], ['yes' => true]));
        self::assertSame(1, $captures);
        self::assertSame(['The baseline could not be captured.'], $out['error']);
        $this->assertNoOutputOn($out, 'line', 'success', 'warning');

        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $captures = 0;

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            scannerScan: static fn (): array => ['files' => [], 'paths' => null],
            baselineRead: static fn (): ?array => null,
            baselineCapture: static function () use (&$captures): bool {
                ++$captures;

                return true;
            },
        );

        self::assertSame(1, $cli->baseline([], ['yes' => true]));
        self::assertSame(0, $captures, 'An unusable scan must not be captured.');
        self::assertSame(['The file scan did not return a usable capture.'], $out['error']);
        $this->assertNoOutputOn($out, 'line', 'success', 'warning');
    }

    public function testHeadersWithNoConfiguredHeadersMakesNoRequestAndExitsOne(): void
    {
        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $writes = 0;
        $requests = 0;
        $expectedCalls = [];

        $policy = new SecurityHeadersPolicy(
            readOption: static fn (): bool => false,
            writeOption: static function () use (&$writes): bool {
                ++$writes;

                return true;
            },
            readGroupsOption: static fn (): mixed => [],
            writeGroupsOption: static function () use (&$writes): bool {
                ++$writes;

                return true;
            },
        );

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            headersPolicy: static fn (): SecurityHeadersPolicy => $policy,
            resolveHeaders: static function (bool $baselineEnabled, mixed $enabledGroupIds, bool $httpsReady) use (&$expectedCalls): array {
                $expectedCalls[] = [$baselineEnabled, $enabledGroupIds, $httpsReady];

                return SecurityHeadersPolicy::resolveHeaders($baselineEnabled, $enabledGroupIds, $httpsReady);
            },
            headersVerifier: static function () use (&$requests): array {
                ++$requests;

                return [];
            },
            httpsReady: static fn (): bool => false,
        );

        self::assertSame(1, $cli->headers());
        self::assertSame(0, $requests, 'No expected header means no HTTP request.');
        self::assertSame(0, $writes, 'Headers verification must not write an option.');
        self::assertSame([[false, [], false]], $expectedCalls);
        self::assertSame(['No Cerrojo security header is currently configured, so no request was made.'], $out['warning']);
        $this->assertNoOutputOn($out, 'line', 'success', 'error');
    }

    public function testHeadersReachableWithMatchesExitsZeroAndPrintsLines(): void
    {
        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $writes = 0;
        $expectedSeen = null;

        $policy = new SecurityHeadersPolicy(
            readOption: static fn (): bool => true,
            writeOption: static function () use (&$writes): bool {
                ++$writes;

                return true;
            },
            readGroupsOption: static fn (): mixed => ['framing'],
            writeGroupsOption: static function () use (&$writes): bool {
                ++$writes;

                return true;
            },
        );

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            headersPolicy: static fn (): SecurityHeadersPolicy => $policy,
            headersVerifier: static function (array $expectedHeaders) use (&$expectedSeen): array {
                $expectedSeen = $expectedHeaders;
                $entries = [];
                foreach ($expectedHeaders as $name => $value) {
                    $entries[$name] = ['expected' => $value, 'observed' => $value, 'state' => HeaderResponseVerifier::MATCHES];
                }

                return [
                    'reachable' => true,
                    'status' => 200,
                    'error' => '',
                    'url' => 'https://example.test/',
                    'checked_at' => 1_700_000_000,
                    'headers' => $entries,
                ];
            },
            httpsReady: static fn (): bool => true,
        );

        self::assertSame(0, $cli->headers());
        self::assertSame(0, $writes, 'Headers verification must not write an option.');
        self::assertSame([
            'X-Content-Type-Options' => 'nosniff',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'X-Frame-Options' => 'SAMEORIGIN',
        ], $expectedSeen);
        self::assertSame([
            'HTTP status: 200',
            'X-Content-Type-Options: matches (expected nosniff, observed nosniff)',
            'Referrer-Policy: matches (expected strict-origin-when-cross-origin, observed strict-origin-when-cross-origin)',
            'X-Frame-Options: matches (expected SAMEORIGIN, observed SAMEORIGIN)',
        ], $out['line']);
        $this->assertNoOutputOn($out, 'success', 'warning', 'error');
    }

    public function testHeadersMissingOrDifferentExitsOneAndPrintsTheState(): void
    {
        foreach ([
            HeaderResponseVerifier::MISSING => ['', 'missing'],
            HeaderResponseVerifier::DIFFERENT => ['DENY', 'different'],
        ] as $state => [$observed, $label]) {
            $out = $this->emptyOutput();
            $seams = $this->outputSeams($out);
            $policy = new SecurityHeadersPolicy(
                readOption: static fn (): bool => false,
                writeOption: static fn (): bool => true,
                readGroupsOption: static fn (): mixed => ['framing'],
                writeGroupsOption: static fn (): bool => true,
            );

            $cli = new CerrojoCli(
                line: $seams['line'],
                success: $seams['success'],
                warning: $seams['warning'],
                error: $seams['error'],
                headersPolicy: static fn (): SecurityHeadersPolicy => $policy,
                headersVerifier: static function (array $expectedHeaders) use ($state, $observed): array {
                    $entries = [];
                    foreach ($expectedHeaders as $name => $value) {
                        $entries[$name] = ['expected' => $value, 'observed' => $observed, 'state' => $state];
                    }

                    return [
                        'reachable' => true,
                        'status' => 200,
                        'error' => '',
                        'url' => 'https://example.test/',
                        'checked_at' => 1_700_000_000,
                        'headers' => $entries,
                    ];
                },
                httpsReady: static fn (): bool => false,
            );

            self::assertSame(1, $cli->headers());
            self::assertSame([
                'HTTP status: 200',
                'X-Frame-Options: ' . $label . ' (expected SAMEORIGIN, observed ' . $observed . ')',
            ], $out['line']);
            $this->assertNoOutputOn($out, 'success', 'warning', 'error');
        }
    }

    public function testHeadersUnreachablePrintsTheTransportErrorAndExitsOne(): void
    {
        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $policy = new SecurityHeadersPolicy(
            readOption: static fn (): bool => true,
            writeOption: static fn (): bool => true,
            readGroupsOption: static fn (): mixed => [],
            writeGroupsOption: static fn (): bool => true,
        );

        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            headersPolicy: static fn (): SecurityHeadersPolicy => $policy,
            headersVerifier: static fn (): array => [
                'reachable' => false,
                'status' => 0,
                'error' => 'Connection refused',
                'url' => 'https://example.test/',
                'checked_at' => 1_700_000_000,
                'headers' => [],
            ],
            httpsReady: static fn (): bool => true,
        );

        self::assertSame(1, $cli->headers());
        self::assertSame(['The verification request did not reach the site: Connection refused'], $out['error']);
        $this->assertNoOutputOn($out, 'line', 'success', 'warning');
    }

    public function testHeadersRespectsHttpsReadinessForTheHstsGroup(): void
    {
        $policy = new SecurityHeadersPolicy(
            readOption: static fn (): bool => false,
            writeOption: static fn (): bool => true,
            readGroupsOption: static fn (): mixed => ['hsts_trial'],
            writeGroupsOption: static fn (): bool => true,
        );

        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $requests = 0;
        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            headersPolicy: static fn (): SecurityHeadersPolicy => $policy,
            headersVerifier: static function () use (&$requests): array {
                ++$requests;

                return [];
            },
            httpsReady: static fn (): bool => false,
        );

        self::assertSame(1, $cli->headers(), 'HSTS is not emitted without HTTPS readiness, so nothing is requested.');
        self::assertSame(0, $requests);
        self::assertSame(['No Cerrojo security header is currently configured, so no request was made.'], $out['warning']);

        $out = $this->emptyOutput();
        $seams = $this->outputSeams($out);
        $expectedSeen = null;
        $cli = new CerrojoCli(
            line: $seams['line'],
            success: $seams['success'],
            warning: $seams['warning'],
            error: $seams['error'],
            headersPolicy: static fn (): SecurityHeadersPolicy => $policy,
            headersVerifier: static function (array $expectedHeaders) use (&$expectedSeen): array {
                $expectedSeen = $expectedHeaders;
                $entries = [];
                foreach ($expectedHeaders as $name => $value) {
                    $entries[$name] = ['expected' => $value, 'observed' => $value, 'state' => HeaderResponseVerifier::MATCHES];
                }

                return [
                    'reachable' => true,
                    'status' => 200,
                    'error' => '',
                    'url' => 'https://example.test/',
                    'checked_at' => 1_700_000_000,
                    'headers' => $entries,
                ];
            },
            httpsReady: static fn (): bool => true,
        );

        self::assertSame(0, $cli->headers());
        self::assertSame(['Strict-Transport-Security' => 'max-age=86400'], $expectedSeen);
        self::assertSame([
            'HTTP status: 200',
            'Strict-Transport-Security: matches (expected max-age=86400, observed max-age=86400)',
        ], $out['line']);
    }
}
