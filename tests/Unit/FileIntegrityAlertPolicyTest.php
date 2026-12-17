<?php

declare(strict_types=1);

namespace {
    // The policy renders its alert body through the plugin text domain. These
    // stubs return the English source, so an assertion here reads the string the
    // translator's catalogue keys on, not a translated one.
    if (! function_exists('__')) {
        function __(string $text, string $domain = 'default'): string { return $text; }
    }
    if (! function_exists('_n')) {
        function _n(string $single, string $plural, int $number, string $domain = 'default'): string { return $number === 1 ? $single : $plural; }
    }
}

namespace BastionSecurityWP\Tests\Unit {
use BastionSecurityWP\FileIntegrityBaseline;
use BastionSecurityWP\FileIntegrityScanner;
use BastionSecurityWP\Security\FileIntegrityAlertPolicy;
use BastionSecurityWP\Security\SuspiciousCodeHeuristic;
use PHPUnit\Framework\TestCase;

/**
 * The tripwire's decision layer: whether a capture is compared, whether an
 * already known change is reported again, and what a failure of the mail
 * transport does to the recorded outcome.
 */
final class FileIntegrityAlertPolicyTest extends TestCase
{
    private const HASH_A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const HASH_B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

    /** The documented stored-result key order, with the progress keys, the pending retries, the untrackable-path count and the enumerated-path count. */
    private const RESULT_KEYS = [
        'schema', 'status', 'checked_at', 'baseline_files', 'added', 'removed', 'changed',
        'notified', 'suppressed', 'hashed', 'remaining', 'pass_complete',
        'truncated', 'unreadable', 'skipped', 'findings', 'findings_total',
        'pending', 'untracked', 'enumerated', 'cause', 'cause_surfaces',
    ];

    /** @var array<string, mixed> */
    private array $store = [];

    public function testTheFirstCheckCapturesTheBaselineAndSendsNothing(): void
    {
        $mails = [];
        $policy = $this->policy(['plugins/a.php' => self::HASH_A], enabled: true, mails: $mails);

        $result = $policy->check();

        self::assertSame('baseline_created', $result['status']);
        self::assertSame(1, $result['baseline_files']);
        self::assertSame([], $mails, 'Seeding the baseline must not alert.');
        self::assertSame(['plugins/a.php' => self::HASH_A], $this->storedBaseline()['files']);
        self::assertSame(0, $result['changed']);
        self::assertSame(1, $result['hashed']);
        self::assertSame(0, $result['remaining']);
        self::assertTrue($result['pass_complete']);
    }

    public function testCheckReadsTheBaselineAndPassesItsStoredCursorIntoTheScanSeam(): void
    {
        $this->seedManifest(['plugins/kept.php' => self::HASH_A, 'plugins/watching.php' => null], 'plugins/kept.php');
        $store = &$this->store;

        $receivedCursors = [];
        $scan = static function (?string $cursor = null) use (&$receivedCursors): array {
            $receivedCursors[] = $cursor;

            // A rotation slice: only the second file is hashed this cycle.
            return [
                'files' => ['plugins/watching.php' => self::HASH_B],
                'paths' => ['plugins/kept.php', 'plugins/watching.php'],
                'total' => 2,
                'hashed' => 1,
                'remaining' => 1,
                'pass_complete' => false,
                'next_cursor' => 'plugins/watching.php',
                'bytes' => 10,
                'unreadable' => [],
                'skipped' => [],
                'failed_surfaces' => [],
            ];
        };

        $baseline = new FileIntegrityBaseline(
            readOption: static function () use (&$store): mixed {
                return $store[FileIntegrityBaseline::OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store): bool {
                $store[FileIntegrityBaseline::OPTION_NAME] = $value;

                return true;
            },
            clock: static fn (): int => 1_700_000_100,
            salt: self::signingSalt(),
        );
        $this->store[FileIntegrityAlertPolicy::OPTION_NAME] = [
            'schema' => 1,
            'enabled' => true,
            'recipients' => ['admin@example.test'],
            'known' => [],
        ];
        $policy = new FileIntegrityAlertPolicy(
            $baseline,
            $scan,
            readOption: static function (string $name) use (&$store): mixed {
                return $store[$name] ?? null;
            },
            writeOption: static function (string $name, array $value) use (&$store): bool {
                $store[$name] = $value;

                return true;
            },
            mail: static fn (array $to, string $subject, string $message): bool => true,
            clock: static fn (): int => 1_700_000_200,
        );

        $result = $policy->check();

        self::assertSame(['plugins/kept.php'], $receivedCursors, 'The seam call must carry the stored baseline cursor.');
        self::assertSame('checked', $result['status']);
        // The previous hash for watching.php was null (its first turn), so the
        // refreshed hash is its baseline integration, not a change.
        self::assertSame(0, $result['added']);
        self::assertSame(0, $result['removed']);
        self::assertSame(0, $result['changed']);
        self::assertSame(1, $result['hashed']);
        self::assertSame(1, $result['remaining']);
        self::assertFalse($result['pass_complete']);
        // The merged manifest keeps the unvisited hash and stores the new cursor.
        $stored = $this->storedBaseline();
        self::assertSame(['plugins/kept.php' => self::HASH_A, 'plugins/watching.php' => self::HASH_B], $stored['files']);
        self::assertSame('plugins/watching.php', $stored['cursor']);
    }

    public function testAChangedFileAlertsOnceWithThePathInTheMessage(): void
    {
        $mails = [];
        $policy = $this->policy(['plugins/a.php' => self::HASH_B], enabled: true, mails: $mails, baselineFiles: ['plugins/a.php' => self::HASH_A]);

        $result = $policy->check();

        self::assertSame('checked', $result['status']);
        self::assertSame(1, $result['changed']);
        self::assertSame(1, $result['notified']);
        self::assertSame(1, $result['hashed']);
        self::assertSame(0, $result['remaining']);
        self::assertTrue($result['pass_complete']);
        self::assertCount(1, $mails, 'One cycle sends one message, never one per file.');
        self::assertStringContainsString('plugins/a.php', $mails[0]['message']);
        self::assertStringContainsString('changed', $mails[0]['subject']);
        self::assertSame($result, $this->storedResult());
    }

    public function testTheSecondCheckReturnsToSilenceOnceTheManifestHasRolled(): void
    {
        $mails = [];
        $policy = $this->policy(['plugins/a.php' => self::HASH_B], enabled: true, mails: $mails, baselineFiles: ['plugins/a.php' => self::HASH_A]);

        $policy->check();
        $second = $policy->check();

        self::assertCount(1, $mails, 'One delivered change pages the administrator once.');
        // Under rotation the manifest rolls after every comparison cycle, so the
        // change's next turn recorded its hash and the delta returns to silence.
        // Suppression of an acknowledged change is pinned by
        // testAnAcknowledgedChangeNeverAlerts.
        self::assertSame(0, $second['changed']);
        self::assertSame(0, $second['notified']);
        self::assertTrue($policy->isKnown('plugins/a.php', self::HASH_B), 'The delivered alert was recorded as known.');
    }

    public function testAnAcknowledgedChangeNeverAlerts(): void
    {
        $mails = [];
        $policy = $this->policy(['plugins/a.php' => self::HASH_B], enabled: true, mails: $mails, baselineFiles: ['plugins/a.php' => self::HASH_A]);

        self::assertSame('acknowledged', $policy->acknowledge(['plugins/a.php' => self::HASH_B]));

        $result = $policy->check();

        self::assertSame([], $mails, 'An acknowledged change must never email.');
        self::assertSame(1, $result['suppressed']);
        self::assertSame(0, $result['notified']);
    }

    public function testTheKnownListIsBoundedSoAnAttackCannotGrowTheOption(): void
    {
        $findings = [];
        for ($index = 0; $index <= FileIntegrityAlertPolicy::MAX_KNOWN; ++$index) {
            $findings['plugins/f' . $index . '.php'] = self::HASH_A;
        }

        $mails = [];
        $policy = $this->policy([], enabled: true, mails: $mails);

        $policy->acknowledge($findings);

        self::assertSame(FileIntegrityAlertPolicy::MAX_KNOWN, $policy->state()['known']);
        self::assertFalse($policy->isKnown('plugins/f0.php', self::HASH_A), 'The oldest entry is evicted first.');
        self::assertTrue($policy->isKnown('plugins/f' . FileIntegrityAlertPolicy::MAX_KNOWN . '.php', self::HASH_A));
    }

    public function testADisabledPolicyRecordsTheChangeWithoutEmailing(): void
    {
        $mails = [];
        $policy = $this->policy(['plugins/a.php' => self::HASH_B], enabled: false, mails: $mails, baselineFiles: ['plugins/a.php' => self::HASH_A]);

        $result = $policy->check();

        self::assertSame([], $mails);
        self::assertSame(1, $result['changed']);
        self::assertSame(0, $result['notified']);
        self::assertSame(
            ['plugins/a.php' => self::HASH_B],
            $this->storedBaseline()['files'],
            'With alerting off there is no alert to retry: withholding the roll would freeze the rotation forever. The change is recorded in the cycle result instead.',
        );
    }

    public function testConfigurationReportsWhatItDidInsteadOfClaimingSuccess(): void
    {
        $mails = [];
        $policy = $this->policy([], enabled: false, mails: $mails);

        self::assertSame('recipients_required', $policy->setConfiguration(true, '   '));
        self::assertSame('invalid_recipients', $policy->setConfiguration(true, 'a@example.test, not-an-email'), 'One invalid entry must reject the write instead of silently dropping the address.');
        self::assertSame([], $policy->state()['recipients'], 'A rejected write must store nothing.');
        self::assertSame('enabled', $policy->setConfiguration(true, "a@example.test\nc@example.test"), 'The panel and README document newline separated recipients, so they must be accepted.');
        self::assertSame(['a@example.test', 'c@example.test'], $policy->state()['recipients']);
        self::assertSame('unchanged', $policy->setConfiguration(true, 'a@example.test,c@example.test'));
        self::assertSame('disabled', $policy->setConfiguration(false, 'a@example.test'));

        $failing = $this->policy([], enabled: false, mails: $mails, writeConfig: false);
        self::assertSame('write_failed', $failing->setConfiguration(true, 'a@example.test'));
    }

    public function testAWriteThatReportsNoChangeIsStillASuccessfulForget(): void
    {
        $mails = [];
        $policy = $this->policy([], enabled: true, mails: $mails);
        $policy->acknowledge(['plugins/a.php' => self::HASH_A]);

        $store = &$this->store;
        $noop = new FileIntegrityAlertPolicy(
            new FileIntegrityBaseline(clock: static fn (): int => 1_700_000_000),
            static fn (): array => [],
            readOption: static function (string $name) use (&$store): mixed {
                return $store[$name] ?? null;
            },
            writeOption: static function (string $name, array $value) use (&$store): bool {
                $store[$name] = $value;

                return false;
            },
            mail: static fn (array $to, string $subject, string $message): bool => true,
            clock: static fn (): int => 1_700_000_200,
        );

        self::assertSame('cleared', $noop->clearAcknowledgements(), 'update_option() reporting "nothing to change" is not a failure.');
    }

    public function testACorruptedStoredResultIsReportedAsAbsentInsteadOfTrusted(): void
    {
        $mails = [];
        $policy = $this->policy([], enabled: true, mails: $mails);
        $policy->check();

        $stored = $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME];
        self::assertIsArray($stored);
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = array_reverse($stored, true);
        self::assertNull($policy->lastResult(), 'Wrong key order must read as no result.');

        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = array_merge($stored, ['schema' => 99]);
        self::assertNull($policy->lastResult(), 'An unknown schema must read as no result.');
    }

    public function testEveryStoredResultCarriesTheProgressKeysInOrder(): void
    {
        $mails = [];
        $policy = $this->policy([], enabled: true, mails: $mails);
        $policy->check(); // the default seam scans cleanly, so this first check seeds the baseline

        $stored = $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] ?? null;
        self::assertIsArray($stored);
        self::assertSame('baseline_created', $stored['status'], 'The default seam scans cleanly, so the first check seeds the baseline.');
        self::assertSame(self::RESULT_KEYS, array_keys($stored), 'Every construction site must carry the progress keys in the documented order.');
        self::assertSame(0, $stored['hashed'], 'The seeded enumeration hashed nothing.');
        self::assertSame(0, $stored['remaining']);
        self::assertTrue($stored['pass_complete']);
    }

    public function testLastResultAcceptsASchemaOneShapeAndFillsTheProgressKeys(): void
    {
        $mails = [];
        $policy = $this->policy([], enabled: true, mails: $mails);
        $policy->check();

        $stored = $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME];
        self::assertIsArray($stored);
        // Downgrade the stored copy to the pre-rotation shape: schema 1, no
        // progress keys, in the legacy key order.
        $legacy = $stored;
        foreach (['hashed', 'remaining', 'pass_complete', 'pending', 'untracked', 'enumerated', 'cause', 'cause_surfaces'] as $key) {
            unset($legacy[$key]);
        }
        $legacy['schema'] = 1;
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $legacy;

        $result = $policy->lastResult();

        self::assertIsArray($result, 'A schema-1 result must upgrade instead of blanking the panel section.');
        self::assertSame(0, $result['hashed']);
        self::assertSame(0, $result['remaining']);
        self::assertFalse($result['pass_complete']);
        self::assertSame([], $result['pending'], 'A schema-1 result reads with an empty pending list.');
        self::assertSame(0, $result['untracked']);
        self::assertSame(0, $result['enumerated']);
        self::assertSame(self::RESULT_KEYS, array_keys($result), 'The upgraded result must carry the new key order.');
    }

    public function testLastResultRejectsATamperedProgressKey(): void
    {
        $mails = [];
        $policy = $this->policy([], enabled: true, mails: $mails);
        $policy->check();

        $stored = $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME];
        self::assertIsArray($stored);
        self::assertSame(5, $stored['schema'], 'The stored schema moved to 5 with the refusal cause and its surfaces.');

        $tampered = $stored;
        $tampered['hashed'] = -1;
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $tampered;
        self::assertNull($policy->lastResult(), 'A negative progress count is tampering.');

        $tampered = $stored;
        $tampered['pass_complete'] = 1;
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $tampered;
        self::assertNull($policy->lastResult(), 'A non-boolean completion flag is tampering.');

        $tampered = $stored;
        $tampered['remaining'] = '2';
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $tampered;
        self::assertNull($policy->lastResult());

        $tampered = $stored;
        $tampered['extra'] = true;
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $tampered;
        self::assertNull($policy->lastResult(), 'An unknown key next to the new ones is tampering.');
    }

    public function testIncompleteCoverageReachesBothTheResultAndTheMessage(): void
    {
        $mails = [];
        // A footprint-guarded manifest: 10000 stored paths of a real 10001-path
        // site, so the stored `truncated` flag is a valid shape, and the panel
        // reports bounded coverage instead of a clean result.
        $keys = array_map(static fn (int $index): string => sprintf('plugins/r-%05d.php', $index), range(1, 10001));
        // One signed capture of the complete 10001-path site: the footprint
        // guard cuts the written manifest to its first 10000 sorted paths and
        // leaves `truncated => true, total => 10001`, the exact shape the
        // former raw seed described.
        $allFiles = [];
        foreach ($keys as $key) {
            $allFiles[$key] = self::HASH_A;
        }

        $this->seedManifest($allFiles, $keys[4999]);
        $this->store[FileIntegrityAlertPolicy::OPTION_NAME] = [
            'schema' => 1,
            'enabled' => true,
            'recipients' => ['admin@example.test'],
            'known' => [],
        ];
        $store = &$this->store;

        $baseline = new FileIntegrityBaseline(
            readOption: static function () use (&$store): mixed {
                return $store[FileIntegrityBaseline::OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store): bool {
                $store[FileIntegrityBaseline::OPTION_NAME] = $value;

                return true;
            },
            salt: self::signingSalt(),
        );
        $scan = [
            'files' => ['plugins/r-05000.php' => self::HASH_B],
            'paths' => $keys,
            'total' => 10001,
            'hashed' => 1,
            'remaining' => 10000,
            'pass_complete' => false,
            'next_cursor' => $keys[4999],
            'bytes' => 0,
            'failed_surfaces' => [],
            'unreadable' => ['plugins/locked.php'],
            'skipped' => ['plugins/huge.php'],
        ];

        $policy = new FileIntegrityAlertPolicy(
            $baseline,
            static function (?string $cursor = null) use ($scan): array {
                return $scan;
            },
            readOption: static function (string $name) use (&$store): mixed {
                return $store[$name] ?? null;
            },
            writeOption: static function (string $name, array $value) use (&$store): bool {
                $store[$name] = $value;

                return true;
            },
            mail: static function (array $to, string $subject, string $message) use (&$mails): bool {
                $mails[] = ['to' => $to, 'subject' => $subject, 'message' => $message];

                return true;
            },
            clock: static fn (): int => 1_700_000_200,
        );

        $result = $policy->check();

        self::assertTrue($result['truncated'], 'Bounded coverage comes from the footprint guard in the stored manifest.');
        self::assertSame(1, $result['unreadable']);
        self::assertSame(1, $result['skipped']);
        self::assertSame('checked', $result['status']);
        self::assertSame(1, $result['changed'], 'The path whose turn it was this cycle and whose hash differed is a change.');
        self::assertSame(0, $result['added'], 'A path beyond the storable footprint is never reported added: it cannot be held by the manifest, so it would flap in as an unacknowledgeable addition on every cycle.');
        self::assertSame(1, $result['untracked'], 'The untrackable count stays available to the panel.');
        self::assertStringContainsString('incomplete', $mails[0]['message']);
        self::assertStringContainsString('plugins/locked.php', $mails[0]['message']);
        self::assertSame($result, $this->storedResult());
    }

    public function testAMovementBeyondTheStorableFootprintIsNeverReportedNeverAlertedAndNeverFlaps(): void
    {
        // A manifest at the footprint guard plus an enumeration that overflows
        // it: the new path sorts beyond the first MAX_PATHS keys of the merged
        // manifest, so the manifest cannot hold it and it must never flap in as
        // an unacknowledgeable addition on every cycle.
        $keys = array_map(static fn (int $index): string => sprintf('plugins/r-%05d.php', $index), range(1, FileIntegrityBaseline::MAX_PATHS));
        $previousFiles = [];
        foreach ($keys as $key) {
            $previousFiles[$key] = self::HASH_A;
        }

        $mails = [];
        $policy = $this->policy(
            ['plugins/r-00001.php' => self::HASH_B],
            true,
            $mails,
            $previousFiles,
            [
                'paths' => [...$keys, 'plugins/zzz-beyond.php'],
                'total' => FileIntegrityBaseline::MAX_PATHS + 1,
                'hashed' => 1,
                'remaining' => FileIntegrityBaseline::MAX_PATHS,
                'pass_complete' => false,
                'next_cursor' => 'plugins/r-00001.php',
            ],
        );

        $result = $policy->check();

        self::assertSame(1, $result['changed'], 'A movement inside the storable set is still reported.');
        self::assertSame(0, $result['added'], 'A path the manifest cannot store is never reported added.');
        self::assertSame(1, $result['findings_total'], 'The findings list and its count stay in agreement.');
        self::assertStringContainsString('plugins/r-00001.php', $mails[0]['message']);
        self::assertStringNotContainsString('zzz-beyond', $mails[0]['message'], 'A movement outside the storable set is never alerted.');
        self::assertTrue($result['truncated'], 'The footprint guard still reports bounded coverage.');
        self::assertSame(1, $result['untracked'], 'The count of watched paths that cannot be tracked is available to the panel.');

        $second = $policy->check();

        self::assertSame(0, $second['added'], 'The untrackable path must not flap back in on the next cycle.');
        self::assertCount(1, $mails, 'The untrackable path must never alert.');
        self::assertSame(
            self::HASH_B,
            $this->storedBaseline()['files']['plugins/r-00001.php'],
            'The storable movement still rolled into the manifest.',
        );
        self::assertArrayNotHasKey('plugins/zzz-beyond.php', $this->storedBaseline()['files']);
    }

    public function testAPartiallyEnumeratedCaptureIsNeverComparedAgainstTheBaseline(): void
    {
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_A],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A, 'plugins/b.php' => self::HASH_B],
            scanExtra: ['failed_surfaces' => ['themes']],
        );

        $result = $policy->check();

        self::assertSame('scan_unavailable', $result['status']);
        self::assertSame(0, $result['removed'], 'A surface that could not be enumerated is not a set of removals.');
        self::assertSame(0, $result['changed']);
        self::assertSame([], $mails, 'A partial capture must never alert.');
    }

    public function testAFailedTransportIsRecordedAndNeverThrows(): void
    {
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            scanExtra: ['next_cursor' => 'plugins/a.php'],
            mailResult: false,
        );

        $result = $policy->check();

        self::assertSame('mail_failed', $result['status']);
        self::assertSame(0, $result['notified']);
        self::assertSame(1, $result['changed']);
        self::assertSame(
            [['path' => 'plugins/a.php', 'change' => 'changed', 'hash' => self::HASH_B]],
            $result['pending'],
            'The undelivered finding is kept pending in the stored result so the next cycle can retry it.',
        );
        self::assertSame(
            ['plugins/a.php' => self::HASH_B],
            $this->storedBaseline()['files'],
            'The roll is never withheld: the manifest rolls even when the mail transport fails, or the cursor freezes for the whole outage.',
        );
        self::assertSame('plugins/a.php', $this->storedBaseline()['cursor'], 'The rotation cursor advances during the outage.');
    }

    public function testAnUndeliveredFindingIsKeptPendingRetriedOnRecoveryAndClearedOnDelivery(): void
    {
        $store = &$this->store;
        $this->seedManifest(['plugins/a.php' => self::HASH_A]);
        $this->store[FileIntegrityAlertPolicy::OPTION_NAME] = [
            'schema' => 1,
            'enabled' => true,
            'recipients' => ['admin@example.test'],
            'known' => [],
        ];

        $baseline = new FileIntegrityBaseline(
            readOption: static function () use (&$store): mixed {
                return $store[FileIntegrityBaseline::OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store): bool {
                $store[FileIntegrityBaseline::OPTION_NAME] = $value;

                return true;
            },
            clock: static fn (): int => 1_700_000_100,
            salt: self::signingSalt(),
        );

        $scan = [
            'files' => ['plugins/a.php' => self::HASH_B],
            'paths' => ['plugins/a.php'],
            'total' => 1,
            'hashed' => 1,
            'remaining' => 0,
            'pass_complete' => true,
            'next_cursor' => 'plugins/a.php',
            'bytes' => 10,
            'unreadable' => [],
            'skipped' => [],
            'failed_surfaces' => [],
        ];

        $mails = [];
        $mailFails = true;
        $policy = new FileIntegrityAlertPolicy(
            $baseline,
            static fn (): array => $scan,
            readOption: static function (string $name) use (&$store): mixed {
                return $store[$name] ?? null;
            },
            writeOption: static function (string $name, array $value) use (&$store): bool {
                $store[$name] = $value;

                return true;
            },
            mail: static function (array $to, string $subject, string $message) use (&$mails, &$mailFails): bool {
                $mails[] = ['to' => $to, 'subject' => $subject, 'message' => $message];

                return ! $mailFails;
            },
            clock: static fn (): int => 1_700_000_200,
        );

        $first = $policy->check();

        self::assertSame('mail_failed', $first['status']);
        self::assertSame(0, $first['notified'], 'The first attempt did not deliver, so nothing was reported as sent.');
        self::assertSame(
            [['path' => 'plugins/a.php', 'change' => 'changed', 'hash' => self::HASH_B]],
            $first['pending'],
            'The undelivered finding is kept pending, not dropped and not silenced.',
        );
        self::assertSame(
            ['plugins/a.php' => self::HASH_B],
            $this->storedBaseline()['files'],
            'The manifest rolls during the outage so the rotation keeps advancing.',
        );

        // The transport recovers: the pending finding is retried and alerts exactly once.
        $mailFails = false;
        $second = $policy->check();

        self::assertSame('checked', $second['status']);
        self::assertSame(1, $second['notified'], 'The retried finding is the one that delivered.');
        self::assertCount(2, $mails, 'The retry is the second attempt, not a second alert for the same finding.');
        self::assertSame([], $second['pending'], 'A delivered cycle must not leave anything pending.');
        self::assertTrue($policy->isKnown('plugins/a.php', self::HASH_B), 'The delivered retry was recorded as known.');

        $third = $policy->check();

        self::assertSame(0, $third['changed']);
        self::assertSame([], $third['pending']);
        self::assertCount(2, $mails, 'The delivered finding never alerts again.');
    }

    public function testPendingIsBoundedByTheListedFindingsBoundAndDedupedByFingerprint(): void
    {
        $keys = array_map(static fn (int $index): string => sprintf('plugins/r-%02d.php', $index), range(1, 60));
        $baselineFiles = [];
        $scanFiles = [];
        foreach ($keys as $key) {
            $baselineFiles[$key] = self::HASH_A;
            $scanFiles[$key] = self::HASH_B;
        }

        $mails = [];
        $policy = $this->policy($scanFiles, true, $mails, $baselineFiles, ['next_cursor' => 'plugins/r-60.php'], mailResult: false);

        $first = $policy->check();

        self::assertSame('mail_failed', $first['status']);
        self::assertSame(FileIntegrityAlertPolicy::MAX_LISTED_FINDINGS, count($first['pending']), 'The pending list is bounded by MAX_LISTED_FINDINGS.');
        $fingerprints = array_map(
            static fn (array $finding): string => $finding['path'] . '|' . $finding['hash'],
            $first['pending'],
        );
        self::assertCount(
            count($fingerprints),
            array_unique($fingerprints),
            'The pending list is deduplicated by fingerprint.',
        );

        // The manifest rolled during the first failure, so the second cycle has
        // no fresh movements; the pending list must survive without duplicates
        // instead of growing on every failed retry.
        $second = $policy->check();

        self::assertSame('mail_failed', $second['status']);
        self::assertSame(FileIntegrityAlertPolicy::MAX_LISTED_FINDINGS, count($second['pending']));
        $secondFingerprints = array_map(
            static fn (array $finding): string => $finding['path'] . '|' . $finding['hash'],
            $second['pending'],
        );
        self::assertSame($fingerprints, $secondFingerprints, 'The retry keeps the same undelivered findings, without duplicates.');
        self::assertCount(2, $mails, 'Two failed cycles attempted exactly two mails.');
    }

    public function testAPendingFindingStopsRetryingOnceAcknowledged(): void
    {
        $store = &$this->store;
        $this->seedManifest(['plugins/a.php' => self::HASH_A]);
        $this->store[FileIntegrityAlertPolicy::OPTION_NAME] = [
            'schema' => 1,
            'enabled' => true,
            'recipients' => ['admin@example.test'],
            'known' => [],
        ];

        $baseline = new FileIntegrityBaseline(
            readOption: static function () use (&$store): mixed {
                return $store[FileIntegrityBaseline::OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store): bool {
                $store[FileIntegrityBaseline::OPTION_NAME] = $value;

                return true;
            },
            clock: static fn (): int => 1_700_000_100,
            salt: self::signingSalt(),
        );

        $scan = [
            'files' => ['plugins/a.php' => self::HASH_B],
            'paths' => ['plugins/a.php'],
            'total' => 1,
            'hashed' => 1,
            'remaining' => 0,
            'pass_complete' => true,
            'next_cursor' => 'plugins/a.php',
            'bytes' => 10,
            'unreadable' => [],
            'skipped' => [],
            'failed_surfaces' => [],
        ];

        $mails = [];
        $mailFails = true;
        $policy = new FileIntegrityAlertPolicy(
            $baseline,
            static fn (): array => $scan,
            readOption: static function (string $name) use (&$store): mixed {
                return $store[$name] ?? null;
            },
            writeOption: static function (string $name, array $value) use (&$store): bool {
                $store[$name] = $value;

                return true;
            },
            mail: static function (array $to, string $subject, string $message) use (&$mails, &$mailFails): bool {
                $mails[] = ['subject' => $subject];

                return ! $mailFails;
            },
            clock: static fn (): int => 1_700_000_200,
        );

        $first = $policy->check();
        self::assertSame('mail_failed', $first['status']);
        self::assertSame(
            [['path' => 'plugins/a.php', 'change' => 'changed', 'hash' => self::HASH_B]],
            $first['pending'],
        );

        self::assertSame('acknowledged', $policy->acknowledge(['plugins/a.php' => self::HASH_B]));

        $mailFails = false;
        $second = $policy->check();

        self::assertSame('checked', $second['status'], 'The acknowledged finding is no longer a retry candidate.');
        self::assertSame([], $second['pending'], 'Acknowledging clears the pending entry.');
        self::assertCount(1, $mails, 'The acknowledged finding never alerts again.');
        self::assertSame(1, $second['suppressed'], 'The acknowledged finding is reported as suppressed, not as lost.');
    }

    public function testLastResultUpgradesASchemaTwoStoredResultWithAnEmptyPendingList(): void
    {
        $mails = [];
        $policy = $this->policy([], enabled: true, mails: $mails);
        $policy->check();

        $stored = $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME];
        self::assertIsArray($stored);
        // Downgrade the stored copy to the schema-2 shape: the result predates
        // the pending and footprint-count keys but carries the progress keys.
        $legacy = $stored;
        foreach (['pending', 'untracked', 'enumerated', 'cause', 'cause_surfaces'] as $key) {
            unset($legacy[$key]);
        }
        $legacy['schema'] = 2;
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $legacy;

        $result = $policy->lastResult();

        self::assertIsArray($result, 'A schema-2 result must upgrade instead of blanking the panel section.');
        self::assertSame([], $result['pending'], 'A result that predates pending reads with an empty pending list.');
        self::assertSame(0, $result['untracked']);
        self::assertSame(0, $result['enumerated']);
    }

    public function testTheSameChangeAlertsAgainAfterTheAcknowledgementIsCleared(): void
    {
        $mails = [];
        $policy = $this->policy(['plugins/a.php' => self::HASH_B], enabled: true, mails: $mails, baselineFiles: ['plugins/a.php' => self::HASH_A]);

        $policy->acknowledge(['plugins/a.php' => self::HASH_B]);
        self::assertSame('cleared', $policy->clearAcknowledgements());

        $result = $policy->check();

        self::assertCount(1, $mails);
        self::assertSame(1, $result['notified']);
    }

    /**
     * @param array<string, string> $scanFiles
     * @param list<array{to: mixed, subject: string, message: string}> $mails
     * @param array<string, string>|null $baselineFiles
     * @param array<string, mixed> $scanExtra
     */
    public function testADisabledPolicyStillRollsTheManifestSoRotationAdvances(): void
    {
        $mails = [];
        $baseline = ['plugins/a.php' => str_repeat('a', 64)];
        $scan = ['plugins/a.php' => str_repeat('b', 64)];

        $policy = $this->policy($scan, false, $mails, $baseline, ['next_cursor' => 'plugins/a.php']);
        $result = $policy->check();

        self::assertSame('checked', $result['status']);
        self::assertSame([], $mails, 'Alerting is off, so nothing may be emailed.');
        self::assertSame(
            str_repeat('b', 64),
            $this->storedBaseline()['files']['plugins/a.php'],
            'A cycle with no alert to retry must still roll the manifest, or the rotation freezes.',
        );
        self::assertSame('plugins/a.php', $this->storedBaseline()['cursor']);

        $second = $policy->check();
        self::assertSame(0, $second['changed'], 'The rolled manifest must absorb the change instead of reporting it forever.');
    }

    public function testAScanWithoutAPathSetIsRefusedInsteadOfCompared(): void
    {
        $mails = [];
        $baseline = ['plugins/a.php' => str_repeat('a', 64), 'plugins/b.php' => str_repeat('c', 64)];

        $policy = $this->policy(['plugins/a.php' => str_repeat('a', 64)], true, $mails, $baseline, ['paths' => null]);
        $result = $policy->check();

        self::assertSame('scan_unavailable', $result['status']);
        self::assertSame(0, $result['removed'], 'A scan that cannot name every watched path must never be read as a mass removal.');
        self::assertSame([], $mails);
        self::assertSame(
            str_repeat('c', 64),
            $this->storedBaseline()['files']['plugins/b.php'],
            'A refused cycle must leave the manifest exactly as it was.',
        );
    }

    public function testAnAddedPathWhoseTurnHasNotComeIsListedWithoutAHash(): void
    {
        $mails = [];
        $baseline = ['plugins/a.php' => str_repeat('a', 64)];

        $policy = $this->policy(
            ['plugins/a.php' => str_repeat('a', 64)],
            true,
            $mails,
            $baseline,
            [
                'paths' => ['plugins/a.php', 'plugins/new.php'],
                'total' => 2,
                'hashed' => 1,
                'remaining' => 1,
                'pass_complete' => false,
                'next_cursor' => 'plugins/a.php',
            ],
        );
        $result = $policy->check();

        self::assertSame(1, $result['added']);
        self::assertSame(1, $result['findings_total']);
        self::assertCount(1, $result['findings'], 'The listed findings must agree with findings_total, or the panel misstates the count.');
        self::assertSame('plugins/new.php', $result['findings'][0]['path']);
        self::assertSame('', $result['findings'][0]['hash']);
        self::assertNotNull($policy->lastResult(), 'A listed addition with no hash yet must still read back from storage.');
    }

    public function testARemovalOfAPathThatWasNeverHashedIsReportedAndStillReadsBack(): void
    {
        $store = &$this->store;
        // Cycle 1 seeds a null-hash path; cycle 2's enumeration no longer names it.
        $scan = static function () use (&$store): array {
            $seeded = isset($store[FileIntegrityBaseline::OPTION_NAME]);

            return [
                'files' => ['plugins/a.php' => self::HASH_A],
                'paths' => $seeded ? ['plugins/a.php'] : ['plugins/a.php', 'plugins/new.php'],
                'hashed' => 1,
                'remaining' => $seeded ? 0 : 1,
                'pass_complete' => $seeded,
            ];
        };
        $baseline = new FileIntegrityBaseline(
            readOption: static function () use (&$store): mixed {
                return $store[FileIntegrityBaseline::OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store): bool {
                $store[FileIntegrityBaseline::OPTION_NAME] = $value;
                return true;
            },
            clock: static fn (): int => 1_700_000_100,
            salt: self::signingSalt(),
        );
        $policy = new FileIntegrityAlertPolicy(
            $baseline,
            $scan,
            readOption: static function (string $name) use (&$store): mixed {
                return $store[$name] ?? null;
            },
            writeOption: static function (string $name, array $value) use (&$store): bool {
                $store[$name] = $value;
                return true;
            },
            mail: static fn (array $to, string $subject, string $message): bool => true,
            clock: static fn (): int => 1_700_000_200,
        );

        $seed = $policy->check();
        self::assertSame('baseline_created', $seed['status']);
        self::assertSame(['plugins/a.php' => self::HASH_A, 'plugins/new.php' => null], $this->storedBaseline()['files']);

        $result = $policy->check();
        self::assertSame(1, $result['removed'], 'A path watched with a null hash must still be reported as removed.');
        self::assertSame(['path' => 'plugins/new.php', 'change' => 'removed', 'hash' => '', 'signals' => []], $result['findings'][0]);
        self::assertNotNull($policy->lastResult(), 'A removal without a hash must still read back from storage.');
    }

    public function testAnEmptyEnumerationAgainstAStoredManifestIsRefusedAndTheCaptureIsKept(): void
    {
        $mails = [];
        $policy = $this->policy([], true, $mails, ['plugins/a.php' => self::HASH_A]);
        $before = $this->storedBaseline();
        $result = $policy->check();

        self::assertSame('scan_unavailable', $result['status'], 'An empty enumeration against a stored manifest cannot be a total removal.');
        self::assertSame($before, $this->storedBaseline(), 'A refused cycle must leave the manifest byte-identical.');
        self::assertSame([], $mails, 'A refused cycle must never alert.');
        // A genuinely empty first run still seeds normally.
        $this->store = [];
        $mails = [];
        $seeding = $this->policy([], false, $mails);
        self::assertSame('baseline_created', $seeding->check()['status']);
    }

    public function testTheEmptyEnumerationRefusalReportsTheCountsTheRefusedScanCarried(): void
    {
        $mails = [];
        $policy = $this->policy(
            [],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A],
            ['unreadable' => ['plugins/locked.php', 'plugins/maybe.php'], 'skipped' => ['plugins/huge.php']],
        );

        $result = $policy->check();

        self::assertSame('scan_unavailable', $result['status']);
        self::assertSame(2, $result['unreadable'], 'The refused capture\'s counts must be reported, exactly like the sibling missing-`paths` refusal.');
        self::assertSame(1, $result['skipped']);
        self::assertSame(0, $result['removed'], 'The refused evidence must never be read as removals.');
        self::assertSame([], $mails, 'A refused cycle must never alert.');
    }

    public function testAnEmptyEnumerationOfExistingSelectedSurfacesReportsTheTotalWipeAsRemovals(): void
    {
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins'];
        $policy = $this->policy(
            [],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A, 'plugins/never-hash.php' => null],
            [
                'paths' => [],
                'total' => 0,
                'hashed' => 0,
                'remaining' => 0,
                'pass_complete' => true,
                'next_cursor' => null,
                'surfaces' => ['plugins' => ['total' => 0, 'hashed' => 0, 'exists' => true]],
            ],
        );

        $result = $policy->check();

        self::assertSame('checked', $result['status'], 'A wipe with every selected surface present is reported, not refused.');
        self::assertSame(2, $result['removed'], 'Every stored entry of the selected surfaces is reported as removed.');
        self::assertSame(0, $result['added']);
        self::assertSame(2, $result['findings_total']);
        self::assertSame([
            ['path' => 'plugins/a.php', 'change' => 'removed', 'hash' => self::HASH_A, 'signals' => []],
            ['path' => 'plugins/never-hash.php', 'change' => 'removed', 'hash' => '', 'signals' => []],
        ], $result['findings'], 'Never-hashed content keeps the existing empty placeholder.');
        self::assertSame(0, $result['enumerated'], 'The count of enumerated watched paths is available to the panel.');
        self::assertSame([], $this->storedBaseline()['files'], 'The wipe is stored: the manifest matches what the enumeration proved.');
        self::assertStringContainsString('plugins/never-hash.php', $mails[0]['message'], 'A wipe alerts like any other movement.');
    }

    public function testAnEnumerationReportingEverySelectedSurfaceAbsentIsStillRefused(): void
    {
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins'];
        $policy = $this->policy(
            [],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A],
            [
                'paths' => [],
                'total' => 0,
                'hashed' => 0,
                'remaining' => 0,
                'pass_complete' => true,
                'surfaces' => ['plugins' => ['total' => 0, 'hashed' => 0, 'exists' => false]],
            ],
        );

        $before = $this->storedBaseline();
        $result = $policy->check();

        self::assertSame('scan_unavailable', $result['status'], 'An absent surface cannot prove that its entries are gone.');
        self::assertSame(0, $result['removed'], 'An absent surface is not a wipe.');
        self::assertSame($before, $this->storedBaseline(), 'A refused cycle must leave the manifest byte-identical.');
        self::assertSame([], $mails, 'A refused cycle must never alert.');
    }

    public function testAWipeWhereASurfaceThrewOrIsAbsentWhileHoldingEntriesIsRefused(): void
    {
        // A surface can report exists=true while its walk threw, or a selected
        // surface can be absent while the manifest holds its entries. Neither
        // state proves that the paths are gone, so the refuse-instead-of-compare
        // rule stands.
        $mails = [];
        $threw = $this->policy(
            [],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A],
            [
                'paths' => [],
                'total' => 0,
                'hashed' => 0,
                'remaining' => 0,
                'pass_complete' => true,
                'surfaces' => ['plugins' => ['total' => 0, 'hashed' => 0, 'exists' => true]],
                'failed_surfaces' => ['themes'],
            ],
        );

        $before = $this->storedBaseline();
        $result = $threw->check();

        self::assertSame('scan_unavailable', $result['status'], 'A surface that threw keeps the existing refusal.');
        self::assertSame($before, $this->storedBaseline());
        self::assertSame([], $mails);

        $mails = [];
        $absentWithEntries = $this->policy(
            [],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A, 'themes/gone.php' => self::HASH_B],
            [
                'paths' => [],
                'total' => 0,
                'hashed' => 0,
                'remaining' => 0,
                'pass_complete' => true,
                'surfaces' => [
                    'plugins' => ['total' => 0, 'hashed' => 0, 'exists' => true],
                    'mu-plugins' => ['total' => 0, 'hashed' => 0, 'exists' => false],
                    'themes' => ['total' => 0, 'hashed' => 0, 'exists' => false],
                ],
            ],
        );

        $before = $this->storedBaseline();
        $result = $absentWithEntries->check();

        self::assertSame('scan_unavailable', $result['status'], 'A selected surface that is absent while holding entries cannot be read as wiped.');
        self::assertSame(0, $result['removed'], 'Entries of a surface that is absent or threw are never reported removed.');
        self::assertSame($before, $this->storedBaseline());
        self::assertSame([], $mails);
    }

    /**
     * @param array<string, string> $scanFiles
     * @param list<array{to: mixed, subject: string, message: string}> $mails
     * @param array<string, string>|null $baselineFiles
     * @param array<string, mixed> $scanExtra
     */
    public function testAFrozenManifestAtTheFootprintGuardIsReportedAsBoundedCoverage(): void
    {
        // The written manifest is the selected surfaces' enumeration plus the
        // frozen entries of the unselected ones, so the footprint guard has to be
        // judged on that total: a cut manifest must never read as complete.
        $mails = [];
        $frozen = [];
        for ($i = 0; $i < FileIntegrityBaseline::MAX_PATHS; ++$i) {
            $frozen[sprintf('themes/t%05d.php', $i)] = str_repeat('a', 64);
        }

        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins'];

        $policy = $this->policy(
            ['plugins/p.php' => str_repeat('b', 64)],
            false,
            $mails,
            $frozen,
            ['paths' => ['plugins/p.php'], 'total' => 1, 'hashed' => 1, 'remaining' => 0, 'pass_complete' => true, 'next_cursor' => 'plugins/p.php'],
        );
        $result = $policy->check();

        self::assertSame(1, $result['added'], 'The selected surface has no stored entry for that path.');
        self::assertTrue($result['truncated'], 'The written manifest exceeds the footprint guard even though the enumeration does not.');
    }

    public function testWatchingASurfaceForTheFirstTimeAbsorbsItsExistingFilesWithoutAdditions(): void
    {
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins', 'themes'];
        $this->seedManifest(['plugins/old.php' => self::HASH_A], null, 1_700_000_000, ['plugins']);

        $policy = $this->policy(
            ['plugins/old.php' => self::HASH_A, 'themes/one.php' => self::HASH_A, 'themes/two.php' => self::HASH_B],
            false,
            $mails,
            null,
            ['paths' => ['plugins/old.php', 'themes/one.php', 'themes/two.php'], 'total' => 3, 'hashed' => 3, 'remaining' => 0, 'pass_complete' => true],
        );
        $result = $policy->check();

        self::assertSame('checked', $result['status']);
        self::assertSame(0, $result['added'], 'First watch of a surface absorbs the files it already holds.');
        self::assertSame(0, $result['removed']);
        self::assertSame(0, $result['changed']);
        self::assertSame(0, $result['findings_total']);
        self::assertSame([], $mails);

        $stored = $this->storedBaseline();
        self::assertSame(
            ['plugins/old.php' => self::HASH_A, 'themes/one.php' => self::HASH_A, 'themes/two.php' => self::HASH_B],
            $stored['files'],
            'The capture stores the absorbed paths for the next cycle.',
        );
        self::assertSame(['plugins', 'themes'], $stored['surfaces'], 'The capture stores the new watched-surface selection.');
    }

    public function testAnAdditionOnAFirstWatchedSurfaceAfterAbsorptionIsReported(): void
    {
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins', 'themes'];
        $this->seedManifest(['plugins/old.php' => self::HASH_A], null, 1_700_000_000, ['plugins']);

        $first = $this->policy(
            ['plugins/old.php' => self::HASH_A, 'themes/one.php' => self::HASH_A],
            false,
            $mails,
            null,
            ['paths' => ['plugins/old.php', 'themes/one.php'], 'total' => 2, 'hashed' => 2, 'remaining' => 0, 'pass_complete' => true],
        );
        self::assertSame(0, $first->check()['added'], 'The first-watch cycle absorbs the existing files.');

        $second = $this->policy(
            ['plugins/old.php' => self::HASH_A, 'themes/one.php' => self::HASH_A, 'themes/new.php' => self::HASH_B],
            false,
            $mails,
            null,
            ['paths' => ['plugins/old.php', 'themes/one.php', 'themes/new.php'], 'total' => 3, 'hashed' => 3, 'remaining' => 0, 'pass_complete' => true],
        );
        $result = $second->check();

        self::assertSame(1, $result['added'], 'A later addition on the absorbed surface is reported.');
        self::assertSame(
            ['path' => 'themes/new.php', 'change' => 'added', 'hash' => self::HASH_B, 'signals' => []],
            $result['findings'][0],
        );
    }

    public function testACoveredSurfaceWhoseEntriesWereRemovedAndRepopulatedStillReportsAdditions(): void
    {
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['themes'];
        $this->seedManifest(['themes/old.php' => self::HASH_A], null, 1_700_000_000, ['themes']);

        $empty = $this->policy(
            [],
            false,
            $mails,
            null,
            [
                'paths' => [],
                'total' => 0,
                'hashed' => 0,
                'remaining' => 0,
                'pass_complete' => true,
                'surfaces' => ['themes' => ['total' => 0, 'hashed' => 0, 'exists' => true]],
            ],
        );
        $removed = $empty->check();
        self::assertSame(1, $removed['removed'], 'The covered surface reports its stored entry as removed.');
        self::assertSame(['themes'], $this->storedBaseline()['surfaces']);

        $repopulated = $this->policy(
            ['themes/new.php' => self::HASH_B],
            false,
            $mails,
            null,
            ['paths' => ['themes/new.php'], 'total' => 1, 'hashed' => 1, 'remaining' => 0, 'pass_complete' => true],
        );
        $result = $repopulated->check();

        self::assertSame(1, $result['added'], 'A covered surface with no entries left still reports a later addition.');
        self::assertSame(
            ['path' => 'themes/new.php', 'change' => 'added', 'hash' => self::HASH_B, 'signals' => []],
            $result['findings'][0],
        );
    }

    public function testAnUpgradedManifestWithNullSurfacesCoversOnlySurfacesThatHoldEntries(): void
    {
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins', 'themes'];
        $this->seedManifest(['plugins/old.php' => self::HASH_A], null, 1_700_000_000, null);

        $policy = $this->policy(
            ['plugins/old.php' => self::HASH_A, 'plugins/new.php' => self::HASH_B, 'themes/existing.php' => self::HASH_A],
            false,
            $mails,
            null,
            ['paths' => ['plugins/old.php', 'plugins/new.php', 'themes/existing.php'], 'total' => 3, 'hashed' => 3, 'remaining' => 0, 'pass_complete' => true],
        );
        $result = $policy->check();

        self::assertSame(1, $result['added'], 'Only the surface already holding entries compares; the other first-watch surface is absorbed.');
        self::assertSame(
            ['path' => 'plugins/new.php', 'change' => 'added', 'hash' => self::HASH_B, 'signals' => []],
            $result['findings'][0],
        );
        self::assertSame(['plugins', 'themes'], $this->storedBaseline()['surfaces']);
    }

    public function testAdditionsTheWrittenManifestHoldsAreReportedEvenWhenThePreviousSetContributesRemovals(): void
    {
        $previous = [];
        for ($i = 1; $i <= FileIntegrityBaseline::MAX_PATHS; ++$i) {
            $previous[sprintf('plugins/p%05d.php', $i)] = str_repeat('a', 64);
        }

        $removed = array_slice(array_keys($previous), -400);
        $added = [];
        for ($i = 0; $i < 300; ++$i) {
            $added[] = sprintf('plugins/pa%03d.php', $i);
        }

        $paths = array_values(array_diff(array_keys($previous), $removed));
        foreach ($added as $path) {
            $paths[] = $path;
        }
        sort($paths, SORT_STRING);

        $files = [];
        foreach ($added as $path) {
            $files[$path] = str_repeat('b', 64);
        }

        $mails = [];
        $policy = $this->policy($files, true, $mails, $previous, [
            'paths' => $paths,
            'total' => count($paths),
            'hashed' => count($files),
            'remaining' => count($paths) - count($files),
            'pass_complete' => false,
            'next_cursor' => $added[0],
        ]);
        $result = $policy->check();

        $stored = $this->storedBaseline();
        self::assertFalse($stored['truncated'], 'The manifest this cycle wrote holds every enumerated path.');
        self::assertCount(count($paths), $stored['files']);
        self::assertSame(300, $result['added'], 'Every addition the written manifest holds is reported.');
        self::assertSame(400, $result['removed'], 'Removals are evidence and are always reported.');
        self::assertSame(0, $result['untracked'], 'untracked describes the written manifest, not the previous one.');
        self::assertFalse($result['truncated']);
        self::assertStringContainsString('plugins/pa000.php', $mails[0]['message'], 'A stored addition is never silently absorbed.');
    }

    public function testTheCycleHandsItsFindingsToIntegratorsEvenWhenTheMailTransportFails(): void
    {
        $mails = [];
        $dispatched = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            mailResult: false,
            dispatched: $dispatched,
        );

        $result = $policy->check();

        self::assertSame('mail_failed', $result['status'], 'The mail transport still failed.');
        self::assertCount(1, $dispatched, 'A failed send is exactly when another transport is worth having.');
        self::assertSame(FileIntegrityAlertPolicy::FINDINGS_HOOK, $dispatched[0]['hook']);
        self::assertFalse($dispatched[0]['payload']['delivered'], 'The payload states the mail did not deliver.');
        self::assertSame('plugins/a.php', $dispatched[0]['payload']['findings'][0]['path']);
        self::assertSame('changed', $dispatched[0]['payload']['findings'][0]['change']);
        self::assertSame(['admin@example.test'], $dispatched[0]['payload']['recipients']);
    }

    public function testACycleWithNoFindingsDispatchesNothing(): void
    {
        $mails = [];
        $dispatched = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_A],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            dispatched: $dispatched,
        );

        $policy->check();

        self::assertSame([], $mails);
        self::assertSame([], $dispatched, 'An unchanged cycle has nothing to hand to a subscriber.');
    }

    public function testAThrowingSubscriberDoesNotBreakTheCycle(): void
    {
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            dispatch: static function (string $hook, array $payload): void {
                throw new \RuntimeException('subscriber blew up');
            },
        );

        $result = $policy->check();

        self::assertSame('checked', $result['status'], 'A subscriber failure is not the tripwire failing.');
        self::assertSame(1, $result['notified']);
        self::assertSame($result, $this->storedResult());
    }

    public function testTheSubjectStatesTheNumberOfFilesInTheSingularAndThePlural(): void
    {
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
        );
        $policy->check();

        $twoMails = [];
        $two = $this->policy(
            ['plugins/a.php' => self::HASH_B, 'plugins/b.php' => self::HASH_B],
            enabled: true,
            mails: $twoMails,
            baselineFiles: ['plugins/a.php' => self::HASH_A, 'plugins/b.php' => self::HASH_A],
        );
        $two->check();

        self::assertSame('Cerrojo: 1 watched code file changed', $mails[0]['subject']);
        self::assertSame('Cerrojo: 2 watched code files changed', $twoMails[0]['subject']);
    }

    public function testAPreSignatureManifestIsRefusedInsteadOfCompared(): void
    {
        // A pre-signing (schema-3) manifest: signed keys it does not carry, in
        // the exact order the earlier writer produced and read() treats as
        // legacy. The cycle must refuse to compare against it, and must say so by
        // mail: silence here would make a schema downgrade the cheapest way to
        // stop the tripwire.
        $mails = [];
        $this->store[FileIntegrityBaseline::OPTION_NAME] = [
            'schema' => 3,
            'captured_at' => 1_700_000_000,
            'files' => ['plugins/a.php' => self::HASH_A],
            'total' => 1,
            'truncated' => false,
            'cursor' => null,
        ];
        $seed = $this->store[FileIntegrityBaseline::OPTION_NAME];

        $policy = $this->policy(['plugins/a.php' => self::HASH_B], enabled: true, mails: $mails);

        $result = $policy->check();

        self::assertSame('baseline_unsigned', $result['status']);
        self::assertCount(1, $mails, 'One mail per untrusted state, including the pre-signing one.');
        self::assertStringContainsString('predates signing', $mails[0]['subject']);
        self::assertSame(0, $result['notified']);
        self::assertSame($seed, $this->store[FileIntegrityBaseline::OPTION_NAME], 'The refused cycle overwrote nothing: the stored bytes stay byte-identical.');
    }

    public function testAManifestWhoseSignatureDoesNotVerifyIsRefusedAndAlerted(): void
    {
        $mails = [];
        $this->seedManifest(['plugins/a.php' => self::HASH_A]);
        // This rewrite is exactly tampering: the stored hash changes under a
        // signature that covers it, so no hash in the manifest is evidence.
        $this->store[FileIntegrityBaseline::OPTION_NAME]['files']['plugins/a.php'] = str_repeat('d', 64);
        $corrupted = $this->store[FileIntegrityBaseline::OPTION_NAME];

        $policy = $this->policy(['plugins/a.php' => self::HASH_B], enabled: true, mails: $mails);

        $result = $policy->check();

        self::assertSame('baseline_tampered', $result['status']);
        self::assertCount(1, $mails, 'A tampered baseline pages the administrator once, outside the change counts.');
        self::assertStringContainsString('baseline', $mails[0]['subject']);
        self::assertSame($corrupted, $this->store[FileIntegrityBaseline::OPTION_NAME], 'Nothing was overwritten or repaired in place: a new capture must be deliberate.');
    }

    public function testTheTamperAlertIsNotRepeatedOnTheNextCycle(): void
    {
        $mails = [];
        $this->seedManifest(['plugins/a.php' => self::HASH_A]);
        $this->store[FileIntegrityBaseline::OPTION_NAME]['files']['plugins/a.php'] = str_repeat('d', 64);

        $policy = $this->policy(['plugins/a.php' => self::HASH_B], enabled: true, mails: $mails);

        $first = $policy->check();
        $second = $policy->check();

        self::assertSame('baseline_tampered', $first['status']);
        self::assertSame('baseline_tampered', $second['status'], 'The refusal stands on every cycle while the manifest stays tampered.');
        self::assertCount(1, $mails, 'The refusal repeats on the next cycle, but the alert does not: an unattended tamper must not mail every day.');
    }

    /**
     * The signing seam every baseline in this suite shares, so a captured
     * manifest still verifies on whatever baseline constructed it: the tests
     * seal and read through one known salt instead of wp_salt('auth'), which
     * does not exist in the test harness.
     */
    private static function signingSalt(): \Closure
    {
        return static fn (): string => 'test-signing-salt';
    }

    /**
     * Store a signed manifest through a real capture with exactly the shape
     * the former raw seed described: the same files, cursor and captured_at,
     * sealed by the schema-4 signing seam instead of written as an unsigned
     * 6-key shape that now reads as `legacy`.
     *
     * @param array<string, string|null> $files
     */
    private function seedManifest(array $files, ?string $cursor = null, int $capturedAt = 1_700_000_000, ?array $surfaces = FileIntegrityScanner::SURFACES): void
    {
        $store = &$this->store;
        $baseline = new FileIntegrityBaseline(
            readOption: static function () use (&$store): mixed {
                return $store[FileIntegrityBaseline::OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store): bool {
                $store[FileIntegrityBaseline::OPTION_NAME] = $value;

                return true;
            },
            clock: static fn (): int => max($capturedAt, 1),
            salt: self::signingSalt(),
        );
        self::assertTrue(
            $baseline->capture($files, array_keys($files), $cursor, $capturedAt, $surfaces),
            'The seed must be a genuinely signed capture, not a loose array.',
        );
    }

    public function testAManifestThatCannotBeReadIsRefusedInsteadOfReseeded(): void
    {
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
        );

        // An option that holds something the manifest schema cannot validate. It
        // is present, so it is not a first install: re-seeding over it would hide
        // whatever the rewrite was hiding.
        $this->store[FileIntegrityBaseline::OPTION_NAME] = ['nonsense' => true];
        $unreadable = $this->store[FileIntegrityBaseline::OPTION_NAME];

        $result = $policy->check();

        self::assertSame('baseline_tampered', $result['status']);
        self::assertSame(0, $result['added'] + $result['removed'] + $result['changed'], 'Nothing was compared.');
        self::assertSame($unreadable, $this->store[FileIntegrityBaseline::OPTION_NAME], 'An unreadable manifest is never replaced by a fresh capture.');
        self::assertCount(1, $mails);
    }

    public function testEveryPresentButUnreadableShapeIsRefusedInsteadOfReseeded(): void
    {
        $variants = [
            'a scalar' => static fn (mixed $m): mixed => 'not a manifest',
            'an empty array' => static fn (mixed $m): mixed => [],
            'reordered keys' => static function (array $m): array {
                $signature = $m['signature'];
                unset($m['signature']);

                return ['signature' => $signature] + $m;
            },
            'a missing signature' => static function (array $m): array {
                unset($m['signature']);

                return $m;
            },
            'an extra key' => static function (array $m): array {
                $m['extra'] = true;

                return $m;
            },
            'a non-string signature' => static function (array $m): array {
                $m['signature'] = 42;

                return $m;
            },
            'a non-boolean truncated flag' => static function (array $m): array {
                $m['truncated'] = 'no';

                return $m;
            },
            'a total that does not match' => static function (array $m): array {
                $m['total'] = 7;

                return $m;
            },
            'an unsafe cursor' => static function (array $m): array {
                $m['cursor'] = '../etc/passwd';

                return $m;
            },
        ];

        foreach ($variants as $name => $variant) {
            $this->store = [];
            $this->seedManifest(['plugins/a.php' => self::HASH_A]);
            $signed = $this->store[FileIntegrityBaseline::OPTION_NAME];
            self::assertIsArray($signed, $name);

            $this->store[FileIntegrityBaseline::OPTION_NAME] = $variant($signed);
            $unreadable = $this->store[FileIntegrityBaseline::OPTION_NAME];

            $mails = [];
            $policy = $this->policy(['plugins/a.php' => self::HASH_B], enabled: true, mails: $mails);
            $result = $policy->check();

            self::assertSame('baseline_tampered', $result['status'], $name . ': a present manifest that cannot be read is not a first install.');
            self::assertSame(0, $result['added'] + $result['removed'] + $result['changed'], $name . ': nothing was compared.');
            self::assertSame($unreadable, $this->store[FileIntegrityBaseline::OPTION_NAME], $name . ': the refused cycle overwrote nothing.');
            self::assertCount(1, $mails, $name . ': the refusal is stated once.');
        }
    }

    public function testTheUntrustedAlertFiresOnEachTransitionBetweenStates(): void
    {
        $this->store = [];
        $this->seedManifest(['plugins/a.php' => self::HASH_A]);
        $signed = $this->store[FileIntegrityBaseline::OPTION_NAME];
        self::assertIsArray($signed);

        $legacy = $signed;
        unset($legacy['signature'], $legacy['surfaces']);
        $legacy['schema'] = 3;
        $tampered = $signed;
        $tampered['files'] = ['plugins/a.php' => self::HASH_B];

        $mails = [];
        $policy = $this->policy(['plugins/a.php' => self::HASH_B], enabled: true, mails: $mails);

        $this->store[FileIntegrityBaseline::OPTION_NAME] = $tampered;
        self::assertSame('baseline_tampered', $policy->check()['status']);
        self::assertSame('baseline_tampered', $policy->check()['status']);
        self::assertCount(1, $mails, 'An unchanged untrusted state does not mail twice.');

        $this->store[FileIntegrityBaseline::OPTION_NAME] = $legacy;
        self::assertSame('baseline_unsigned', $policy->check()['status']);
        self::assertCount(2, $mails, 'A different untrusted state alerts again.');

        $this->store[FileIntegrityBaseline::OPTION_NAME] = $tampered;
        self::assertSame('baseline_tampered', $policy->check()['status']);
        self::assertCount(3, $mails, 'Returning to a state alerts again: the dedupe is per state, not per mail body.');
    }

    public function testTripwireFindingsCallWebhookSeamOnceAfterTheEmailAttemptWithEventNameAndAlertText(): void
    {
        $webhooks = [];
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            true,
            $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            notifyWebhooks: static function (string $event, string $text) use (&$webhooks): void {
                $webhooks[] = [$event, $text];
            },
        );

        $result = $policy->check();

        self::assertSame('checked', $result['status']);
        self::assertCount(1, $mails);
        self::assertCount(1, $webhooks);
        self::assertSame('file_integrity_tripwire', $webhooks[0][0]);
        self::assertSame($mails[0]['message'], $webhooks[0][1]);

        $this->store = [];
        $failedWebhooks = [];
        $failedMails = [];
        $failing = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            true,
            $failedMails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            mailResult: false,
            notifyWebhooks: static function (string $event, string $text) use (&$failedWebhooks): void {
                $failedWebhooks[] = [$event, $text];
            },
        );

        $failedResult = $failing->check();

        self::assertSame('mail_failed', $failedResult['status']);
        self::assertCount(1, $failedMails);
        self::assertCount(1, $failedWebhooks, 'The webhook seam is called whether mail was accepted or not.');
        self::assertSame('file_integrity_tripwire', $failedWebhooks[0][0]);
        self::assertSame($failedMails[0]['message'], $failedWebhooks[0][1]);
        self::assertCount(1, $failedResult['pending']);
    }

    public function testThrowingWebhookSeamNeverAltersTheStoredResultOrEmailBehavior(): void
    {
        $calls = 0;
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            true,
            $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            notifyWebhooks: static function (string $event, string $text) use (&$calls): void {
                $calls++;
                throw new \RuntimeException('private webhook failure');
            },
        );

        $result = $policy->check();

        self::assertSame(1, $calls);
        self::assertCount(1, $mails);
        self::assertSame('checked', $result['status']);
        self::assertSame(1, $result['notified']);
        self::assertSame($result, $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME]);
        self::assertSame(['plugins/a.php' => self::HASH_B], $this->storedBaseline()['files']);
    }

    public function testSendTestEmailDoesNotCallTheWebhookSeam(): void
    {
        $webhooks = [];
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_A],
            true,
            $mails,
            notifyWebhooks: static function (string $event, string $text) use (&$webhooks): void {
                $webhooks[] = [$event, $text];
            },
        );

        self::assertSame('accepted', $policy->sendTestEmail());
        self::assertSame([], $webhooks);
    }

    public function testUntrustedBaselineAlertAlsoReachesTheWebhookSeamOnce(): void
    {
        $mails = [];
        $webhooks = [];
        $this->seedManifest(['plugins/a.php' => self::HASH_A]);
        $this->store[FileIntegrityBaseline::OPTION_NAME]['files']['plugins/a.php'] = str_repeat('d', 64);

        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            true,
            $mails,
            notifyWebhooks: static function (string $event, string $text) use (&$webhooks): void {
                $webhooks[] = [$event, $text];
            },
        );

        $result = $policy->check();

        self::assertSame('baseline_tampered', $result['status']);
        self::assertCount(1, $mails);
        self::assertCount(1, $webhooks);
        self::assertSame('file_integrity_tripwire', $webhooks[0][0]);
        self::assertSame($mails[0]['message'], $webhooks[0][1]);
    }

    public function testEachRefusedCycleNamesItsCauseAndTheSurfacesInvolved(): void
    {
        $surfaces = FileIntegrityScanner::SURFACES_OPTION_NAME;
        $mails = [];

        // The scan seam threw: nothing was enumerated, so no surface is named.
        $this->store = [];
        $this->store[$surfaces] = ['plugins'];
        $policy = $this->policy(
            [],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A],
            [],
            scanSeam: static function (): array {
                throw new \RuntimeException('scanner exploded');
            },
        );
        $failed = $policy->check();
        self::assertSame('scan_unavailable', $failed['status']);
        self::assertSame(FileIntegrityAlertPolicy::CAUSE_SCAN_FAILED, $failed['cause']);
        self::assertSame([], $failed['cause_surfaces'], 'A scan that produced nothing names no surface.');
        self::assertSame($failed, $policy->lastResult(), 'The cause round-trips through storage.');

        // A surface that threw during enumeration is named.
        $this->store = [];
        $this->store[$surfaces] = ['plugins', 'themes'];
        $unreadable = $this->policy(
            ['plugins/a.php' => self::HASH_A],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A],
            [
                'failed_surfaces' => ['themes', 'not-a-surface'],
                'surfaces' => [
                    'plugins' => ['total' => 1, 'hashed' => 1, 'exists' => true],
                    'themes' => ['total' => 0, 'hashed' => 0, 'exists' => true],
                ],
            ],
        )->check();
        self::assertSame('scan_unavailable', $unreadable['status']);
        self::assertSame(FileIntegrityAlertPolicy::CAUSE_SURFACE_UNREADABLE, $unreadable['cause']);
        self::assertSame(['themes'], $unreadable['cause_surfaces'], 'Only known surfaces are named.');

        // A scan without its path set.
        $this->store = [];
        $missing = $this->policy(
            ['plugins/a.php' => self::HASH_A],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A],
            ['paths' => null],
        )->check();
        self::assertSame('scan_unavailable', $missing['status']);
        self::assertSame(FileIntegrityAlertPolicy::CAUSE_PATHS_MISSING, $missing['cause']);
        self::assertSame([], $missing['cause_surfaces']);

        // An absent surface that still holds stored entries: the absent one is named.
        $this->store = [];
        $this->store[$surfaces] = ['plugins', 'uploads'];
        $absent = $this->policy(
            ['plugins/a.php' => self::HASH_A],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A, 'uploads/shell.php' => self::HASH_B],
            ['surfaces' => [
                'plugins' => ['total' => 1, 'hashed' => 1, 'exists' => true],
                'uploads' => ['total' => 0, 'hashed' => 0, 'exists' => false],
            ]],
        )->check();
        self::assertSame('scan_unavailable', $absent['status']);
        self::assertSame(FileIntegrityAlertPolicy::CAUSE_SURFACE_ABSENT, $absent['cause']);
        self::assertSame(['uploads'], $absent['cause_surfaces'], 'The surface holding entries is the one named.');

        // An empty enumeration where a selected surface cannot be proven present.
        $this->store = [];
        $this->store[$surfaces] = ['plugins', 'uploads'];
        $unknown = $this->policy(
            [],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A],
            ['paths' => [], 'surfaces' => [
                'plugins' => ['total' => 0, 'hashed' => 0, 'exists' => true],
            ]],
        )->check();
        self::assertSame('scan_unavailable', $unknown['status']);
        self::assertSame(FileIntegrityAlertPolicy::CAUSE_SURFACE_UNKNOWN, $unknown['cause']);
        self::assertSame(['uploads'], $unknown['cause_surfaces'], 'The surface whose presence was never reported is named.');
    }

    public function testAComparedCycleCarriesNoCause(): void
    {
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A],
        );

        $result = $policy->check();

        self::assertSame('checked', $result['status']);
        self::assertSame('', $result['cause'], 'A compared cycle refused nothing, so it names no cause.');
        self::assertSame([], $result['cause_surfaces']);
    }

    public function testASchemaFourStoredResultUpgradesWithAnEmptyCauseInTheDocumentedKeyOrder(): void
    {
        $mails = [];
        $policy = $this->policy([], enabled: true, mails: $mails);
        $policy->check();

        $stored = $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME];
        self::assertIsArray($stored);
        self::assertSame(FileIntegrityAlertPolicy::RESULT_SCHEMA_VERSION, $stored['schema']);

        $legacy = $stored;
        unset($legacy['cause'], $legacy['cause_surfaces']);
        $legacy['schema'] = 4;
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $legacy;

        $result = $policy->lastResult();

        self::assertIsArray($result, 'A schema-4 result must upgrade instead of blanking the panel section.');
        self::assertSame(self::RESULT_KEYS, array_keys($result), 'The upgraded result must carry the new key order.');
        self::assertSame('', $result['cause'], 'A result stored before the cause existed names no cause.');
        self::assertSame([], $result['cause_surfaces']);
        self::assertSame(4, $result['schema'], 'The upgraded result keeps the schema it was stored with.');
    }

    public function testLastResultRejectsATamperedCauseOrSurfaceList(): void
    {
        $mails = [];
        $policy = $this->policy([], enabled: true, mails: $mails);
        $policy->check();

        $stored = $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME];
        self::assertIsArray($stored);

        $cases = [
            'an unknown cause code' => ['cause' => 'made_up'],
            'a non-string cause' => ['cause' => 7],
            'a surface outside the watch set' => ['cause_surfaces' => ['not-a-surface']],
            'a duplicated surface' => ['cause_surfaces' => ['plugins', 'plugins']],
            'a non-list surface value' => ['cause_surfaces' => 'plugins'],
        ];

        foreach ($cases as $label => $change) {
            $tampered = array_merge($stored, $change);
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $tampered;
            self::assertNull($policy->lastResult(), 'Refused: ' . $label . '.');
        }
    }

    private function policy(
        array $scanFiles,
        bool $enabled,
        array &$mails,
        ?array $baselineFiles = null,
        array $scanExtra = [],
        bool $writeConfig = true,
        bool $mailResult = true,
        array &$dispatched = [],
        ?callable $dispatch = null,
        bool $mailThrows = false,
        ?callable $siteName = null,
        ?callable $notifyWebhooks = null,
        ?callable $contentDir = null,
        ?callable $readContent = null,
        ?callable $heuristic = null,
        ?callable $scanSeam = null,
    ): FileIntegrityAlertPolicy {
        if ($baselineFiles !== null) {
            $this->seedManifest($baselineFiles);
        }

        if ($enabled) {
            $this->store[FileIntegrityAlertPolicy::OPTION_NAME] = [
                'schema' => 1,
                'enabled' => true,
                'recipients' => ['admin@example.test'],
                'known' => [],
            ];
        }

        $store = &$this->store;

        $baseline = new FileIntegrityBaseline(
            readOption: static function () use (&$store): mixed {
                return $store[FileIntegrityBaseline::OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store): bool {
                $store[FileIntegrityBaseline::OPTION_NAME] = $value;

                return true;
            },
            clock: static fn (): int => 1_700_000_100,
            salt: self::signingSalt(),
        );

        $scan = array_merge(
            [
                'files' => $scanFiles,
                'paths' => array_keys($scanFiles),
                'total' => count($scanFiles),
                'hashed' => count($scanFiles),
                'remaining' => 0,
                'pass_complete' => true,
                'next_cursor' => null,
                'bytes' => 0,
                'unreadable' => [],
                'skipped' => [],
            ],
            $scanExtra,
        );

        $scanner = new FileIntegrityScanner(
            contentDir: static fn (): string => '/content',
            walker: static fn (string $directory): array => [],
            hasher: static fn (string $path): string|false => false,
            sizeOf: static fn (string $path): int|false => 1,
            exists: static fn (string $path): bool => false,
        );
        self::assertInstanceOf(FileIntegrityScanner::class, $scanner);

        return new FileIntegrityAlertPolicy(
            $baseline,
            $scanSeam ?? static function (?string $cursor = null) use ($scan): array {
                return $scan;
            },
            readOption: static function (string $name) use (&$store): mixed {
                return $store[$name] ?? null;
            },
            writeOption: static function (string $name, array $value) use (&$store, $writeConfig): bool {
                if (! $writeConfig && $name === FileIntegrityAlertPolicy::OPTION_NAME) {
                    return false;
                }

                $store[$name] = $value;

                return true;
            },
            mail: static function (array $to, string $subject, string $message) use (&$mails, $mailResult, $mailThrows): bool {
                $mails[] = ['to' => $to, 'subject' => $subject, 'message' => $message];
                if ($mailThrows) {
                    throw new \RuntimeException('transport details');
                }

                return $mailResult;
            },
            clock: static fn (): int => 1_700_000_200,
            dispatch: $dispatch ?? static function (string $hook, array $payload) use (&$dispatched): void {
                $dispatched[] = ['hook' => $hook, 'payload' => $payload];
            },
            siteName: $siteName ?? static fn (): string => 'Example Site',
            notifyWebhooks: $notifyWebhooks,
            contentDir: $contentDir,
            readContent: $readContent,
            heuristic: $heuristic,
        );
    }

    public function testTheCyclePassesTheStoredSelectionIntoTheScanSeamAndScopesTheComparison(): void
    {
        $this->seedManifest(['plugins/stale.php' => self::HASH_A, 'themes/kept.php' => self::HASH_A]);
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['themes'];

        $store = &$this->store;
        $received = [];
        $scan = static function (?string $cursor = null, ?array $surfaces = null) use (&$received): array {
            $received[] = [$cursor, $surfaces];

            // Only the selected surface is enumerated and hashed this cycle.
            return [
                'files' => ['themes/kept.php' => self::HASH_A],
                'paths' => ['themes/kept.php'],
                'total' => 1,
                'hashed' => 1,
                'remaining' => 0,
                'pass_complete' => true,
                'next_cursor' => 'themes/kept.php',
                'bytes' => 10,
                'unreadable' => [],
                'skipped' => [],
                'failed_surfaces' => [],
            ];
        };

        $baseline = new FileIntegrityBaseline(
            readOption: static function () use (&$store): mixed {
                return $store[FileIntegrityBaseline::OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store): bool {
                $store[FileIntegrityBaseline::OPTION_NAME] = $value;

                return true;
            },
            clock: static fn (): int => 1_700_000_100,
            salt: self::signingSalt(),
        );
        $this->store[FileIntegrityAlertPolicy::OPTION_NAME] = [
            'schema' => 1,
            'enabled' => true,
            'recipients' => ['admin@example.test'],
            'known' => [],
        ];
        $policy = new FileIntegrityAlertPolicy(
            $baseline,
            $scan,
            readOption: static function (string $name) use (&$store): mixed {
                return $store[$name] ?? null;
            },
            writeOption: static function (string $name, array $value) use (&$store): bool {
                $store[$name] = $value;

                return true;
            },
            mail: static fn (array $to, string $subject, string $message): bool => true,
            clock: static fn (): int => 1_700_000_200,
        );

        $result = $policy->check();

        self::assertSame([[null, ['themes']]], $received, 'The scan seam must carry the stored selection as its second argument.');
        self::assertSame('checked', $result['status']);
        self::assertSame(0, $result['removed'], 'A deselected surface path must not be reported removed.');
        self::assertSame(0, $result['added']);
        self::assertSame(0, $result['changed']);
        $stored = $this->storedBaseline();
        self::assertSame(
            ['plugins/stale.php' => self::HASH_A, 'themes/kept.php' => self::HASH_A],
            $stored['files'],
            "The deselected surface's manifest entries are kept byte-identical.",
        );
        self::assertSame('themes/kept.php', $stored['cursor']);
    }

    public function testADeselectedSurfaceReportsNoMovementsAndKeepsItsManifestEntries(): void
    {
        $mails = [];
        $this->seedManifest(['plugins/stale.php' => self::HASH_A, 'themes/kept.php' => self::HASH_A]);
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['themes'];
        $policy = $this->policy(
            ['themes/kept.php' => self::HASH_A],
            false,
            $mails,
            null,
            ['paths' => ['themes/kept.php'], 'total' => 1, 'hashed' => 1, 'pass_complete' => true],
        );

        $result = $policy->check();

        self::assertSame('checked', $result['status']);
        self::assertSame(0, $result['added']);
        self::assertSame(0, $result['removed'], 'A deselected surface is never reported removed.');
        self::assertSame(0, $result['changed']);
        self::assertSame(
            ['plugins/stale.php' => self::HASH_A, 'themes/kept.php' => self::HASH_A],
            $this->storedBaseline()['files'],
            "The deselected surface's stored hashes stay as they were.",
        );
    }

    public function testReselectingASurfaceReportsAChangeMadeWhileItWasDeselectedWithoutPhantomAdditions(): void
    {
        $mails = [];
        $this->seedManifest(['plugins/a.php' => self::HASH_A, 'themes/t.php' => self::HASH_A]);
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins', 'themes'];
        $policy = $this->policy(
            ['themes/t.php' => self::HASH_B],
            false,
            $mails,
            null,
            ['paths' => ['plugins/a.php', 'themes/t.php'], 'total' => 2, 'hashed' => 1, 'remaining' => 1, 'pass_complete' => false],
        );

        $result = $policy->check();

        self::assertSame(0, $result['added'], 'A re-selected surface must not report its own previous entries as added.');
        self::assertSame(0, $result['removed']);
        self::assertSame(1, $result['changed'], 'A change made while the surface was deselected surfaces as a change at the first re-selected cycle.');
        self::assertSame(
            ['path' => 'themes/t.php', 'change' => 'changed', 'hash' => self::HASH_B, 'signals' => ['content-unverified']],
            $result['findings'][0],
            'The test environment has no content directory, so the changed file content reads as unverified, never as clean.',
        );
    }

    public function testReselectingASurfaceReportsADeletionMadeWhileItWasDeselectedAsRemoved(): void
    {
        $mails = [];
        $this->seedManifest(['plugins/a.php' => self::HASH_A, 'themes/gone.php' => self::HASH_B]);
        // No stored selection: the default of all three surfaces applies.
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_A],
            false,
            $mails,
            null,
            ['paths' => ['plugins/a.php'], 'total' => 1, 'hashed' => 1, 'pass_complete' => true],
        );

        $result = $policy->check();

        self::assertSame(0, $result['added'], 'A deleted path of a surface that is watched again must not be reported as added.');
        self::assertSame(1, $result['removed'], 'A deletion made while the surface was deselected surfaces as a removal at the first re-selected cycle.');
        self::assertSame(
            ['plugins/a.php' => self::HASH_A],
            $this->storedBaseline()['files'],
            'The removed path leaves the manifest once its surface is selected and the enumeration no longer holds it.',
        );
    }

    public function testAnAbsentOrInvalidStoredSelectionReadsAsEverySurface(): void
    {
        $mails = [];
        $policy = $this->policy(['plugins/a.php' => self::HASH_A], false, $mails);

        self::assertSame(FileIntegrityScanner::SURFACES, $policy->surfaces(), 'An absent selection watches every surface.');
        self::assertContains('uploads', $policy->surfaces(), 'The default over the four surfaces includes uploads: an install with no stored selection keeps watching every surface.');

        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['bogus'];
        self::assertSame(FileIntegrityScanner::SURFACES, $policy->surfaces(), 'Anything that yields no valid surface reads as the default of every surface.');
    }

    public function testAStoredSelectionWithoutUploadsKeepsWatchingExactlyItsStoredSurfaces(): void
    {
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins', 'themes'];
        $policy = $this->policy(['plugins/a.php' => self::HASH_A], false, $mails);

        self::assertSame(['plugins', 'themes'], $policy->surfaces(), 'A stored selection that predates uploads keeps watching exactly its stored surfaces.');
        self::assertSame(['plugins', 'themes'], $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME], 'Reading the selection never rewrites the stored value.');

        $result = $policy->check();

        self::assertSame('baseline_created', $result['status'], 'The cycle runs over the stored selection without refusing it.');
        self::assertSame(['plugins', 'themes'], $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME], 'A cycle never migrates the stored selection to include uploads.');
        self::assertSame(['plugins/a.php' => self::HASH_A], $this->storedBaseline()['files'], 'Only the stored surfaces are enumerated into the manifest.');
    }

    public function testTheDefaultSelectionWatchesUploadsSoAnExecutableAddedThereIsReported(): void
    {
        $mails = [];
        $this->seedManifest(['plugins/a.php' => self::HASH_A]);
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_A, 'uploads/shell.php' => self::HASH_B],
            true,
            $mails,
            null,
            ['paths' => ['plugins/a.php', 'uploads/shell.php'], 'total' => 2, 'hashed' => 2, 'pass_complete' => true],
        );

        $result = $policy->check();

        self::assertSame('checked', $result['status']);
        self::assertSame(1, $result['added'], 'An executable upload is a watched path under the default selection.');
        self::assertSame(0, $result['removed']);
        self::assertSame(0, $result['changed']);
        self::assertSame(
            ['path' => 'uploads/shell.php', 'change' => 'added', 'hash' => self::HASH_B, 'signals' => []],
            $result['findings'][0],
        );
        self::assertStringContainsString('uploads/shell.php', $mails[0]['message']);
    }

    public function testAnAbsentSelectedUploadsSurfaceIsNeverReadAsAWipe(): void
    {
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['uploads'];
        $policy = $this->policy(
            [],
            true,
            $mails,
            ['uploads/shell.php' => self::HASH_A],
            [
                'paths' => [],
                'total' => 0,
                'hashed' => 0,
                'remaining' => 0,
                'pass_complete' => true,
                'next_cursor' => null,
                'surfaces' => ['uploads' => ['total' => 0, 'hashed' => 0, 'exists' => false]],
            ],
        );

        $before = $this->storedBaseline();
        $result = $policy->check();

        self::assertSame('scan_unavailable', $result['status'], 'An absent uploads directory cannot prove its entries are gone: it follows the same refusal rule as an absent themes or plugins directory.');
        self::assertSame(0, $result['removed'], 'An absent uploads surface is not a wipe.');
        self::assertSame($before, $this->storedBaseline(), 'A refused cycle leaves the manifest byte-identical.');
        self::assertSame([], $mails, 'A refused cycle never alerts.');
    }

    public function testSetSurfacesStoresAValidSelectionAndRefusesAnEmptyOne(): void
    {
        $mails = [];
        $policy = $this->policy(['plugins/a.php' => self::HASH_A], false, $mails);

        self::assertSame('surfaces_required', $policy->setSurfaces(['bogus']));
        self::assertSame('surfaces_required', $policy->setSurfaces([]));
        self::assertArrayNotHasKey(FileIntegrityScanner::SURFACES_OPTION_NAME, $this->store, 'A refused empty selection writes nothing.');

        self::assertSame('surfaces_saved', $policy->setSurfaces(['uploads']));
        self::assertSame(['uploads'], $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME], 'uploads is a valid selectable surface and is stored as the canonical subset.');

        self::assertSame('surfaces_saved', $policy->setSurfaces(['themes', 'plugins']));
        self::assertSame(['plugins', 'themes'], $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME], 'The stored selection is the canonical ordered subset.');

        self::assertSame('unchanged', $policy->setSurfaces(['plugins', 'themes']));
    }

    public function testSendTestEmailRefusesWithoutRecipientsWithoutCallingMail(): void
    {
        $mails = [];
        $policy = $this->policy(['plugins/a.php' => self::HASH_A], false, $mails);

        self::assertSame('no_recipients', $policy->sendTestEmail());
        self::assertSame([], $mails);
    }

    public function testSendTestEmailReturnsTheTransportOutcomeAndLeavesStoredStateByteIdentical(): void
    {
        foreach ([
            [true, false, 'accepted'],
            [false, false, 'not_accepted'],
            [true, true, 'error'],
        ] as [$mailResult, $mailThrows, $expected]) {
            $this->store = [];
            $mails = [];
            $policy = $this->policy(
                ['plugins/a.php' => self::HASH_A],
                true,
                $mails,
                mailResult: $mailResult,
                mailThrows: $mailThrows,
            );
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $this->storedResultFixture();
            $storeBefore = $this->store;

            self::assertSame($expected, $policy->sendTestEmail());
            self::assertCount(1, $mails);
            self::assertSame(['admin@example.test'], $mails[0]['to']);
            self::assertStringContainsString('Test email', $mails[0]['subject']);
            self::assertStringContainsString('File change tripwire', $mails[0]['subject']);
            self::assertStringContainsString('Acceptance by the mail transport does not prove delivery', $mails[0]['message']);
            self::assertSame($storeBefore, $this->store, 'The test email never writes the stored result or configuration.');
        }
    }

    public function testSendTestEmailKeepsTheArrayRecipientSenderShape(): void
    {
        $mails = [];
        $policy = $this->policy(['plugins/a.php' => self::HASH_A], true, $mails);
        $this->store[FileIntegrityAlertPolicy::OPTION_NAME]['recipients'] = ['one@example.test', 'two@example.test'];

        self::assertSame('accepted', $policy->sendTestEmail());
        self::assertCount(1, $mails);
        self::assertSame(['one@example.test', 'two@example.test'], $mails[0]['to']);
    }

    /** @return array<string, mixed> */
    private function storedResultFixture(): array
    {
        return [
            'schema' => FileIntegrityAlertPolicy::RESULT_SCHEMA_VERSION,
            'status' => 'checked',
            'checked_at' => 1_700_000_000,
            'baseline_files' => 1,
            'added' => 0,
            'removed' => 0,
            'changed' => 0,
            'notified' => 0,
            'suppressed' => 0,
            'hashed' => 1,
            'remaining' => 0,
            'pass_complete' => true,
            'truncated' => false,
            'unreadable' => 0,
            'skipped' => 0,
            'findings' => [],
            'findings_total' => 0,
            'pending' => [],
            'untracked' => 0,
            'enumerated' => 1,
            'cause' => '',
            'cause_surfaces' => [],
        ];
    }

    public function testAnAbsentSelectedSurfaceWithStoredEntriesRefusesInsteadOfReportingRemovals(): void
    {
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins', 'uploads'];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_A],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A, 'uploads/shell.php' => self::HASH_B],
            ['surfaces' => [
                'plugins' => ['total' => 1, 'hashed' => 1, 'exists' => true],
                'uploads' => ['total' => 0, 'hashed' => 0, 'exists' => false],
            ]],
        );

        $before = $this->storedBaseline();
        $result = $policy->check();

        self::assertSame('scan_unavailable', $result['status'], 'An absent surface cannot prove its stored entries are gone.');
        self::assertSame(0, $result['removed'], 'Entries of an absent selected surface are unverifiable, never a removal.');
        self::assertSame($before, $this->storedBaseline(), 'A refused cycle leaves the manifest byte-identical.');
        self::assertSame([], $mails, 'A refused cycle never alerts.');
    }

    public function testTheAbsentSurfaceRefusalReportsTheCountsTheRefusedScanCarried(): void
    {
        // The absent-surface refusal is its own branch: it must report the
        // unreadable and skipped counts the refused scan carried, exactly like
        // the sibling empty-enumeration refusal, and never read as removals.
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins', 'uploads'];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_A],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A, 'uploads/shell.php' => self::HASH_B],
            [
                'unreadable' => ['plugins/locked.php', 'uploads/maybe.php'],
                'skipped' => ['uploads/huge.php'],
                'surfaces' => [
                    'plugins' => ['total' => 1, 'hashed' => 1, 'exists' => true],
                    'uploads' => ['total' => 0, 'hashed' => 0, 'exists' => false],
                ],
            ],
        );

        $result = $policy->check();

        self::assertSame('scan_unavailable', $result['status']);
        self::assertSame(2, $result['unreadable'], 'The refused capture\'s unreadable count must be reported.');
        self::assertSame(1, $result['skipped'], 'The refused capture\'s skipped count must be reported.');
        self::assertSame(0, $result['removed'], 'The refused evidence must never be read as removals.');
        self::assertSame([], $mails, 'A refused cycle must never alert.');
    }

    public function testAnAbsentSelectedSurfaceWithoutStoredEntriesStillComparesTheOtherSurfaces(): void
    {
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins', 'uploads'];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A],
            ['surfaces' => [
                'plugins' => ['total' => 1, 'hashed' => 1, 'exists' => true],
                'uploads' => ['total' => 0, 'hashed' => 0, 'exists' => false],
            ]],
        );

        $result = $policy->check();

        self::assertSame('checked', $result['status'], 'An absent surface with no stored entries does not block the comparison.');
        self::assertSame(1, $result['changed'], 'The other selected surface is still compared.');
    }

    public function testARemovalOnAnExistingSurfaceIsStillReportedWhileAnotherSurfaceIsAbsentAndEmpty(): void
    {
        $mails = [];
        $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins', 'uploads'];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_A],
            true,
            $mails,
            ['plugins/a.php' => self::HASH_A, 'plugins/gone.php' => self::HASH_B],
            ['surfaces' => [
                'plugins' => ['total' => 1, 'hashed' => 1, 'exists' => true],
                'uploads' => ['total' => 0, 'hashed' => 0, 'exists' => false],
            ]],
        );

        $result = $policy->check();

        self::assertSame('checked', $result['status'], 'The refusal is scoped to the entries of the absent surface.');
        self::assertSame(1, $result['removed'], 'A removal under a present surface is still reported.');
    }

    public function testAChangedFindingCarriesTheSignalsOfTheInjectedHeuristicOverTheInjectedContent(): void
    {
        $mails = [];
        $read = [];
        $heuristicInput = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            contentDir: static fn (): string => '/content',
            readContent: static function (string $path) use (&$read): ?string {
                $read[] = $path;

                return '<?php eval($_POST[1]);';
            },
            heuristic: static function (string $content) use (&$heuristicInput): array {
                $heuristicInput[] = $content;

                return ['eval'];
            },
        );

        $result = $policy->check();

        self::assertSame(['/content/plugins/a.php'], $read, 'The resolved absolute path of the changed file is read.');
        self::assertSame(['<?php eval($_POST[1]);'], $heuristicInput, 'The heuristic scans the content the seam returned.');
        self::assertSame(
            [['path' => 'plugins/a.php', 'change' => 'changed', 'hash' => self::HASH_B, 'signals' => ['eval']]],
            $result['findings'],
            'A changed finding carries exactly path, change, hash and its signals.',
        );
        self::assertSame($result, $this->storedResult(), 'The stored result carries the signals the panel renders.');
        self::assertSame($result, $policy->lastResult(), 'A schema-4 result with signals validates.');
    }

    public function testAddedAndRemovedFindingsCarryNoSignalsAndNeverReadContent(): void
    {
        $mails = [];
        $reads = 0;
        $policy = $this->policy(
            ['plugins/new.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/gone.php' => self::HASH_A],
            contentDir: static fn (): string => '/content',
            readContent: static function (string $path) use (&$reads): ?string {
                ++$reads;

                return '<?php eval($_POST[1]);';
            },
        );

        $result = $policy->check();

        self::assertSame(0, $reads, 'An addition or a removal has no content to scan.');
        self::assertSame([
            ['path' => 'plugins/new.php', 'change' => 'added', 'hash' => self::HASH_B, 'signals' => []],
            ['path' => 'plugins/gone.php', 'change' => 'removed', 'hash' => self::HASH_A, 'signals' => []],
        ], $result['findings']);
    }

    public function testAnUnreadableChangedFileIsMarkedContentUnverifiedInsteadOfClean(): void
    {
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            contentDir: static fn (): string => '/content',
            readContent: static fn (string $path): ?string => null,
        );

        $result = $policy->check();

        self::assertSame('checked', $result['status'], 'An unreadable content read never aborts the cycle.');
        self::assertSame(['content-unverified'], $result['findings'][0]['signals'], 'An unreadable file is unverified, never a clean scan.');
        self::assertCount(1, $mails, 'The change still alerts.');
    }

    public function testAChangedFileBeyondTheHeuristicBoundIsMarkedContentUnverifiedWithoutScanning(): void
    {
        $mails = [];
        $heuristicCalls = 0;
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            contentDir: static fn (): string => '/content',
            readContent: static fn (string $path): ?string => str_repeat('a', SuspiciousCodeHeuristic::HEURISTIC_BYTES + 1),
            heuristic: static function (string $content) use (&$heuristicCalls): array {
                ++$heuristicCalls;

                return ['eval'];
            },
        );

        $result = $policy->check();

        self::assertSame(0, $heuristicCalls, 'An oversized file is never scanned.');
        self::assertSame(['content-unverified'], $result['findings'][0]['signals']);
    }

    public function testAChangedFileWhoseContentReadsCleanCarriesNoSignal(): void
    {
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            contentDir: static fn (): string => '/content',
            readContent: static fn (string $path): ?string => '<?php echo 1;',
            heuristic: static fn (string $content): array => [],
        );

        $result = $policy->check();

        self::assertSame([], $result['findings'][0]['signals'], 'A scanned clean file carries no signal and no unverified marker.');
    }

    public function testAHeuristicSeamThatThrowsMarksOnlyThatFileUnverifiedAndKeepsTheCycleGoing(): void
    {
        $mails = [];
        $calls = 0;
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B, 'plugins/b.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A, 'plugins/b.php' => self::HASH_A],
            contentDir: static fn (): string => '/content',
            readContent: static fn (string $path): ?string => '<?php',
            heuristic: static function (string $content) use (&$calls): array {
                ++$calls;
                if ($calls === 1) {
                    throw new \RuntimeException('heuristic blew up');
                }

                return ['eval'];
            },
        );

        $result = $policy->check();

        self::assertSame('checked', $result['status'], 'A throwing heuristic is not the cycle failing.');
        self::assertSame(['content-unverified'], $result['findings'][0]['signals'], 'A throwing heuristic reads as unverified, never as clean.');
        self::assertSame(['eval'], $result['findings'][1]['signals'], 'The next changed file is still scanned.');
        self::assertCount(1, $mails);
    }

    public function testThePathResolutionRefusesTraversalAndPathsOutsideTheSelectedSurfacesWithoutReading(): void
    {
        $mails = [];
        $reads = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            contentDir: static fn (): string => '/content',
            readContent: static function (string $path) use (&$reads): ?string {
                $reads[] = $path;

                return '<?php';
            },
        );

        self::assertSame('/content/plugins/a.php', $policy->resolveContentPath('plugins/a.php', ['plugins']), 'A safe watched path resolves under the content directory.');
        self::assertNull($policy->resolveContentPath('plugins/../../etc/passwd', ['plugins']), 'A path that climbs out of the surface is refused.');
        self::assertNull($policy->resolveContentPath('plugins/../themes/t.php', ['plugins']), 'A traversal into another surface is refused.');
        self::assertNull($policy->resolveContentPath('themes/t.php', ['plugins']), 'A path outside the selected surfaces is refused.');
        self::assertNull($policy->resolveContentPath('/etc/passwd', ['plugins']), 'An absolute path is refused.');
        self::assertNull($policy->resolveContentPath('plugins//a.php', ['plugins']), 'An empty path segment is refused.');
        self::assertNull($policy->resolveContentPath('plugins', ['plugins']), 'A path without a surface segment is refused.');

        $policy->check();

        self::assertSame(['/content/plugins/a.php'], $reads, 'Only the resolved safe changed path is ever read.');
    }

    public function testTheEmailNamesTheSignalsOnlyWhenTheFindingCarriesAny(): void
    {
        $withSignals = [];
        $withSignalsPolicy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $withSignals,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            contentDir: static fn (): string => '/content',
            readContent: static fn (string $path): ?string => '<?php',
            heuristic: static fn (string $content): array => ['base64_decode', 'eval'],
        );
        $withSignalsPolicy->check();

        self::assertCount(1, $withSignals);
        self::assertStringContainsString('- changed  plugins/a.php', $withSignals[0]['message'], 'The finding line keeps its existing format.');
        self::assertStringContainsString('signals: base64_decode(), eval()', $withSignals[0]['message']);

        $clean = [];
        $cleanPolicy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $clean,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            contentDir: static fn (): string => '/content',
            readContent: static fn (string $path): ?string => '<?php',
            heuristic: static fn (string $content): array => [],
        );
        $cleanPolicy->check();

        self::assertStringContainsString('- changed  plugins/a.php', $clean[0]['message']);
        self::assertStringNotContainsString('signals:', $clean[0]['message'], 'A finding without signals appends no signal suffix.');
    }

    public function testAnUnverifiedContentMarkerIsNamedInTheEmail(): void
    {
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            contentDir: static fn (): string => '/content',
            readContent: static fn (string $path): ?string => null,
        );

        $policy->check();

        self::assertStringContainsString('signals: content not verified', $mails[0]['message'], 'The email states the content was not verified instead of implying it is clean.');
    }

    public function testTheDispatchedFindingsCarryTheSignals(): void
    {
        $mails = [];
        $dispatched = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            dispatched: $dispatched,
            contentDir: static fn (): string => '/content',
            readContent: static fn (string $path): ?string => '<?php',
            heuristic: static fn (string $content): array => ['eval'],
        );

        $policy->check();

        self::assertCount(1, $dispatched);
        self::assertSame(
            [['path' => 'plugins/a.php', 'change' => 'changed', 'hash' => self::HASH_B, 'signals' => ['eval']]],
            $dispatched[0]['payload']['findings'],
            'The action payload carries the same findings, signals included.',
        );
    }

    public function testASchemaThreeStoredResultUpgradesWithEmptySignalsAndKeepsThePendingShape(): void
    {
        $mails = [];
        $policy = $this->policy([], enabled: true, mails: $mails);
        $policy->check();

        $stored = $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME];
        self::assertIsArray($stored);
        self::assertSame(5, $stored['schema'], 'The stored schema moved to 5 with the refusal cause and its surfaces.');

        // Downgrade the stored copy to the schema-3 shape: every finding carried
        // three keys, findings and pending retries alike.
        $legacy = $stored;
        unset($legacy['cause'], $legacy['cause_surfaces']);
        $legacy['schema'] = 3;
        $legacy['findings'] = [
            ['path' => 'plugins/a.php', 'change' => 'changed', 'hash' => self::HASH_B],
            ['path' => 'plugins/gone.php', 'change' => 'removed', 'hash' => self::HASH_A],
        ];
        $legacy['findings_total'] = 2;
        $legacy['pending'] = [['path' => 'plugins/b.php', 'change' => 'changed', 'hash' => self::HASH_A]];
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $legacy;

        $result = $policy->lastResult();

        self::assertIsArray($result, 'A schema-3 result must upgrade instead of blanking the panel section.');
        self::assertSame([
            ['path' => 'plugins/a.php', 'change' => 'changed', 'hash' => self::HASH_B, 'signals' => []],
            ['path' => 'plugins/gone.php', 'change' => 'removed', 'hash' => self::HASH_A, 'signals' => []],
        ], $result['findings'], 'An upgraded schema-3 finding carries an empty signals list because no heuristic ran when it was stored.');
        self::assertSame(
            [['path' => 'plugins/b.php', 'change' => 'changed', 'hash' => self::HASH_A]],
            $result['pending'],
            'Pending retries keep their three-key shape.',
        );
        self::assertSame(self::RESULT_KEYS, array_keys($result));

        // A schema-3 result that already carries a fourth key, or a finding
        // missing one of its three keys, is not a schema-3 shape at all and is
        // refused instead of being upgraded into an accepted result.
        $stored = $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME];
        $withSignals = $stored;
        $withSignals['findings'] = [['path' => 'plugins/a.php', 'change' => 'changed', 'hash' => self::HASH_B, 'signals' => []]];
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $withSignals;
        self::assertNull($policy->lastResult(), 'A schema-3 result whose findings already carry a fourth key is refused.');

        $short = $stored;
        $short['findings'] = [['path' => 'plugins/a.php', 'change' => 'changed']];
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $short;
        self::assertNull($policy->lastResult(), 'A schema-3 finding missing its hash is refused.');
    }

    public function testMalformedSignalShapesAreRefusedOnRead(): void
    {
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            contentDir: static fn (): string => '/content',
            readContent: static fn (string $path): ?string => '<?php',
            heuristic: static fn (string $content): array => ['eval'],
        );
        $policy->check();
        $stored = $this->storedResult();

        self::assertSame(['eval'], $stored['findings'][0]['signals']);
        self::assertIsArray($policy->lastResult(), 'A well-formed schema-4 result validates.');

        foreach ([
            'unknown code' => ['signals' => ['not-a-signal']],
            'non-string code' => ['signals' => [1]],
            'not a list' => ['signals' => ['a' => 'eval']],
            'more than eight codes' => ['signals' => array_fill(0, 9, 'eval')],
            'null signals' => ['signals' => null],
            'a string instead of a list' => ['signals' => 'eval'],
            'the unverified marker next to a signal' => ['signals' => ['content-unverified', 'eval']],
        ] as $label => $patch) {
            $tampered = $stored;
            $tampered['findings'][0] = array_merge($tampered['findings'][0], $patch);
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $tampered;
            self::assertNull($policy->lastResult(), $label . ' must be refused.');
        }

        $tampered = $stored;
        $tampered['findings'][0] = ['path' => 'plugins/a.php', 'change' => 'changed', 'hash' => self::HASH_B];
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $tampered;
        self::assertNull($policy->lastResult(), 'A schema-4 finding without signals is refused, never read as clean.');

        $tampered = $stored;
        $tampered['findings'][0]['signals'] = ['content-unverified'];
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $tampered;
        self::assertIsArray($policy->lastResult(), 'The content-unverified marker alone is a valid signals list.');

        $tampered = $stored;
        $tampered['pending'] = [['path' => 'plugins/a.php', 'change' => 'changed', 'hash' => self::HASH_B, 'signals' => []]];
        $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $tampered;
        self::assertNull($policy->lastResult(), 'A pending retry with a fourth key is refused: pending keeps its three-key shape.');
    }

    public function testAPendingRetryStaysThreeKeysAndSendsNoSignalSuffixOnTheRetry(): void
    {
        $mails = [];
        $policy = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $mails,
            baselineFiles: ['plugins/a.php' => self::HASH_A],
            mailResult: false,
            contentDir: static fn (): string => '/content',
            readContent: static fn (string $path): ?string => '<?php',
            heuristic: static fn (string $content): array => ['eval'],
        );

        $first = $policy->check();

        self::assertSame('mail_failed', $first['status']);
        self::assertSame(
            [['path' => 'plugins/a.php', 'change' => 'changed', 'hash' => self::HASH_B]],
            $first['pending'],
            'The stored pending retry keeps its three-key shape even when the finding carried signals.',
        );
        self::assertSame(['eval'], $first['findings'][0]['signals']);
        self::assertStringContainsString('signals: eval()', $mails[0]['message']);

        $retryMails = [];
        $recovery = $this->policy(
            ['plugins/a.php' => self::HASH_B],
            enabled: true,
            mails: $retryMails,
        );
        $second = $recovery->check();

        self::assertSame('checked', $second['status']);
        self::assertSame([], $second['pending']);
        self::assertCount(1, $retryMails);
        self::assertStringContainsString('- changed  plugins/a.php', $retryMails[0]['message'], 'The pending finding still alerts on the retry.');
        self::assertStringNotContainsString('signals:', $retryMails[0]['message'], 'The heuristic runs on this cycle\'s new findings only, so the retry carries no signal suffix.');
    }

    /** @return array<string, mixed> */
    private function storedBaseline(): array
    {
        $value = $this->store[FileIntegrityBaseline::OPTION_NAME] ?? null;
        self::assertIsArray($value);

        return $value;
    }

    /** @return array<string, mixed> */
    private function storedResult(): array
    {
        $value = $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] ?? null;
        self::assertIsArray($value);

        return $value;
    }
}
}
