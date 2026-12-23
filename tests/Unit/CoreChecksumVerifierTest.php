<?php

declare(strict_types=1);

namespace {
    if (! function_exists('get_locale')) {
        function get_locale(): string
        {
            return (string) ($GLOBALS['cerrojo_test_locale'] ?? 'es_ES');
        }
    }
}

namespace BastionSecurityWP\Tests\Unit {
    use BastionSecurityWP\Security\CoreChecksumVerifier;
    use PHPUnit\Framework\TestCase;

/**
 * The stateless core checksum verifier: one bounded slice of the official
 * WordPress.org checksum manifest per run, rotated by a stored index cursor.
 *
 * Every seam is injected, so no test touches the network or the filesystem.
 * The manifest shapes refused here are the ones that would otherwise turn a
 * broken or hostile response into a false "unchanged" report: an unreachable
 * endpoint, a non-200 status, a body that is not a JSON object with a
 * non-empty checksum map, an unsafe path, or a hash that is not a lowercase
 * md5. Every one of them must fail closed with zero file probes.
 */
final class CoreChecksumVerifierTest extends TestCase
{
    private const MD5_A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const MD5_B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    private const MD5_C = 'cccccccccccccccccccccccccccccccc';

    /** @var array<string, mixed> */
    private array $store = [];

    protected function tearDown(): void
    {
        $this->store = [];
        unset($GLOBALS['wp_local_package'], $GLOBALS['cerrojo_test_locale']);
    }

    public function testTheManifestRequestUsesTheExactUrlAndArgs(): void
    {
        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(['wp-includes/version.php' => self::MD5_A]);

        $h['verifier']->run();

        self::assertSame(
            [[
                'url' => 'https://api.wordpress.org/core/checksums/1.0/?version=6.8.1&locale=es_ES',
                'args' => [
                    'timeout' => 15,
                    'sslverify' => true,
                    'user-agent' => 'Cerrojo Security Toolkit/9.9.9',
                ],
            ]],
            $h['calls']['http'],
            'The request must target the WordPress.org checksum API for the exact core version and locale, with its bounded args.'
        );

        $h['control']->version = '6.8+rc1';
        $h['control']->locale = 'es ES';

        $h['verifier']->run();

        self::assertSame(
            'https://api.wordpress.org/core/checksums/1.0/?version=6.8%2Brc1&locale=es%20ES',
            $h['calls']['http'][1]['url'],
            'The core version and locale must be URL encoded in the request.'
        );
    }

    public function testATransportFailureOrNonOkStatusIsUnavailableAndProbesNoFile(): void
    {
        $cases = [
            'null response' => static fn (string $url, array $args): mixed => null,
            'wp_error-like object' => static fn (string $url, array $args): mixed => new \stdClass(),
            'throwing seam' => static function (string $url, array $args): mixed {
                throw new \RuntimeException('network down');
            },
            'http 503' => static fn (string $url, array $args): mixed => [
                'response' => ['code' => 503],
                'body' => (string) json_encode(['checksums' => ['wp-includes/version.php' => self::MD5_A]]),
            ],
            'http 404' => static fn (string $url, array $args): mixed => [
                'response' => ['code' => 404],
                'body' => '',
            ],
        ];

        foreach ($cases as $label => $http) {
            $h = $this->make();
            $h['control']->http = $http;
            $h['control']->exists = static fn (string $path): bool => true;

            $state = $h['verifier']->run();

            self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE, $state['status'], $label . ' must be reported as an unavailable manifest.');
            self::assertSame([], $h['calls']['exists'], $label . ' must probe no file at all.');
            self::assertSame([], $h['calls']['size'], $label . ' must probe no file size at all.');
            self::assertSame([], $h['calls']['md5'], $label . ' must hash no file at all.');
            self::assertSame($state, $h['verifier']->read(), $label . ' must store the failure state it reports.');
        }
    }

    public function testAnInvalidManifestShapeIsRefusedWithoutComparingAnyFile(): void
    {
        $cases = [
            'non-json body' => 'this is not json',
            'json scalar' => '"just a string"',
            'json list' => '[{"checksums":{"a.php":"' . self::MD5_A . '"}}]',
            'no checksums key' => '{"files":{"a.php":"' . self::MD5_A . '"}}',
            'empty checksums' => '{"checksums":{}}',
            'checksums list' => '{"checksums":["' . self::MD5_A . '"]}',
            'missing body' => null,
            'unsafe traversal path' => (string) json_encode(['checksums' => ['../wp-config.php' => self::MD5_A]]),
            'unsafe absolute path' => (string) json_encode(['checksums' => ['/etc/passwd' => self::MD5_A]]),
            'unsafe drive path' => (string) json_encode(['checksums' => ['C:/wp-config.php' => self::MD5_A]]),
            'unsafe backslash path' => (string) json_encode(['checksums' => ['wp-includes\\version.php' => self::MD5_A]]),
            'empty path' => (string) json_encode(['checksums' => ['' => self::MD5_A]]),
            'uppercase hash' => (string) json_encode(['checksums' => ['wp-includes/version.php' => strtoupper(self::MD5_A)]]),
            'short hash' => (string) json_encode(['checksums' => ['wp-includes/version.php' => 'abc123']]),
            'non-hex hash' => (string) json_encode(['checksums' => ['wp-includes/version.php' => str_repeat('z', 32)]]),
            'non-string hash' => (string) json_encode(['checksums' => ['wp-includes/version.php' => 12345]]),
        ];

        foreach ($cases as $label => $body) {
            $h = $this->make();
            $h['control']->http = static fn (string $url, array $args): mixed => $body === null
                ? ['response' => ['code' => 200]]
                : ['response' => ['code' => 200], 'body' => $body];

            $state = $h['verifier']->run();

            self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_INVALID, $state['status'], $label . ' must be refused as an invalid manifest.');
            self::assertSame([], $h['calls']['exists'], $label . ' must probe no file at all.');
            self::assertSame([], $h['calls']['size'], $label . ' must probe no file size at all.');
            self::assertSame([], $h['calls']['md5'], $label . ' must hash no file at all.');
            self::assertSame(0, $state['changed']['total']);
            self::assertSame(0, $state['missing']['total']);
            self::assertSame(0, $state['unreadable']['total']);
            self::assertSame(0, $state['skipped']['total']);
        }
    }

    public function testAFalseChecksumsAnswerIsReportedAsNotServedAndLeavesProgressUntouched(): void
    {
        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"checksums":false}'];

        $state = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_NOT_SERVED, $state['status'], 'WordPress.org publishes no manifest for this version and locale.');
        self::assertSame([], $h['calls']['exists'], 'No file may be probed.');
        self::assertSame([], $h['calls']['size'], 'No file size may be probed.');
        self::assertSame([], $h['calls']['md5'], 'No file may be hashed.');
        // The run records its own outcome so the panel can diagnose the cause;
        // no file is probed and no finding is created.
        $stored = $this->store[CoreChecksumVerifier::STATE_OPTION_NAME] ?? null;
        self::assertIsArray($stored, 'The run stores its observed status.');
        self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_NOT_SERVED, $stored['status'] ?? null);
        self::assertSame(0, $stored['changed']['total'] ?? 0);
        self::assertSame(0, $stored['missing']['total'] ?? 0);

    }

    public function testAValidManifestClassifiesEveryFileOutcome(): void
    {
        $sizes = [
            '/site/wp-includes/version.php' => 100,
            '/site/wp-admin/changed.php' => 200,
            '/site/wp-includes/huge.php' => CoreChecksumVerifier::MAX_FILE_BYTES + 1,
            '/site/wp-includes/nosize.php' => false,
        ];
        $md5s = [
            '/site/wp-includes/version.php' => self::MD5_A,
            '/site/wp-admin/changed.php' => self::MD5_C,
            '/site/wp-includes/huge.php' => self::MD5_A,
            '/site/wp-includes/nosize.php' => self::MD5_A,
        ];

        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse([
            'wp-includes/version.php' => self::MD5_A,
            'wp-admin/changed.php' => self::MD5_B,
            'wp-admin/gone.php' => self::MD5_A,
            'wp-content/keep.php' => self::MD5_A,
            'wp-includes/huge.php' => self::MD5_A,
            'wp-includes/nosize.php' => self::MD5_A,
        ]);
        $h['control']->exists = static fn (string $path): bool => $path !== '/site/wp-admin/gone.php';
        $h['control']->size = static fn (string $path): int|false => $sizes[$path] ?? 100;
        $h['control']->md5 = static fn (string $path): string|false => $md5s[$path] ?? false;

        $state = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status']);
        self::assertSame(1, $state['schema']);
        self::assertSame('6.8.1', $state['core_version']);
        self::assertSame('es_ES', $state['locale']);
        self::assertSame(5, $state['total'], 'The wp-content entry is excluded from the total.');
        self::assertSame(5, $state['cursor'], 'Every comparable manifest entry was visited.');
        self::assertTrue($state['pass_complete']);
        self::assertSame(1_700_000_000, $state['last_run_at']);
        self::assertSame(2, $state['hashed_this_run'], 'Only the matched and changed files had their md5 computed.');

        self::assertSame([
            'total' => 1,
            'items' => [['path' => 'wp-admin/changed.php', 'expected' => self::MD5_B, 'actual' => self::MD5_C]],
        ], $state['changed'], 'A differing hash is reported with the expected and the actual md5.');
        self::assertSame(['total' => 1, 'items' => ['wp-admin/gone.php']], $state['missing']);
        self::assertSame(
            ['total' => 1, 'items' => ['wp-includes/nosize.php']],
            $state['unreadable'],
            'A failing md5 or an unusable size probe is unverifiable, never a match.'
        );
        self::assertSame(
            ['total' => 1, 'items' => ['wp-includes/huge.php']],
            $state['skipped'],
            'A file above the 8 MiB bound is skipped as unverifiable.'
        );
        self::assertNotContains('/site/wp-content/keep.php', $h['calls']['exists'], 'A wp-content entry is never probed, even when present.');
        self::assertNotContains('/site/wp-content/keep.php', $h['calls']['md5']);

        self::assertNotContains('/site/wp-admin/gone.php', $h['calls']['md5'], 'A missing file is never hashed.');
        self::assertNotContains('/site/wp-includes/huge.php', $h['calls']['md5'], 'A skipped file is never hashed.');
        self::assertSame($state, $h['verifier']->read(), 'The run stores the state it returns.');
    }

    public function testTheSliceIsBoundedByFileCountAndTheNextRunContinuesFromTheCursor(): void
    {
        $entries = self::entries(200);
        $changed = ['wp-includes/file-005.php' => self::MD5_B, 'wp-includes/file-160.php' => self::MD5_B];

        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($changed + $entries);
        $h['control']->size = static fn (string $path): int|false => 100;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $first = $h['verifier']->run();

        self::assertSame(200, $first['total']);
        self::assertSame(CoreChecksumVerifier::MAX_FILES_PER_RUN, $first['cursor'], 'The first run stops after the bounded slice of 150 files.');
        self::assertSame(CoreChecksumVerifier::MAX_FILES_PER_RUN, $first['hashed_this_run']);
        self::assertFalse($first['pass_complete']);
        self::assertSame(
            ['total' => 1, 'items' => [['path' => 'wp-includes/file-005.php', 'expected' => self::MD5_B, 'actual' => self::MD5_A]]],
            $first['changed']
        );
        self::assertCount(CoreChecksumVerifier::MAX_FILES_PER_RUN, $h['calls']['md5']);

        $second = $h['verifier']->run();

        self::assertSame(200, $second['cursor'], 'The second run continues from the stored cursor and finishes the pass.');
        self::assertSame(50, $second['hashed_this_run'], 'Only the unvisited remainder is hashed.');
        self::assertTrue($second['pass_complete']);
        self::assertCount(200, $h['calls']['md5'], 'No file is hashed twice within one pass.');
        self::assertSame(
            [
                'total' => 2,
                'items' => [
                    ['path' => 'wp-includes/file-005.php', 'expected' => self::MD5_B, 'actual' => self::MD5_A],
                    ['path' => 'wp-includes/file-160.php', 'expected' => self::MD5_B, 'actual' => self::MD5_A],
                ],
            ],
            $second['changed'],
            'Findings accumulate during a pass instead of being replaced by the last slice.'
        );
    }

    public function testTheByteBudgetStopsTheSliceBeforeOverflowAndResumesAtThatEntry(): void
    {
        $threeMiB = 3145728;

        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse([
            'wp-admin/a.php' => self::MD5_A,
            'wp-admin/b.php' => self::MD5_A,
            'wp-admin/c.php' => self::MD5_A,
        ]);
        $h['control']->size = static fn (string $path): int|false => $threeMiB;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $first = $h['verifier']->run();

        self::assertSame(2, $first['hashed_this_run'], 'Two 3 MiB files fit in the 8 MiB budget; the third would overflow it.');
        self::assertSame(2, $first['cursor'], 'The overflowed entry stays unvisited so the next run resumes exactly there.');
        self::assertFalse($first['pass_complete']);
        self::assertSame(['/site/wp-admin/a.php', '/site/wp-admin/b.php'], $h['calls']['md5']);

        $second = $h['verifier']->run();

        self::assertSame(3, $second['cursor']);
        self::assertSame(1, $second['hashed_this_run']);
        self::assertTrue($second['pass_complete']);
        self::assertSame('/site/wp-admin/c.php', $h['calls']['md5'][2], 'The third entry is hashed first on the next run.');
    }

    public function testListsAreBoundedAtFiftyWhileTheTotalsKeepTheRealCount(): void
    {
        $entries = [];
        for ($i = 0; $i < 60; ++$i) {
            $entries[sprintf('wp-admin/changed-%03d.php', $i)] = self::MD5_B;
        }

        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($entries);
        $h['control']->exists = static fn (string $path): bool => true;
        $h['control']->size = static fn (string $path): int|false => 10;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $state = $h['verifier']->run();

        self::assertSame(60, $state['changed']['total'], 'The count keeps the real number of findings.');
        self::assertCount(CoreChecksumVerifier::MAX_LIST_ENTRIES, $state['changed']['items'], 'The stored list stops at 50 entries.');
        self::assertSame('wp-admin/changed-000.php', $state['changed']['items'][0]['path']);
        self::assertSame('wp-admin/changed-049.php', $state['changed']['items'][49]['path']);
        self::assertSame($state, $h['verifier']->read(), 'A bounded list with its real total is a valid stored state.');

        $missingEntries = [];
        for ($i = 0; $i < 55; ++$i) {
            $missingEntries[sprintf('wp-admin/gone-%03d.php', $i)] = self::MD5_A;
        }

        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($missingEntries);
        $h['control']->exists = static fn (string $path): bool => false;

        $missing = $h['verifier']->run();

        self::assertSame(55, $missing['missing']['total']);
        self::assertCount(CoreChecksumVerifier::MAX_LIST_ENTRIES, $missing['missing']['items']);
        self::assertSame([], $h['calls']['md5'], 'Missing files are never hashed.');
    }

    public function testAVersionOrLocaleChangeRestartsThePassAndClearsFindings(): void
    {
        $entries = self::entries(200);

        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(
            ['wp-includes/file-005.php' => self::MD5_B] + $entries
        );
        $h['control']->size = static fn (string $path): int|false => 100;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $first = $h['verifier']->run();
        self::assertSame(150, $first['cursor']);
        self::assertSame(1, $first['changed']['total']);

        $second = $h['verifier']->run();
        self::assertSame(200, $second['cursor']);
        self::assertTrue($second['pass_complete']);
        self::assertSame(1, $second['changed']['total']);

        // Now the manifest expects the file as it is installed today and the
        // locale changed: the pass restarts at the first manifest entry and the
        // accumulated finding of the previous pass is cleared.
        $h['control']->locale = 'en_US';
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($entries);
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $localeChange = $h['verifier']->run();

        self::assertSame('en_US', $localeChange['locale']);
        self::assertSame(150, $localeChange['cursor'], 'A locale change restarts the pass from the first manifest entry.');
        self::assertSame(150, $localeChange['hashed_this_run']);
        self::assertFalse($localeChange['pass_complete']);
        self::assertSame(0, $localeChange['changed']['total'], 'A restarted pass clears the findings of the previous pass.');
        self::assertSame([], $localeChange['changed']['items']);

        // A version change restarts the pass the same way, recording the new version.
        $h['control']->version = '6.9';
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(
            ['wp-includes/file-005.php' => self::MD5_B] + $entries
        );
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $versionChange = $h['verifier']->run();

        self::assertSame('6.9', $versionChange['core_version']);
        self::assertSame(150, $versionChange['cursor']);
        self::assertSame(1, $versionChange['changed']['total'], 'The restarted pass reports the finding it sees, not an accumulation of earlier passes.');
        self::assertSame('wp-includes/file-005.php', $versionChange['changed']['items'][0]['path']);
    }

    public function testAPassCompletedThenANewPassClearsTheAccumulatedFindings(): void
    {
        $entries = ['wp-admin/a.php' => self::MD5_B, 'wp-admin/b.php' => self::MD5_A, 'wp-admin/c.php' => self::MD5_A];

        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($entries);
        $h['control']->size = static fn (string $path): int|false => 10;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $first = $h['verifier']->run();

        self::assertTrue($first['pass_complete']);
        self::assertSame(3, $first['cursor']);
        self::assertSame(1, $first['changed']['total']);

        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse([
            'wp-admin/a.php' => self::MD5_A,
            'wp-admin/b.php' => self::MD5_A,
            'wp-admin/c.php' => self::MD5_A,
        ]);

        $second = $h['verifier']->run();

        self::assertSame(3, $second['cursor']);
        self::assertSame(3, $second['hashed_this_run'], 'A completed pass is followed by a new pass from the first entry.');
        self::assertTrue($second['pass_complete']);
        self::assertSame(0, $second['changed']['total'], 'The new pass clears the accumulated findings of the completed pass.');
        self::assertSame([], $second['changed']['items']);
    }

    public function testAManifestFailureKeepsTheCursorAndFindingsAndOnlyUpdatesStatusAndTimestamp(): void
    {
        $entries = self::entries(200);

        $h = $this->make(['now' => 1_700_000_000]);
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(
            ['wp-includes/file-005.php' => self::MD5_B] + $entries
        );
        $h['control']->size = static fn (string $path): int|false => 100;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $first = $h['verifier']->run();
        $probesAfterFirst = [$h['calls']['exists'], $h['calls']['size'], $h['calls']['md5']];

        $h['control']->now = 1_700_000_500;
        $h['control']->http = static fn (string $url, array $args): mixed => null;

        $unavailable = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE, $unavailable['status']);
        self::assertSame($first['cursor'], $unavailable['cursor'], 'A failed manifest keeps the stored cursor.');
        self::assertSame($first['total'], $unavailable['total']);
        self::assertFalse($unavailable['pass_complete']);
        self::assertSame($first['core_version'], $unavailable['core_version']);
        self::assertSame($first['locale'], $unavailable['locale']);
        self::assertSame($first['changed'], $unavailable['changed'], 'A failed manifest keeps the accumulated findings.');
        self::assertSame($first['missing'], $unavailable['missing']);
        self::assertSame(1_700_000_500, $unavailable['last_run_at'], 'Only the status and the run timestamp change.');
        self::assertSame(0, $unavailable['hashed_this_run'], 'Nothing was hashed on the failed run.');
        self::assertSame($probesAfterFirst, [$h['calls']['exists'], $h['calls']['size'], $h['calls']['md5']], 'A failed manifest probes no file.');
        self::assertSame($unavailable, $h['verifier']->read());

        $h['control']->now = 1_700_001_000;
        $h['control']->http = static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"checksums":{}}'];

        $invalid = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_INVALID, $invalid['status']);
        self::assertSame($first['cursor'], $invalid['cursor']);
        self::assertSame($first['changed'], $invalid['changed']);
        self::assertSame(1_700_001_000, $invalid['last_run_at']);

        // The next reachable manifest resumes where the pass stopped and keeps
        // the earlier findings: the outage lost no progress.
        $h['control']->now = 1_700_001_500;
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(
            ['wp-includes/file-005.php' => self::MD5_B] + $entries
        );

        $resumed = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $resumed['status']);
        self::assertSame(200, $resumed['cursor']);
        self::assertTrue($resumed['pass_complete']);
        self::assertSame(50, $resumed['hashed_this_run']);
        self::assertSame(1, $resumed['changed']['total'], 'The finding reported before the outage is still part of the same pass.');
    }

    public function testAManifestFailureOnTheFirstRunStoresAFailClosedState(): void
    {
        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => null;

        $state = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE, $state['status']);
        self::assertSame(0, $state['cursor']);
        self::assertSame(0, $state['total']);
        self::assertFalse($state['pass_complete']);
        self::assertSame(0, $state['hashed_this_run']);
        self::assertSame('6.8.1', $state['core_version']);
        self::assertSame('es_ES', $state['locale']);
        self::assertSame(1_700_000_000, $state['last_run_at']);
        self::assertSame(['total' => 0, 'items' => []], $state['changed']);
        self::assertSame(['total' => 0, 'items' => []], $state['missing']);
        self::assertSame(['total' => 0, 'items' => []], $state['unreadable']);
        self::assertSame(['total' => 0, 'items' => []], $state['skipped']);
        self::assertSame($state, $h['verifier']->read(), 'The first run still stores a readable failure state.');
    }

    public function testTheStoredStateCarriesTheDocumentedSchemaAndKeyOrder(): void
    {
        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(['wp-includes/version.php' => self::MD5_A]);
        $h['control']->size = static fn (string $path): int|false => 10;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $state = $h['verifier']->run();

        self::assertSame([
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
        ], array_keys($state));
        self::assertSame('bastion_security_wp_core_integrity_state', CoreChecksumVerifier::STATE_OPTION_NAME);
        self::assertSame($state, $this->store[CoreChecksumVerifier::STATE_OPTION_NAME] ?? null);
    }

    public function testAMalformedStoredStateReadsAsAbsentAndIsReplacedWithoutAFatal(): void
    {
        $valid = [
            'schema' => 1,
            'core_version' => '6.8.1',
            'locale' => 'es_ES',
            'cursor' => 1,
            'total' => 2,
            'hashed_this_run' => 1,
            'pass_complete' => false,
            'changed' => ['total' => 0, 'items' => []],
            'missing' => ['total' => 0, 'items' => []],
            'unreadable' => ['total' => 0, 'items' => []],
            'skipped' => ['total' => 0, 'items' => []],
            'last_run_at' => 1_700_000_000,
            'status' => CoreChecksumVerifier::STATUS_CHECKED,
        ];

        $malformed = [
            'a string' => 'garbage',
            'an integer' => 42,
            'an empty array' => [],
            'wrong schema' => ['schema' => 2] + $valid,
            'missing a key' => array_diff_key($valid, ['status' => true]),
            'extra key' => $valid + ['extra' => true],
            'empty version' => ['core_version' => ''] + $valid,
            'empty locale' => ['locale' => ''] + $valid,
            'negative cursor' => ['cursor' => -1] + $valid,
            'cursor beyond total' => ['cursor' => 3] + $valid,
            'negative total' => ['total' => -1, 'cursor' => 0] + $valid,
            'complete with pending cursor' => ['pass_complete' => true] + $valid,
            'negative hashed count' => ['hashed_this_run' => -1] + $valid,
            'non-boolean pass_complete' => ['pass_complete' => 1] + $valid,
            'zero timestamp' => ['last_run_at' => 0] + $valid,
            'unknown status' => ['status' => 'weird'] + $valid,
            'record with wrong keys' => ['changed' => ['count' => 0, 'items' => []]] + $valid,
            'record total below its list' => ['changed' => ['total' => 0, 'items' => [['path' => 'a.php', 'expected' => self::MD5_A, 'actual' => self::MD5_B]]]] + $valid,
            'list longer than fifty' => ['missing' => ['total' => 51, 'items' => array_fill(0, 51, 'a.php')]] + $valid,
            'unsafe path in a list' => ['missing' => ['total' => 1, 'items' => ['../wp-config.php']]] + $valid,
            'non-list items' => ['missing' => ['total' => 1, 'items' => ['x' => 'a.php']]] + $valid,
            'changed item with a bad md5' => ['changed' => ['total' => 1, 'items' => [['path' => 'a.php', 'expected' => 'XYZ', 'actual' => self::MD5_B]]]] + $valid,
            'changed item missing a key' => ['changed' => ['total' => 1, 'items' => [['path' => 'a.php', 'expected' => self::MD5_A]]]] + $valid,
        ];

        foreach ($malformed as $label => $stored) {
            $h = $this->make(['stored' => $stored]);
            $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse([
                'wp-admin/a.php' => self::MD5_A,
                'wp-admin/b.php' => self::MD5_A,
            ]);
            $h['control']->size = static fn (string $path): int|false => 10;
            $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

            self::assertNull($h['verifier']->read(), $label . ' must read as an absent state instead of throwing.');

            $state = $h['verifier']->run();

            self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status'], $label . ' must be replaced by a fresh, valid run.');
            self::assertSame(2, $state['cursor']);
            self::assertTrue($state['pass_complete']);
            self::assertSame($state, $h['verifier']->read(), $label . ' must leave a readable state behind.');
        }
    }

    public function testAnUnresolvableCoreRootFailsClosedWithoutFetchingOrProbing(): void
    {
        $calls = ['http' => 0, 'exists' => 0];
        $store = [];
        $verifier = new CoreChecksumVerifier(
            http: static function (string $url, array $args) use (&$calls): mixed {
                ++$calls['http'];

                return null;
            },
            version: static fn (): string => '6.8.1',
            locale: static fn (): string => 'es_ES',
            root: static fn (): string => '',
            exists: static function (string $path) use (&$calls): bool {
                ++$calls['exists'];

                return false;
            },
            sizeOf: static fn (string $path): int|false => false,
            md5: static fn (string $path): string|false => false,
            clock: static fn (): int => 1_700_000_000,
            readOption: static function () use (&$store): mixed {
                return $store[CoreChecksumVerifier::STATE_OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store): bool {
                $store[CoreChecksumVerifier::STATE_OPTION_NAME] = $value;

                return true;
            },
        );

        $state = $verifier->run();

        self::assertSame(
            CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE,
            $state['status'],
            'Without a core root no local file can be located, so the run fails closed instead of reporting every manifest file as missing.'
        );
        self::assertSame(0, $state['missing']['total'], 'A failed run must never report every file as missing.');
        self::assertSame(0, $calls['http'], 'An unresolvable root does not even fetch the manifest.');
        self::assertSame(0, $calls['exists'], 'An unresolvable root probes no file.');
        self::assertSame($state, $verifier->read());
    }

    public function testAManifestWithADifferentEntryCountRestartsThePass(): void
    {
        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(self::entries(200));
        $h['control']->size = static fn (string $path): int|false => 100;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $first = $h['verifier']->run();
        self::assertSame(150, $first['cursor']);
        self::assertSame(200, $first['total']);

        // A stored index only names an entry while the manifest keeps its
        // entries: a manifest with a different entry count restarts the pass
        // instead of resuming at an index that names something else.
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(self::entries(100));

        $second = $h['verifier']->run();

        self::assertSame(100, $second['total']);
        self::assertSame(100, $second['cursor']);
        self::assertSame(100, $second['hashed_this_run']);
        self::assertTrue($second['pass_complete']);
    }

    public function testReadToleratesAThrowingOptionSeam(): void
    {
        $calls = 0;
        $verifier = new CoreChecksumVerifier(
            http: static fn (string $url, array $args): mixed => null,
            version: static fn (): string => '6.8.1',
            locale: static fn (): string => 'es_ES',
            root: static fn (): string => '/site',
            exists: static fn (string $path): bool => true,
            sizeOf: static fn (string $path): int|false => 10,
            md5: static fn (string $path): string|false => self::MD5_A,
            clock: static fn (): int => 1_700_000_000,
            readOption: static function () use (&$calls): mixed {
                ++$calls;

                throw new \RuntimeException('option store unavailable');
            },
            writeOption: static fn (array $value): bool => true,
        );

        self::assertNull($verifier->read(), 'A failing option read must read as an absent state.');
        self::assertSame(1, $calls);
    }

    public function testTheOptionLockIsAcquiredWithAnOwnershipTokenAndReleasedAfterEveryRun(): void
    {
        self::assertSame('bastion_security_wp_core_integrity_lock', CoreChecksumVerifier::LOCK_OPTION);

        $h = $this->make();
        $midRunStore = null;
        $h['control']->http = static function (string $url, array $args) use (&$h, &$midRunStore): mixed {
            $midRunStore = $h['locks'][CoreChecksumVerifier::LOCK_OPTION] ?? null;

            return self::manifestResponse(['wp-includes/version.php' => self::MD5_A]);
        };
        $h['control']->size = static fn (string $path): int|false => 10;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $state = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status']);
        self::assertCount(1, $h['calls']['lockAcquire'], 'A run acquires the lock.');
        $token = $h['calls']['lockAcquire'][0];
        self::assertMatchesRegularExpression('/^[0-9a-f]{32}-[0-9]{1,20}$/', $token, 'The ownership token is bin2hex(random_bytes(16)) with its acquisition timestamp for staleness recovery.');
        self::assertSame($token, $midRunStore, 'While the run is verifying, the option store holds the token it took.');
        self::assertCount(1, $h['calls']['lockRelease'], 'The lock is released after a successful run.');
        self::assertSame($token, $h['calls']['lockRelease'][0], 'The release carries the token the run acquired.');
        self::assertArrayNotHasKey(CoreChecksumVerifier::LOCK_OPTION, $h['locks']);

        $h['control']->http = static fn (string $url, array $args): mixed => null;

        $failed = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE, $failed['status']);
        self::assertCount(2, $h['calls']['lockAcquire']);
        self::assertCount(2, $h['calls']['lockRelease'], 'A failing run still releases the lock.');
        self::assertArrayNotHasKey(CoreChecksumVerifier::LOCK_OPTION, $h['locks']);

        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(['wp-includes/version.php' => self::MD5_A]);

        $next = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $next['status'], 'A second sequential run proceeds after the release.');
        self::assertCount(3, $h['calls']['http']);
        self::assertCount(3, $h['calls']['lockRelease']);
    }

    public function testALockAlreadyHeldReturnsBusyWithoutFetchingProbingOrWriting(): void
    {
        $stored = [
            'schema' => 1,
            'core_version' => '6.8.1',
            'locale' => 'es_ES',
            'cursor' => 1,
            'total' => 2,
            'hashed_this_run' => 1,
            'pass_complete' => false,
            'changed' => ['total' => 0, 'items' => []],
            'missing' => ['total' => 0, 'items' => []],
            'unreadable' => ['total' => 0, 'items' => []],
            'skipped' => ['total' => 0, 'items' => []],
            'last_run_at' => 1_700_000_000,
            'status' => CoreChecksumVerifier::STATUS_CHECKED,
        ];
        $h = $this->make(['locked' => true, 'locked_at' => 1_700_000_000, 'stored' => $stored]);
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(['wp-includes/version.php' => self::MD5_A]);

        $state = $h['verifier']->run();

        self::assertSame('busy', CoreChecksumVerifier::STATUS_BUSY);
        self::assertSame(['status' => CoreChecksumVerifier::STATUS_BUSY], $state);
        self::assertSame([], $h['calls']['http'], 'A busy run fetches no manifest.');
        self::assertSame([], $h['calls']['exists'], 'A busy run probes no file.');
        self::assertSame([], $h['calls']['size']);
        self::assertSame([], $h['calls']['md5']);
        self::assertSame([], $h['calls']['lockAcquire'], 'A busy run does not acquire the lock.');
        self::assertSame([], $h['calls']['lockRelease'], 'A busy run does not release a lock it does not own.');
        self::assertSame($stored, $this->store[CoreChecksumVerifier::STATE_OPTION_NAME], 'A busy run writes no option.');
        self::assertSame($stored, $h['verifier']->read(), 'Busy is never stored.');
        self::assertArrayHasKey(CoreChecksumVerifier::LOCK_OPTION, $h['locks'], 'The other run keeps its lock.');
    }

    public function testALockAcquisitionFailureWithAnAbsentLockIsReportedAsNotRecordedWithoutSideEffects(): void
    {
        $acquisitions = [
            'returns false' => static fn (string $name, string $token): bool => false,
            'throws' => static function (string $name, string $token): bool {
                throw new \RuntimeException('option store unavailable');
            },
        ];

        foreach ($acquisitions as $label => $lockAcquire) {
            $http = 0;
            $reads = 0;
            $releases = 0;
            $writes = 0;
            $verifier = new CoreChecksumVerifier(
                http: static function (string $url, array $args) use (&$http): mixed {
                    ++$http;

                    return ['response' => ['code' => 200], 'body' => '{"checksums":{"wp-includes/version.php":"' . self::MD5_A . '"}}'];
                },
                version: static fn (): string => '6.8.1',
                locale: static fn (): string => 'es_ES',
                root: static fn (): string => '/site',
                exists: static fn (string $path): bool => true,
                sizeOf: static fn (string $path): int|false => 10,
                md5: static fn (string $path): string|false => self::MD5_A,
                clock: static fn (): int => 1_700_000_000,
                readOption: static fn (): mixed => null,
                writeOption: static function (array $value) use (&$writes): bool {
                    ++$writes;

                    return true;
                },
                pluginVersion: static fn (): string => '9.9.9',
                lockAcquire: $lockAcquire,
                lockRead: static function (string $name) use (&$reads): mixed {
                    ++$reads;

                    return false;
                },
                lockRelease: static function (string $name, string $token) use (&$releases): bool {
                    ++$releases;

                    return true;
                },
            );

            $state = $verifier->run();

            self::assertSame('not_recorded', CoreChecksumVerifier::STATUS_NOT_RECORDED);
            self::assertSame(['status' => CoreChecksumVerifier::STATUS_NOT_RECORDED], $state, $label . ' cannot be recorded as a run.');
            self::assertSame(0, $http, $label . ' must fetch no manifest.');
            self::assertSame(0, $writes, $label . ' must write no state.');
            self::assertSame(0, $releases, $label . ' must not release a lock it never acquired.');
            self::assertSame(2, $reads, $label . ' re-reads the lock once after the failed acquisition.');
        }
    }

    public function testALockAcquisitionFailureWhileAnotherRunHoldsTheLockReturnsBusy(): void
    {
        $http = 0;
        $writes = 0;
        $releases = 0;
        $reads = 0;
        $verifier = new CoreChecksumVerifier(
            http: static function (string $url, array $args) use (&$http): mixed {
                ++$http;

                return ['response' => ['code' => 200], 'body' => '{"checksums":{"wp-includes/version.php":"' . self::MD5_A . '"}}'];
            },
            version: static fn (): string => '6.8.1',
            locale: static fn (): string => 'es_ES',
            root: static fn (): string => '/site',
            exists: static fn (string $path): bool => true,
            sizeOf: static fn (string $path): int|false => 10,
            md5: static fn (string $path): string|false => self::MD5_A,
            clock: static fn (): int => 1_700_000_000,
            readOption: static fn (): mixed => null,
            writeOption: static function (array $value) use (&$writes): bool {
                ++$writes;

                return true;
            },
            pluginVersion: static fn (): string => '9.9.9',
            lockAcquire: static fn (string $name, string $token): bool => false,
            lockRead: static function (string $name) use (&$reads): mixed {
                ++$reads;

                // The lock option reads back empty before the acquisition and
                // holds another run's token by the time the run re-reads it.
                return $reads === 1 ? false : 'a-token-held-by-another-run-' . (string) (int) (1_700_000_000);
            },
            lockRelease: static function (string $name, string $token) use (&$releases): bool {
                ++$releases;

                return true;
            },
        );

        $state = $verifier->run();

        self::assertSame(['status' => CoreChecksumVerifier::STATUS_BUSY], $state, 'A non-empty lock read after the failed acquisition is the lock of another run.');
        self::assertSame(0, $http, 'A busy run fetches no manifest.');
        self::assertSame(0, $writes, 'A busy run writes no state.');
        self::assertSame(0, $releases, 'A busy run does not release a lock it does not own.');
        self::assertSame(2, $reads, 'The lock is read once before the acquisition and once after it fails.');
    }

    public function testTheReleaseDeletesOnlyTheRunsOwnTokenAndLeavesAForeignTokenUntouched(): void
    {
        $h = $this->make();
        $h['control']->http = static function (string $url, array $args) use (&$h): mixed {
            // Another run takes over the lock while this one is verifying: the
            // stored token is no longer the one this run acquired.
            $h['locks'][CoreChecksumVerifier::LOCK_OPTION] = 'a-token-from-a-later-run';

            return self::manifestResponse(['wp-includes/version.php' => self::MD5_A]);
        };
        $h['control']->size = static fn (string $path): int|false => 10;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $state = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status']);
        self::assertCount(1, $h['calls']['lockAcquire']);
        self::assertCount(1, $h['calls']['lockRelease'], 'The release is attempted after the run, whatever its outcome.');
        self::assertSame(
            'a-token-from-a-later-run',
            $h['locks'][CoreChecksumVerifier::LOCK_OPTION] ?? null,
            'The release deletes only the token the run itself took; a foreign token is left untouched.'
        );
        self::assertSame($h['calls']['lockAcquire'][0], $h['calls']['lockRelease'][0], 'The release is checked against the token the run acquired.');
    }

    public function testTheDefaultLocaleSeamUsesTheInstalledPackageLocaleAndNeverTheInterfaceLocale(): void
    {
        $GLOBALS['cerrojo_test_locale'] = 'es_ES';
        $cases = [
            'unset package locale' => [null, true, 'en_US'],
            'empty package locale' => ['', false, 'en_US'],
            'integer package locale' => [42, false, 'en_US'],
            'null package locale' => [null, false, 'en_US'],
            'array package locale' => [['es_ES'], false, 'en_US'],
            'explicit package locale' => ['es_ES', false, 'es_ES'],
        ];

        foreach ($cases as $label => [$packageLocale, $unset, $expectedLocale]) {
            if ($unset) {
                unset($GLOBALS['wp_local_package']);
            } else {
                $GLOBALS['wp_local_package'] = $packageLocale;
            }

            $h = $this->make(['defaultLocale' => true]);
            $h['control']->version = '7.2';
            $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(['wp-admin/a.php' => self::MD5_A]);
            $h['control']->size = static fn (string $path): int|false => 10;
            $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

            $state = $h['verifier']->run();

            self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status'], $label . ' must succeed.');
            self::assertCount(1, $h['calls']['http'], $label . ' must make one request.');
            self::assertSame(
                'https://api.wordpress.org/core/checksums/1.0/?version=7.2&locale=' . $expectedLocale,
                $h['calls']['http'][0]['url'],
                $label . ' must request the installed package locale, never get_locale().'
            );
            self::assertSame($expectedLocale, $state['locale'], $label . ' must store the manifest locale used.');
        }

        $GLOBALS['cerrojo_test_locale'] = 'fr_FR';
        $GLOBALS['wp_local_package'] = 'es_ES';
        $h = $this->make(['defaultLocale' => true]);
        $h['control']->version = '7.2';
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(['wp-admin/a.php' => self::MD5_A]);
        $h['control']->size = static fn (string $path): int|false => 10;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $h['verifier']->run();

        self::assertSame(
            'https://api.wordpress.org/core/checksums/1.0/?version=7.2&locale=es_ES',
            $h['calls']['http'][0]['url'],
            'A declared package locale wins over the interface locale.'
        );
    }

    public function testAFalseChecksumsAnswerForANonEnglishPackageRequestsEnglishOnceAndSkipsVersionPhp(): void
    {
        $h = $this->make();
        $h['control']->version = '7.2';
        $h['control']->locale = 'es_ES';
        $h['control']->http = static function (string $url, array $args): mixed {
            if (str_contains($url, 'locale=es_ES')) {
                return ['response' => ['code' => 200], 'body' => '{"checksums":false}'];
            }

            return self::manifestResponse([
                'wp-admin/a.php' => self::MD5_A,
                'wp-includes/version.php' => self::MD5_A,
            ]);
        };
        $h['control']->size = static fn (string $path): int|false => 10;
        $h['control']->md5 = static fn (string $path): string|false => $path === '/site/wp-includes/version.php' ? self::MD5_B : self::MD5_A;

        $state = $h['verifier']->run();

        self::assertSame(
            [
                'https://api.wordpress.org/core/checksums/1.0/?version=7.2&locale=es_ES',
                'https://api.wordpress.org/core/checksums/1.0/?version=7.2&locale=en_US',
            ],
            array_column($h['calls']['http'], 'url'),
            'The same run must request the English manifest exactly once after a checksums:false answer.'
        );
        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status']);
        self::assertSame('en_US', $state['locale'], 'The state stores the locale of the manifest actually used.');
        self::assertSame(2, $state['total']);
        self::assertSame(2, $state['cursor']);
        self::assertSame(1, $state['hashed_this_run'], 'Only the comparable manifest entry is hashed.');
        self::assertSame(['total' => 0, 'items' => []], $state['changed'], 'A tampered version.php on the fallback is never reported as changed.');
        self::assertSame(['total' => 1, 'items' => ['wp-includes/version.php']], $state['skipped'], 'The fallback reports version.php as skipped, not verified.');
        self::assertNotContains('/site/wp-includes/version.php', $h['calls']['exists'], 'The fallback must not probe version.php.');
        self::assertNotContains('/site/wp-includes/version.php', $h['calls']['size']);
        self::assertNotContains('/site/wp-includes/version.php', $h['calls']['md5']);
    }

    public function testAFalseChecksumsAnswerForTheEnglishPackageMakesNoSecondRequest(): void
    {
        $h = $this->make();
        $h['control']->version = '7.2';
        $h['control']->locale = 'en_US';
        $h['control']->http = static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"checksums":false}'];

        $state = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_NOT_SERVED, $state['status']);
        self::assertCount(1, $h['calls']['http'], 'An English package already requested the only manifest.');
        self::assertSame('https://api.wordpress.org/core/checksums/1.0/?version=7.2&locale=en_US', $h['calls']['http'][0]['url']);
        self::assertSame([], $h['calls']['exists']);
        self::assertSame([], $h['calls']['size']);
        self::assertSame([], $h['calls']['md5']);
    }

    public function testOnlyAChecksumsFalseAnswerTriggersTheEnglishFallback(): void
    {
        $cases = [
            'transport exception' => [static function (string $url, array $args): mixed {
                throw new \RuntimeException('network down');
            }, CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE],
            'null response' => [static fn (string $url, array $args): mixed => null, CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE],
            'http 503' => [static fn (string $url, array $args): mixed => ['response' => ['code' => 503], 'body' => '{"checksums":false}'], CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE],
            'invalid json' => [static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => 'not json'], CoreChecksumVerifier::STATUS_MANIFEST_INVALID],
            'empty checksums' => [static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"checksums":{}}'], CoreChecksumVerifier::STATUS_MANIFEST_INVALID],
            'malformed hash' => [static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"checksums":{"wp-admin/a.php":"bad"}}'], CoreChecksumVerifier::STATUS_MANIFEST_INVALID],
        ];

        foreach ($cases as $label => [$http, $expectedStatus]) {
            $h = $this->make();
            $h['control']->locale = 'es_ES';
            $h['control']->http = $http;

            $state = $h['verifier']->run();

            self::assertSame($expectedStatus, $state['status'], $label . ' must keep its current status.');
            self::assertCount(1, $h['calls']['http'], $label . ' must not make a second request.');
            self::assertStringContainsString('locale=es_ES', $h['calls']['http'][0]['url']);
            self::assertSame([], $h['calls']['exists'], $label . ' must probe no file.');
        }
    }

    public function testTheEnglishFallbackReportsItsOwnFailureAndIsRequestedOnlyOnce(): void
    {
        $cases = [
            'not served too' => [static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"checksums":false}'], CoreChecksumVerifier::STATUS_MANIFEST_NOT_SERVED],
            'transport failure' => [static fn (string $url, array $args): mixed => null, CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE],
            'non-200' => [static fn (string $url, array $args): mixed => ['response' => ['code' => 500], 'body' => ''], CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE],
            'invalid body' => [static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '[]'], CoreChecksumVerifier::STATUS_MANIFEST_INVALID],
        ];

        foreach ($cases as $label => [$englishHttp, $expectedStatus]) {
            $h = $this->make();
            $h['control']->locale = 'es_ES';
            $h['control']->http = static function (string $url, array $args) use ($englishHttp): mixed {
                if (str_contains($url, 'locale=es_ES')) {
                    return ['response' => ['code' => 200], 'body' => '{"checksums":false}'];
                }

                return $englishHttp($url, $args);
            };

            $state = $h['verifier']->run();

            self::assertSame($expectedStatus, $state['status'], $label . ' fallback failure must be reported.');
            self::assertCount(2, $h['calls']['http'], $label . ' makes exactly one English request.');
            self::assertStringContainsString('locale=en_US', $h['calls']['http'][1]['url']);
            self::assertSame([], $h['calls']['exists'], $label . ' probes no file.');
            self::assertSame([], $h['calls']['md5']);
        }
    }

    public function testTheEnglishFallbackIsAlsoNotServedWhenEnglishAnswersChecksumsFalse(): void
    {
        $h = $this->make();
        $h['control']->version = '7.2';
        $h['control']->locale = 'es_ES';
        $h['control']->http = static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"checksums":false}'];

        $state = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_NOT_SERVED, $state['status']);
        self::assertCount(2, $h['calls']['http'], 'The English manifest is requested once before reporting not served.');
        self::assertSame(
            ['locale=es_ES', 'locale=en_US'],
            array_map(static fn (array $call): string => str_contains($call['url'], 'locale=es_ES') ? 'locale=es_ES' : 'locale=en_US', $h['calls']['http'])
        );
        self::assertSame([], $h['calls']['exists']);
        self::assertSame([], $h['calls']['md5']);
    }

    public function testWpContentEntriesAreExcludedFromComparisonTotalAndFindings(): void
    {
        $h = $this->make();
        $h['control']->locale = 'en_US';
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse([
            'wp-admin/a.php' => self::MD5_A,
            'wp-content/changed.php' => self::MD5_B,
            'wp-content/huge.php' => self::MD5_A,
            'wp-content/missing.php' => self::MD5_A,
            'wp-includes/version.php' => self::MD5_A,
        ]);
        $h['control']->exists = static fn (string $path): bool => ! str_ends_with($path, 'missing.php');
        $h['control']->size = static fn (string $path): int|false => 10;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $state = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status']);
        self::assertSame(2, $state['total'], 'wp-content entries are not counted in the total.');
        self::assertSame(2, $state['cursor']);
        self::assertTrue($state['pass_complete']);
        self::assertSame(2, $state['hashed_this_run']);
        self::assertSame(['total' => 0, 'items' => []], $state['changed']);
        self::assertSame(['total' => 0, 'items' => []], $state['missing']);
        self::assertSame(['total' => 0, 'items' => []], $state['unreadable']);
        self::assertSame(['total' => 0, 'items' => []], $state['skipped']);
        foreach (['exists', 'size', 'md5'] as $probe) {
            foreach ($h['calls'][$probe] as $path) {
                self::assertStringNotContainsString('/wp-content/', $path, 'No wp-content entry may be probed.');
            }
        }
    }

    public function testAMalformedWpContentEntryStillRefusesTheWholeManifest(): void
    {
        $cases = [
            'bad hash' => ['wp-admin/a.php' => self::MD5_A, 'wp-content/evil.php' => 'not-an-md5'],
            'unsafe traversal' => ['wp-content/../wp-config.php' => self::MD5_A],
            'empty path' => ['' => self::MD5_A],
            'backslash' => ['wp-content/evil\\path.php' => self::MD5_A],
        ];

        foreach ($cases as $label => $checksums) {
            $h = $this->make();
            $h['control']->locale = 'es_ES';
            $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($checksums);

            $state = $h['verifier']->run();

            self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_INVALID, $state['status'], $label . ' must refuse the manifest.');
            self::assertCount(1, $h['calls']['http'], $label . ' must not fall back for an invalid manifest.');
            self::assertSame([], $h['calls']['exists'], $label . ' must probe no file.');
            self::assertSame([], $h['calls']['size']);
            self::assertSame([], $h['calls']['md5']);
        }
    }

    public function testAManifestWithOnlyWpContentEntriesIsInvalid(): void
    {
        foreach (['en_US', 'es_ES'] as $packageLocale) {
            $h = $this->make();
            $h['control']->locale = $packageLocale;
            $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse([
                'wp-content/a.php' => self::MD5_A,
                'wp-content/b.php' => self::MD5_B,
            ]);

            $state = $h['verifier']->run();

            self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_INVALID, $state['status'], 'A manifest with nothing left to compare is invalid.');
            self::assertCount(1, $h['calls']['http'], 'A served manifest with nothing left to compare does not fall back.');
            self::assertSame([], $h['calls']['exists']);
            self::assertSame([], $h['calls']['size']);
            self::assertSame([], $h['calls']['md5']);
        }
    }

    public function testAnEnglishFallbackPassResumesAcrossRunsInsteadOfRestarting(): void
    {
        $entries = self::entries(200);
        $manifest = $entries + ['wp-content/bundled.php' => self::MD5_B];
        $changed = ['wp-includes/file-005.php' => self::MD5_B];

        $h = $this->make();
        $h['control']->version = '7.2';
        $h['control']->locale = 'es_ES';
        $h['control']->http = static function (string $url, array $args) use ($manifest, $changed): mixed {
            if (str_contains($url, 'locale=es_ES')) {
                return ['response' => ['code' => 200], 'body' => '{"checksums":false}'];
            }

            return self::manifestResponse($changed + $manifest);
        };
        $h['control']->size = static fn (string $path): int|false => 100;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $first = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $first['status']);
        self::assertSame('en_US', $first['locale']);
        self::assertSame(200, $first['total'], 'The filtered entry list excludes wp-content on every fallback run.');
        self::assertSame(150, $first['cursor']);
        self::assertSame(150, $first['hashed_this_run']);
        self::assertFalse($first['pass_complete']);
        self::assertSame(1, $first['changed']['total']);
        self::assertCount(2, $h['calls']['http']);

        $second = $h['verifier']->run();

        self::assertSame('en_US', $second['locale']);
        self::assertSame(200, $second['cursor'], 'The second fallback run resumes from the stored cursor.');
        self::assertSame(50, $second['hashed_this_run']);
        self::assertTrue($second['pass_complete']);
        self::assertSame(1, $second['changed']['total'], 'Accumulated findings survive a resumed fallback pass.');
        self::assertCount(4, $h['calls']['http'], 'Each run re-decides the fallback identically with two requests.');
        self::assertSame(
            ['locale=es_ES', 'locale=en_US', 'locale=es_ES', 'locale=en_US'],
            array_map(static fn (array $call): string => str_contains($call['url'], 'locale=es_ES') ? 'locale=es_ES' : 'locale=en_US', $h['calls']['http'])
        );
    }

    public function testATamperedVersionPhpIsReportedAsChangedWhenThePackagesOwnManifestIsUsed(): void
    {
        $h = $this->make();
        $h['control']->version = '7.2';
        $h['control']->locale = 'es_ES';
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse([
            'wp-admin/a.php' => self::MD5_A,
            'wp-includes/version.php' => self::MD5_A,
        ]);
        $h['control']->size = static fn (string $path): int|false => 10;
        $h['control']->md5 = static fn (string $path): string|false => $path === '/site/wp-includes/version.php' ? self::MD5_B : self::MD5_A;

        $state = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status']);
        self::assertSame('es_ES', $state['locale']);
        self::assertCount(1, $h['calls']['http'], 'A served package manifest makes no English request.');
        self::assertStringContainsString('locale=es_ES', $h['calls']['http'][0]['url']);
        self::assertSame(
            ['total' => 1, 'items' => [['path' => 'wp-includes/version.php', 'expected' => self::MD5_A, 'actual' => self::MD5_B]]],
            $state['changed']
        );
        self::assertSame(['total' => 0, 'items' => []], $state['skipped']);
    }

    public function testAStoredEsEsStateRestartsThePassOnTheNextSuccessfulRun(): void
    {
        $entries = self::entries(200);
        $h = $this->make(['stored' => $this->state()]);
        $h['control']->locale = 'en_US';
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($entries);
        $h['control']->size = static fn (string $path): int|false => 100;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        self::assertSame($this->state(), $h['verifier']->read(), 'A previously stored es_ES state still validates.');

        $state = $h['verifier']->run();

        self::assertSame('en_US', $state['locale'], 'The state records the locale of the manifest actually used.');
        self::assertSame(150, $state['hashed_this_run'], 'The locale change restarts from the first entry instead of resuming at 150.');
        self::assertSame(150, $state['cursor']);
        self::assertSame(0, $state['changed']['total'], 'The restarted pass clears the stale es_ES finding.');
        self::assertFalse($state['pass_complete']);
    }

    public function testAnOldNotServedEsEsStateUpgradesToAFreshPassOnTheEnglishFallback(): void
    {
        $entries = self::entries(200);
        $stored = $this->state(['core_version' => '7.2', 'status' => CoreChecksumVerifier::STATUS_MANIFEST_NOT_SERVED]);
        $h = $this->make(['stored' => $stored]);
        $h['control']->version = '7.2';
        $h['control']->locale = 'es_ES';
        $h['control']->http = static function (string $url, array $args) use ($entries): mixed {
            if (str_contains($url, 'locale=es_ES')) {
                return ['response' => ['code' => 200], 'body' => '{"checksums":false}'];
            }

            return self::manifestResponse($entries);
        };
        $h['control']->size = static fn (string $path): int|false => 100;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        self::assertSame($stored, $h['verifier']->read(), 'An old es_ES not-served state still validates.');

        $state = $h['verifier']->run();

        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status']);
        self::assertSame('7.2', $state['core_version']);
        self::assertSame('en_US', $state['locale']);
        self::assertSame(150, $state['hashed_this_run'], 'The old es_ES not-served state restarts as a fresh en_US pass.');
        self::assertSame(0, $state['changed']['total'], 'The old es_ES finding is cleared.');
        self::assertFalse($state['pass_complete']);
        self::assertCount(2, $h['calls']['http']);
    }

    public function testABudgetedRunDownloadsTheManifestAndTakesTheLockOnceAcrossSeveralSlices(): void
    {
        $entries = self::entries(500);
        $changed = [
            'wp-includes/file-005.php' => self::MD5_B,
            'wp-includes/file-160.php' => self::MD5_B,
            'wp-includes/file-310.php' => self::MD5_B,
        ];

        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($changed + $entries);
        $h['control']->size = static fn (string $path): int|false => 100;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;
        $locksDuringWrites = [];
        $h['control']->afterWrite = static function () use (&$h, &$locksDuringWrites): void {
            $locksDuringWrites[] = $h['locks'][CoreChecksumVerifier::LOCK_OPTION] ?? null;
            $h['control']->now += 1;
        };

        $state = $h['verifier']->runBudgeted(3);

        self::assertCount(1, $h['calls']['http'], 'One budgeted run downloads the manifest once for all its slices.');
        self::assertCount(1, $h['calls']['lockAcquire'], 'One budgeted run takes one lock for all its slices.');
        self::assertCount(1, $h['calls']['lockRelease'], 'The one lock is released when the budgeted run ends.');
        self::assertCount(3, $h['writes'], 'The run persists after every slice, and the 3 s budget stops before a fourth slice.');
        self::assertCount(3, $locksDuringWrites, 'Every persisted slice happens while the one run holds its lock.');
        foreach ($locksDuringWrites as $token) {
            self::assertSame($h['calls']['lockAcquire'][0], $token, 'The lock stays held by this run across every slice.');
        }

        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status']);
        self::assertSame(500, $state['total']);
        self::assertSame(450, $state['cursor'], 'The 3 s budget is checked between slices, after three slices took one second each.');
        self::assertFalse($state['pass_complete']);
        self::assertSame(450, $state['hashed_this_run'], 'The run keeps the count of files hashed across all its slices.');
        self::assertSame(3, $state['changed']['total'], 'Findings accumulate across every slice of the same run.');
        self::assertSame(
            ['wp-includes/file-005.php', 'wp-includes/file-160.php', 'wp-includes/file-310.php'],
            array_column($state['changed']['items'], 'path')
        );
        self::assertCount(450, $h['calls']['md5'], 'No file is hashed twice across the slices of one run.');
        self::assertSame($state, $h['verifier']->read(), 'The last persisted slice is a complete valid stored state.');

        foreach ($h['writes'] as $index => $written) {
            self::assertSame([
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
            ], array_keys($written), 'Every slice persists the documented schema.');
            self::assertSame(150 * ($index + 1), $written['cursor']);
            self::assertSame(150 * ($index + 1), $written['hashed_this_run']);
            self::assertFalse($written['pass_complete']);
            self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $written['status']);
            self::assertSame($index + 1, $written['changed']['total'], 'Each persisted slice is a valid accumulation of the slices so far.');
        }
    }

    public function testABudgetedRunCompletesTheCurrentPassAndNeverCrossesIntoAnother(): void
    {
        $entries = self::entries(200);
        $changed = ['wp-includes/file-005.php' => self::MD5_B];

        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($changed + $entries);
        $h['control']->size = static fn (string $path): int|false => 100;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $first = $h['verifier']->runBudgeted(20);

        self::assertTrue($first['pass_complete']);
        self::assertSame(200, $first['cursor']);
        self::assertSame(200, $first['hashed_this_run']);
        self::assertSame(1, $first['changed']['total']);
        self::assertCount(1, $h['calls']['http']);
        self::assertCount(1, $h['calls']['lockAcquire']);
        self::assertCount(1, $h['calls']['lockRelease']);
        self::assertCount(2, $h['writes'], 'Two slices complete the pass and the run stops there.');

        // The run after a completed pass begins a new pass, then stops when
        // that new pass completes instead of starting yet another one.
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($entries);

        $second = $h['verifier']->runBudgeted(20);

        self::assertTrue($second['pass_complete']);
        self::assertSame(200, $second['cursor']);
        self::assertSame(200, $second['hashed_this_run'], 'The new pass clears the previous run count and counts its own files.');
        self::assertSame(0, $second['changed']['total'], 'The new pass clears the accumulated findings.');
        self::assertCount(2, $h['calls']['http'], 'Each budgeted run downloads the manifest once.');
        self::assertCount(2, $h['calls']['lockAcquire']);
        self::assertCount(2, $h['calls']['lockRelease']);
        self::assertCount(4, $h['writes'], 'The second run persists only the two slices of its own pass.');
        self::assertCount(400, $h['calls']['md5'], 'The two slices of the new pass hash the 200 files once each.');
    }

    public function testABudgetedRunUsesTheEnglishFallbackOnceForAllItsSlices(): void
    {
        $entries = self::entries(200);

        $h = $this->make();
        $h['control']->version = '7.2';
        $h['control']->locale = 'es_ES';
        $h['control']->http = static function (string $url, array $args) use ($entries): mixed {
            if (str_contains($url, 'locale=es_ES')) {
                return ['response' => ['code' => 200], 'body' => '{"checksums":false}'];
            }

            return self::manifestResponse($entries);
        };
        $h['control']->size = static fn (string $path): int|false => 100;
        $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;

        $state = $h['verifier']->runBudgeted(20);

        self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status']);
        self::assertSame('en_US', $state['locale']);
        self::assertSame(200, $state['cursor']);
        self::assertTrue($state['pass_complete']);
        self::assertCount(2, $h['calls']['http'], 'The budgeted run makes the package and fallback requests once, not once per slice.');
        self::assertSame(
            ['locale=es_ES', 'locale=en_US'],
            array_map(static fn (array $call): string => str_contains($call['url'], 'locale=es_ES') ? 'locale=es_ES' : 'locale=en_US', $h['calls']['http'])
        );
        self::assertCount(1, $h['calls']['lockAcquire']);
        self::assertCount(1, $h['calls']['lockRelease']);
        self::assertCount(2, $h['writes'], 'A fallback pass persisting two slices writes two valid states.');
    }

    public function testABudgetedRunStoresAManifestFailureOnceAndProbesNothing(): void
    {
        $h = $this->make();
        $h['control']->http = static fn (string $url, array $args): mixed => null;

        $state = $h['verifier']->runBudgeted(3);

        self::assertSame(CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE, $state['status']);
        self::assertCount(1, $h['calls']['http']);
        self::assertCount(1, $h['writes']);
        self::assertCount(1, $h['calls']['lockAcquire']);
        self::assertCount(1, $h['calls']['lockRelease']);
        self::assertSame([], $h['calls']['exists']);
        self::assertSame([], $h['calls']['size']);
        self::assertSame([], $h['calls']['md5']);
        self::assertSame($state, $h['verifier']->read());
    }

    public function testABusyBudgetedRunFetchesProbesAndWritesNothing(): void
    {
        $h = $this->make(['locked' => true, 'locked_at' => 1_700_000_000]);
        $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(['wp-includes/version.php' => self::MD5_A]);

        $state = $h['verifier']->runBudgeted(3);

        self::assertSame(['status' => CoreChecksumVerifier::STATUS_BUSY], $state);
        self::assertSame([], $h['calls']['http']);
        self::assertSame([], $h['calls']['exists']);
        self::assertSame([], $h['calls']['lockAcquire']);
        self::assertSame([], $h['calls']['lockRelease']);
        self::assertSame([], $h['writes']);
    }

    public function testABudgetedRunWithAStillOrBackwardsClockFinishesThePassWithOneManifestOneLockAndOneRelease(): void
    {
        foreach (['stands still' => false, 'goes backwards' => true] as $label => $backwards) {
            $entries = self::entries(500);
            $h = $this->make();
            $h['control']->now = 1_700_000_100;
            $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($entries);
            $h['control']->size = static fn (string $path): int|false => 100;
            $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;
            $h['control']->afterWrite = static function () use (&$h, $backwards): void {
                if ($backwards) {
                    $h['control']->now -= 10;
                }
            };

            $state = $h['verifier']->runBudgeted(3);

            self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $state['status'], $label);
            self::assertSame(500, $state['cursor'], $label . ' must finish the pass instead of stopping on a non-advancing clock.');
            self::assertSame(500, $state['total']);
            self::assertTrue($state['pass_complete'], $label);
            self::assertSame(500, $state['hashed_this_run'], $label);
            self::assertCount(1, $h['calls']['http'], $label . ' downloads the manifest once.');
            self::assertCount(1, $h['calls']['lockAcquire'], $label . ' takes one lock.');
            self::assertCount(1, $h['calls']['lockRelease'], $label . ' releases that one lock.');
            self::assertCount(4, $h['writes'], $label . ' persists each of the four slices.');
            self::assertSame($state, $h['verifier']->read(), $label);
        }
    }

    /**
     * @param array<string, mixed> $config
     * @return array<string, mixed>
     */
    private function make(array $config = []): array
    {
        $this->store = [];
        if (array_key_exists('stored', $config)) {
            $this->store[CoreChecksumVerifier::STATE_OPTION_NAME] = $config['stored'];
        }

        $store = &$this->store;
        $writes = [];
        $useDefaultLocale = ($config['defaultLocale'] ?? false) === true;
        $locks = [];
        $heldAt = (int) ($config['locked_at'] ?? 0);
        if (($config['locked'] ?? false) === true) {
            $locks[CoreChecksumVerifier::LOCK_OPTION] = 'a-token-held-by-another-run-' . max(1, $heldAt);
        }
        $control = (object) [
            'http' => static fn (string $url, array $args): mixed => null,
            'version' => '6.8.1',
            'locale' => 'es_ES',
            'now' => 1_700_000_000,
            'exists' => static fn (string $path): bool => true,
            'size' => static fn (string $path): int|false => 100,
            'md5' => static fn (string $path): string|false => self::MD5_A,
            'afterWrite' => null,
        ];
        $calls = ['http' => [], 'exists' => [], 'size' => [], 'md5' => [], 'lockAcquire' => [], 'lockRelease' => []];

        $verifier = new CoreChecksumVerifier(
            http: static function (string $url, array $args) use (&$calls, $control): mixed {
                $calls['http'][] = ['url' => $url, 'args' => $args];

                return ($control->http)($url, $args);
            },
            version: static fn (): string => (string) $control->version,
            locale: $useDefaultLocale ? null : static fn (): string => (string) $control->locale,
            root: static fn (): string => '/site',
            exists: static function (string $path) use (&$calls, $control): bool {
                $calls['exists'][] = $path;

                return (bool) ($control->exists)($path);
            },
            sizeOf: static function (string $path) use (&$calls, $control): int|false {
                $calls['size'][] = $path;

                return ($control->size)($path);
            },
            md5: static function (string $path) use (&$calls, $control): string|false {
                $calls['md5'][] = $path;

                return ($control->md5)($path);
            },
            clock: static fn (): int => (int) $control->now,
            readOption: static function () use (&$store): mixed {
                return $store[CoreChecksumVerifier::STATE_OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store, &$writes, $control): bool {
                $store[CoreChecksumVerifier::STATE_OPTION_NAME] = $value;
                $writes[] = $value;
                if (is_callable($control->afterWrite)) {
                    ($control->afterWrite)($value);
                }

                return true;
            },
            pluginVersion: static fn (): string => '9.9.9',
            lockRead: static function (string $name) use (&$locks): mixed {
                return $locks[$name] ?? false;
            },
            lockAcquire: static function (string $name, string $token) use (&$locks, &$calls): bool {
                $calls['lockAcquire'][] = $token;
                if (array_key_exists($name, $locks)) {
                    return false;
                }
                $locks[$name] = $token;

                return true;
            },
            lockRelease: static function (string $name, string $token) use (&$locks, &$calls): bool {
                $calls['lockRelease'][] = $token;
                if (($locks[$name] ?? null) !== $token) {
                    return false;
                }
                unset($locks[$name]);

                return true;
            },
        );

        return [
            'verifier' => $verifier,
            'control' => $control,
            'calls' => &$calls,
            'writes' => &$writes,
            'store' => &$store,
            'locks' => &$locks,
        ];
    }

    /**
     * @param array<string, mixed> $overrides
     * @return array<string, mixed>
     */
    private function state(array $overrides = []): array
    {
        return array_merge([
            'schema' => 1,
            'core_version' => '6.8.1',
            'locale' => 'es_ES',
            'cursor' => 150,
            'total' => 200,
            'hashed_this_run' => 150,
            'pass_complete' => false,
            'changed' => ['total' => 1, 'items' => [['path' => 'wp-admin/stale.php', 'expected' => self::MD5_A, 'actual' => self::MD5_B]]],
            'missing' => ['total' => 0, 'items' => []],
            'unreadable' => ['total' => 0, 'items' => []],
            'skipped' => ['total' => 0, 'items' => []],
            'last_run_at' => 1_700_000_000,
            'status' => CoreChecksumVerifier::STATUS_CHECKED,
        ], $overrides);
    }

    /**
     * @param array<string, string> $checksums
     * @return array<string, mixed>
     */
    private static function manifestResponse(array $checksums): array
    {
        return [
            'response' => ['code' => 200],
            'body' => (string) json_encode(['checksums' => $checksums]),
        ];
    }

    /** @return array<string, string> */
    private static function entries(int $count): array
    {
        $entries = [];
        for ($i = 0; $i < $count; ++$i) {
            $entries[sprintf('wp-includes/file-%03d.php', $i)] = self::MD5_A;
        }

        return $entries;
    }
}
}
