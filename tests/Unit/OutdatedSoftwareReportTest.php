<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use BastionSecurityWP\Security\OutdatedSoftwareReport;
use PHPUnit\Framework\TestCase;

/**
 * The outdated-software report: installed core, plugins and themes compared
 * against the latest versions published on WordPress.org, with the age of the
 * last published release.
 *
 * Every seam is injected, so no test touches the network or the filesystem.
 * The answers refused here are the ones that would otherwise turn a broken or
 * unusable WordPress.org response into a false "up to date": an unreachable
 * endpoint, a non-200 status, a body that is not JSON (a PHP-serialized theme
 * answer included) and any version string outside the validated shape. All of
 * them are `unknown`, never up to date.
 */
final class OutdatedSoftwareReportTest extends TestCase
{
    private const PLUGIN_ENDPOINT = 'https://api.wordpress.org/plugins/info/1.0/';
    private const THEME_ENDPOINT = 'https://api.wordpress.org/themes/info/1.2/';
    private const NOW = 1_700_000_000;

    /** @var array<string, mixed> */
    private array $store = [];

    protected function tearDown(): void
    {
        $this->store = [];
    }

    public function testTheCoreRequestUsesTheExactUrlAndBoundedArgs(): void
    {
        $h = $this->make();
        $h['control']->http = self::respond([
            OutdatedSoftwareReport::CORE_ENDPOINT => ['offers' => [['current' => '6.8.2']]],
        ]);

        $h['report']->run();

        self::assertSame(
            [[
                'url' => 'https://api.wordpress.org/core/version-check/1.7/',
                'args' => [
                    'timeout' => 10,
                    'sslverify' => true,
                    'redirection' => 0,
                    'user-agent' => 'Cerrojo Security Toolkit/9.9.9',
                ],
            ]],
            $h['calls']['http'],
            'Core must be queried once at the WordPress.org version-check endpoint with the bounded args and a user-agent naming the plugin and version.'
        );
    }

    public function testEachPluginAndThemeIsOneRequestWithItsOwnEndpointAndEncodedSlug(): void
    {
        $h = $this->make();
        $h['control']->plugins = ['odd slug&more' => ['name' => 'Odd', 'version' => '1.0']];
        $h['control']->themes = ['my theme&x' => ['name' => 'Mine', 'version' => '1.0']];
        $h['control']->http = self::respond([
            OutdatedSoftwareReport::CORE_ENDPOINT => ['offers' => [['current' => '6.8.1']]],
            self::PLUGIN_ENDPOINT . 'odd%20slug%26more.json' => ['version' => '1.0', 'last_updated' => '2023-11-13 22:13:20 GMT'],
            self::THEME_ENDPOINT . '?action=theme_information&request[slug]=my%20theme%26x' => ['version' => '1.0', 'last_updated' => '2023-11-13 22:13:20 GMT'],
        ]);

        $rows = $h['report']->run();

        self::assertSame(OutdatedSoftwareReport::STATUS_CHECKED, $rows);
        self::assertCount(3, $h['calls']['http'], 'One request for core and one per installed plugin and theme.');
        self::assertSame(
            'https://api.wordpress.org/plugins/info/1.0/odd%20slug%26more.json',
            $h['calls']['http'][1]['url'],
            'The plugin slug is URL encoded in its information endpoint.'
        );
        self::assertSame(
            'https://api.wordpress.org/themes/info/1.2/?action=theme_information&request[slug]=my%20theme%26x',
            $h['calls']['http'][2]['url'],
            'The theme slug is URL encoded in the theme information query.'
        );
        foreach ([1, 2] as $index) {
            self::assertSame(
                [
                    'timeout' => 10,
                    'sslverify' => true,
                    'redirection' => 0,
                    'user-agent' => 'Cerrojo Security Toolkit/9.9.9',
                ],
                $h['calls']['http'][$index]['args'],
                'Every item request carries the same bounded args.'
            );
        }
    }

    public function testVersionComparisonClassifiesOutdatedAndUpToDate(): void
    {
        $h = $this->make();
        $h['control']->coreVersion = '6.8.1';
        $h['control']->plugins = [
            'older' => ['name' => 'Older', 'version' => '5.0'],
            'same' => ['name' => 'Same', 'version' => '5.0'],
            'newer' => ['name' => 'Newer', 'version' => '6.0'],
        ];
        $h['control']->themes = ['theme-one' => ['name' => 'Theme One', 'version' => '1.5.0']];
        $h['control']->http = self::respond([
            OutdatedSoftwareReport::CORE_ENDPOINT => ['offers' => [['current' => '6.8.2']]],
            self::PLUGIN_ENDPOINT . 'older.json' => ['version' => '5.1'],
            self::PLUGIN_ENDPOINT . 'same.json' => ['version' => '5.0'],
            self::PLUGIN_ENDPOINT . 'newer.json' => ['version' => '5.9'],
            self::THEME_ENDPOINT . '?action=theme_information&request[slug]=theme-one' => ['version' => '1.6'],
        ]);

        $status = $h['report']->run();
        $report = $h['report']->lastReport();

        self::assertSame(OutdatedSoftwareReport::STATUS_CHECKED, $status);
        self::assertNotNull($report);
        self::assertSame(['installed' => '6.8.1', 'latest' => '6.8.2', 'outdated' => true, 'unknown' => false], $report['core']);

        $bySlug = [];
        foreach ($report['items'] as $item) {
            $bySlug[$item['slug']] = $item;
        }

        self::assertTrue($bySlug['older']['outdated'], 'A higher published version makes the installed plugin outdated.');
        self::assertSame('5.1', $bySlug['older']['latest']);
        self::assertFalse($bySlug['same']['outdated'], 'The same version is not outdated.');
        self::assertFalse($bySlug['newer']['outdated'], 'An installed version above the published one is reported as not outdated, never guessed.');
        self::assertTrue($bySlug['theme-one']['outdated'], 'Themes are compared the same way, and a trailing .0 is a valid version segment.');
        self::assertSame('1.6', $bySlug['theme-one']['latest']);
        self::assertSame(2, $report['outdated_count']);
        self::assertSame(0, $report['unknown_count']);
        self::assertSame(0, $report['skipped']);
    }

    public function testTheAgeIsComputedFromTheApiDateAndIsNullWhenMissingOrInvalid(): void
    {
        $h = $this->make();
        $h['control']->plugins = [
            'three-days' => ['name' => 'Three', 'version' => '1.0'],
            'part-day' => ['name' => 'Part', 'version' => '1.0'],
            'missing' => ['name' => 'Missing', 'version' => '1.0'],
            'invalid' => ['name' => 'Invalid', 'version' => '1.0'],
            'non-string' => ['name' => 'NonString', 'version' => '1.0'],
        ];
        $h['control']->http = self::respond([
            OutdatedSoftwareReport::CORE_ENDPOINT => ['offers' => [['current' => '6.8.1']]],
            self::PLUGIN_ENDPOINT . 'three-days.json' => ['version' => '1.0', 'last_updated' => '2023-11-11 22:13:20 GMT'],
            self::PLUGIN_ENDPOINT . 'part-day.json' => ['version' => '1.0', 'last_updated' => '2023-11-13 22:13:20 GMT'],
            self::PLUGIN_ENDPOINT . 'missing.json' => ['version' => '1.0'],
            self::PLUGIN_ENDPOINT . 'invalid.json' => ['version' => '1.0', 'last_updated' => 'not a date'],
            self::PLUGIN_ENDPOINT . 'non-string.json' => ['version' => '1.0', 'last_updated' => ['2023-11-11']],
        ]);

        $h['report']->run();
        $report = $h['report']->lastReport();

        self::assertNotNull($report);
        $bySlug = [];
        foreach ($report['items'] as $item) {
            $bySlug[$item['slug']] = $item;
        }

        self::assertSame(3, $bySlug['three-days']['age_days'], 'The age is the whole number of days between the published date and the run time.');
        self::assertSame(1, $bySlug['part-day']['age_days'], 'Age days are whole days, not rounded.');
        self::assertNull($bySlug['missing']['age_days'], 'A missing published date leaves the age unknown.');
        self::assertNull($bySlug['invalid']['age_days'], 'An unparsable published date leaves the age unknown.');
        self::assertNull($bySlug['non-string']['age_days'], 'A published date that is not a string leaves the age unknown.');
    }

    public function testACoreFailureIsUnavailableAndLeavesTheCoreUnknown(): void
    {
        $cases = [
            'unreachable' => static fn (string $url, array $args): mixed => null,
            'throwing seam' => static function (string $url, array $args): mixed {
                throw new \RuntimeException('network down');
            },
            'http 503' => static fn (string $url, array $args): mixed => ['response' => ['code' => 503], 'body' => ''],
            'non-json body' => static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => 'this is not json'],
            'no offers key' => static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"other":1}'],
            'empty offers' => static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"offers":[]}'],
            'invalid latest version' => static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"offers":[{"current":"6.9-beta1"}]}'],
            'non-string latest version' => static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"offers":[{"current":69}]}'],
        ];

        foreach ($cases as $label => $http) {
            $h = $this->make();
            $h['control']->plugins = ['akismet' => ['name' => 'Akismet', 'version' => '5.0']];
            $h['control']->http = static function (string $url, array $args) use ($http): mixed {
                if (str_starts_with($url, 'https://api.wordpress.org/core/')) {
                    return $http($url, $args);
                }

                return ['response' => ['code' => 200], 'body' => (string) json_encode(['version' => '5.1'])];
            };

            $status = $h['report']->run();
            $report = $h['report']->lastReport();

            self::assertSame(OutdatedSoftwareReport::STATUS_UNAVAILABLE, $status, $label . ' must be reported as unavailable.');
            self::assertNotNull($report, $label . ' must store a readable record.');
            self::assertSame(
                ['installed' => '6.8.1', 'latest' => '', 'outdated' => false, 'unknown' => true],
                $report['core'],
                $label . ' must leave the core unknown, never up to date.'
            );
            self::assertSame(1, $report['outdated_count'], $label . ' still classifies the installed items it could reach.');
        }
    }

    public function testOneFailingPluginIsUnknownAndTheStatusIsPartial(): void
    {
        $h = $this->make();
        $h['control']->plugins = [
            'good' => ['name' => 'Good', 'version' => '1.0'],
            'broken' => ['name' => 'Broken', 'version' => '1.0'],
        ];
        $h['control']->http = self::respond([
            OutdatedSoftwareReport::CORE_ENDPOINT => ['offers' => [['current' => '6.8.1']]],
            self::PLUGIN_ENDPOINT . 'good.json' => ['version' => '1.5'],
            self::PLUGIN_ENDPOINT . 'broken.json' => ['response' => ['code' => 500], 'body' => ''],
        ]);

        $status = $h['report']->run();
        $report = $h['report']->lastReport();

        self::assertSame(OutdatedSoftwareReport::STATUS_PARTIAL, $status);
        self::assertNotNull($report);
        self::assertSame(1, $report['outdated_count']);
        self::assertSame(1, $report['unknown_count']);

        $bySlug = [];
        foreach ($report['items'] as $item) {
            $bySlug[$item['slug']] = $item;
        }

        self::assertSame(
            [
                'kind' => 'plugin',
                'slug' => 'broken',
                'name' => 'Broken',
                'installed' => '1.0',
                'latest' => '',
                'outdated' => false,
                'unknown' => true,
                'age_days' => null,
            ],
            $bySlug['broken'],
            'A failing plugin answer is reported as unknown and never as up to date.'
        );
        self::assertFalse($bySlug['good']['unknown']);
    }

    public function testANonJsonSerializedOrVersionlessBodyIsUnknown(): void
    {
        $bodies = [
            'php serialized theme answer' => 'a:2:{s:7:"version";s:5:"1.2.3";s:12:"last_updated";s:19:"2023-11-11 00:00:00";}',
            'plain text' => 'not json at all',
            'json list' => '[{"version":"1.2.3"}]',
            'json scalar' => '"1.2.3"',
            'json null' => 'null',
            'missing version' => '{"last_updated":"2023-11-11 22:13:20 GMT"}',
            'invalid version' => '{"version":"1.2.3-beta","last_updated":"2023-11-11 22:13:20 GMT"}',
            'too many segments' => '{"version":"1.2.3.4.5"}',
            'non-string version' => '{"version":123}',
            'empty version' => '{"version":"   "}',
        ];

        foreach ($bodies as $label => $body) {
            $h = $this->make();
            $h['control']->themes = ['theme-one' => ['name' => 'Theme One', 'version' => '1.0']];
            $h['control']->http = static function (string $url, array $args) use ($body): mixed {
                if (str_starts_with($url, 'https://api.wordpress.org/core/')) {
                    return ['response' => ['code' => 200], 'body' => '{"offers":[{"current":"6.8.1"}]}'];
                }

                return ['response' => ['code' => 200], 'body' => $body];
            };

            $status = $h['report']->run();
            $report = $h['report']->lastReport();

            self::assertNotNull($report, $label . ' must store a readable record.');
            self::assertSame(
                [
                    'kind' => 'theme',
                    'slug' => 'theme-one',
                    'name' => 'Theme One',
                    'installed' => '1.0',
                    'latest' => '',
                    'outdated' => false,
                    'unknown' => true,
                    'age_days' => $label === 'invalid version' || $label === 'missing version' ? 3 : null,
                ],
                $report['items'][0],
                $label . ' must be reported as unknown, never guessed and never up to date.'
            );
            self::assertSame(1, $report['unknown_count']);
            self::assertSame(OutdatedSoftwareReport::STATUS_UNAVAILABLE, $status, 'A run where nothing could be classified is unavailable.');
        }
    }

    public function testAnInvalidInstalledVersionIsUnknownAndAVersionWithWhitespaceIsTrimmed(): void
    {
        $h = $this->make();
        $h['control']->plugins = [
            'bad-installed' => ['name' => 'Bad Installed', 'version' => '1.0-beta'],
            'empty-installed' => ['name' => 'Empty Installed', 'version' => ''],
            'padded-latest' => ['name' => 'Padded', 'version' => '2.0'],
        ];
        $h['control']->http = self::respond([
            OutdatedSoftwareReport::CORE_ENDPOINT => ['offers' => [['current' => '6.8.1']]],
            self::PLUGIN_ENDPOINT . 'bad-installed.json' => ['version' => '1.5'],
            self::PLUGIN_ENDPOINT . 'empty-installed.json' => ['version' => '1.5'],
            self::PLUGIN_ENDPOINT . 'padded-latest.json' => ['version' => ' 2.0 '],
        ]);

        $status = $h['report']->run();
        $report = $h['report']->lastReport();

        self::assertSame(OutdatedSoftwareReport::STATUS_PARTIAL, $status);
        self::assertNotNull($report);

        $bySlug = [];
        foreach ($report['items'] as $item) {
            $bySlug[$item['slug']] = $item;
        }

        self::assertTrue($bySlug['bad-installed']['unknown'], 'An installed version outside the validated shape cannot be compared and reads as unknown.');
        self::assertFalse($bySlug['bad-installed']['outdated']);
        self::assertSame('1.0-beta', $bySlug['bad-installed']['installed'], 'The installed value is reported as found, only the comparison is refused.');
        self::assertTrue($bySlug['empty-installed']['unknown'], 'An empty installed version reads as unknown.');
        self::assertFalse($bySlug['padded-latest']['unknown']);
        self::assertSame('2.0', $bySlug['padded-latest']['latest'], 'A version is trimmed before it is validated.');
        self::assertFalse($bySlug['padded-latest']['outdated']);
    }

    public function testAtMost25PluginsAnd10ThemesAreQueriedAndTheRestIsSkipped(): void
    {
        $plugins = [];
        for ($i = 0; $i < 27; ++$i) {
            $plugins[sprintf('plugin-%02d', $i)] = ['name' => sprintf('Plugin %02d', $i), 'version' => '1.0'];
        }
        $themes = [];
        for ($i = 0; $i < 12; ++$i) {
            $themes[sprintf('theme-%02d', $i)] = ['name' => sprintf('Theme %02d', $i), 'version' => '1.0'];
        }

        $h = $this->make();
        $h['control']->plugins = $plugins;
        $h['control']->themes = $themes;
        $h['control']->http = static function (string $url, array $args): mixed {
            return ['response' => ['code' => 200], 'body' => str_starts_with($url, 'https://api.wordpress.org/core/')
                ? '{"offers":[{"current":"6.8.1"}]}'
                : (string) json_encode(['version' => '1.0'])];
        };

        $status = $h['report']->run();
        $report = $h['report']->lastReport();

        self::assertSame(OutdatedSoftwareReport::STATUS_CHECKED, $status);
        self::assertNotNull($report);
        self::assertCount(36, $h['calls']['http'], 'One core request plus at most 25 plugin and 10 theme requests.');
        self::assertSame(4, $report['skipped'], 'The plugins and themes above the bound are counted as skipped.');
        self::assertCount(35, $report['items']);
        self::assertSame(OutdatedSoftwareReport::MAX_PLUGINS, 25);
        self::assertSame(OutdatedSoftwareReport::MAX_THEMES, 10);

        $urls = array_column($h['calls']['http'], 'url');
        self::assertContains(self::PLUGIN_ENDPOINT . 'plugin-24.json', $urls);
        self::assertNotContains(self::PLUGIN_ENDPOINT . 'plugin-25.json', $urls, 'Plugins past the bound are never queried.');
        self::assertContains(self::THEME_ENDPOINT . '?action=theme_information&request[slug]=theme-09', $urls);
        self::assertNotContains(self::THEME_ENDPOINT . '?action=theme_information&request[slug]=theme-10', $urls, 'Themes past the bound are never queried.');
    }

    public function testOutdatedItemsComeFirstThenKindAndSlug(): void
    {
        $h = $this->make();
        $h['control']->plugins = [
            'zeta' => ['name' => 'Zeta', 'version' => '5.0'],
            'alpha' => ['name' => 'Alpha', 'version' => '1.0'],
            'mid' => ['name' => 'Mid', 'version' => '1.0'],
        ];
        $h['control']->themes = [
            'btheme' => ['name' => 'B Theme', 'version' => '1.0'],
            'atheme' => ['name' => 'A Theme', 'version' => '1.0'],
        ];
        $h['control']->http = self::respond([
            OutdatedSoftwareReport::CORE_ENDPOINT => ['offers' => [['current' => '6.8.1']]],
            self::PLUGIN_ENDPOINT . 'zeta.json' => ['version' => '5.1'],
            self::PLUGIN_ENDPOINT . 'alpha.json' => ['version' => '1.0'],
            self::PLUGIN_ENDPOINT . 'mid.json' => ['response' => ['code' => 500], 'body' => ''],
            self::THEME_ENDPOINT . '?action=theme_information&request[slug]=btheme' => ['version' => '2.0'],
            self::THEME_ENDPOINT . '?action=theme_information&request[slug]=atheme' => ['version' => '1.0'],
        ]);

        $h['report']->run();
        $report = $h['report']->lastReport();

        self::assertNotNull($report);
        self::assertSame(
            ['zeta', 'btheme', 'alpha', 'mid', 'atheme'],
            array_column($report['items'], 'slug'),
            'Outdated items are listed first, then kind and slug.'
        );
        self::assertSame(
            ['plugin', 'theme', 'plugin', 'plugin', 'theme'],
            array_column($report['items'], 'kind')
        );
    }

    public function testTheStoredRecordCarriesTheDocumentedOptionNameSchemaAndShape(): void
    {
        $h = $this->make();
        $h['control']->plugins = ['akismet' => ['name' => 'Akismet', 'version' => '5.0']];
        $h['control']->themes = ['twentytwentyfour' => ['name' => 'Twenty Twenty-Four', 'version' => '1.0']];
        $h['control']->http = self::respond([
            OutdatedSoftwareReport::CORE_ENDPOINT => ['offers' => [['current' => '6.8.2']]],
            self::PLUGIN_ENDPOINT . 'akismet.json' => ['version' => '5.1', 'last_updated' => '2023-11-11 22:13:20 GMT'],
            self::THEME_ENDPOINT . '?action=theme_information&request[slug]=twentytwentyfour' => ['version' => '1.0', 'last_updated' => '2023-11-14 22:13:20 GMT'],
        ]);

        $status = $h['report']->run();

        self::assertSame('bastion_security_wp_outdated_software_report', OutdatedSoftwareReport::REPORT_OPTION_NAME);
        self::assertSame([OutdatedSoftwareReport::REPORT_OPTION_NAME], array_keys($this->store), 'The run writes one option and nothing else.');
        self::assertSame(1, $h['calls']['write'], 'One run writes the stored record once.');

        $stored = $this->store[OutdatedSoftwareReport::REPORT_OPTION_NAME];

        self::assertSame(
            ['schema', 'checked_at', 'status', 'core', 'items', 'outdated_count', 'unknown_count', 'skipped'],
            array_keys($stored)
        );
        self::assertSame(
            ['installed', 'latest', 'outdated', 'unknown'],
            array_keys($stored['core'])
        );
        self::assertSame(
            ['kind', 'slug', 'name', 'installed', 'latest', 'outdated', 'unknown', 'age_days'],
            array_keys($stored['items'][0])
        );
        self::assertSame(1, $stored['schema']);
        self::assertSame(self::NOW, $stored['checked_at']);
        self::assertSame($status, $stored['status']);
        self::assertSame(OutdatedSoftwareReport::STATUS_CHECKED, $stored['status']);
        self::assertSame($stored, $h['report']->lastReport(), 'The stored record reads back exactly as written.');
    }

    public function testAMalformedStoredRecordReadsAsAbsentAndIsReplacedByAFreshRun(): void
    {
        $valid = [
            'schema' => 1,
            'checked_at' => self::NOW,
            'status' => OutdatedSoftwareReport::STATUS_CHECKED,
            'core' => ['installed' => '6.8.1', 'latest' => '6.8.2', 'outdated' => true, 'unknown' => false],
            'items' => [[
                'kind' => 'plugin',
                'slug' => 'akismet',
                'name' => 'Akismet',
                'installed' => '5.0',
                'latest' => '5.1',
                'outdated' => true,
                'unknown' => false,
                'age_days' => 3,
            ]],
            'outdated_count' => 1,
            'unknown_count' => 0,
            'skipped' => 0,
        ];

        $item = $valid['items'][0];
        $malformed = [
            'a string' => 'garbage',
            'an integer' => 42,
            'an empty array' => [],
            'wrong schema' => ['schema' => 2] + $valid,
            'missing a key' => array_diff_key($valid, ['skipped' => true]),
            'extra key' => $valid + ['extra' => true],
            'zero checked_at' => ['checked_at' => 0] + $valid,
            'unknown status' => ['status' => 'weird'] + $valid,
            'core with wrong keys' => ['core' => ['installed' => '6.8.1']] + $valid,
            'core outdated and unknown' => ['core' => ['installed' => '6.8.1', 'latest' => '6.8.2', 'outdated' => true, 'unknown' => true]] + $valid,
            'core with an invalid latest' => ['core' => ['installed' => '6.8.1', 'latest' => 'latest', 'outdated' => false, 'unknown' => false]] + $valid,
            'core with a non-bool flag' => ['core' => ['installed' => '6.8.1', 'latest' => '6.8.2', 'outdated' => 1, 'unknown' => false]] + $valid,
            'items not a list' => ['items' => ['a' => $item]] + $valid,
            'item missing a key' => ['items' => [array_diff_key($item, ['age_days' => true])]] + $valid,
            'item with an unknown kind' => ['items' => [['kind' => 'core'] + $item]] + $valid,
            'item with an empty slug' => ['items' => [['slug' => ''] + $item]] + $valid,
            'item with an empty name' => ['items' => [['name' => ''] + $item]] + $valid,
            'item with an invalid latest' => ['items' => [['latest' => '1.2.3-beta'] + $item]] + $valid,
            'item outdated and unknown' => ['items' => [['unknown' => true, 'outdated' => true] + $item]] + $valid,
            'item with a negative age' => ['items' => [['age_days' => -1] + $item]] + $valid,
            'item with a non-int age' => ['items' => [['age_days' => '3'] + $item]] + $valid,
            'item with an over-long slug' => ['items' => [['slug' => str_repeat('a', 101)] + $item]] + $valid,
            'more than fifty items' => ['items' => array_fill(0, 51, $item), 'outdated_count' => 51] + $valid,
            'negative outdated count' => ['outdated_count' => -1] + $valid,
            'outdated count below its list' => ['outdated_count' => 0] + $valid,
            'negative skipped count' => ['skipped' => -1] + $valid,
        ];

        foreach ($malformed as $label => $stored) {
            $h = $this->make(['stored' => $stored]);
            $h['control']->http = self::respond([
                OutdatedSoftwareReport::CORE_ENDPOINT => ['offers' => [['current' => '6.8.1']]],
            ]);

            self::assertNull($h['report']->lastReport(), $label . ' must read as an absent report instead of throwing.');

            $status = $h['report']->run();
            $report = $h['report']->lastReport();

            self::assertSame(OutdatedSoftwareReport::STATUS_CHECKED, $status, $label . ' must be replaced by a fresh valid run.');
            self::assertNotNull($report, $label . ' must leave a readable record behind.');
            self::assertSame(0, $report['outdated_count']);
        }
    }

    public function testAThrowingOptionSeamReadsAsAbsentAndAWriteFailureIsReportedAsNotRecorded(): void
    {
        $writes = 0;
        $report = new OutdatedSoftwareReport(
            httpGet: static fn (string $url, array $args): mixed => str_starts_with($url, 'https://api.wordpress.org/core/')
                ? ['response' => ['code' => 200], 'body' => '{"offers":[{"current":"6.8.1"}]}']
                : null,
            coreVersion: static fn (): string => '6.8.1',
            plugins: static fn (): array => [],
            themes: static fn (): array => [],
            clock: static fn (): int => self::NOW,
            readOption: static function (): mixed {
                throw new \RuntimeException('option store unavailable');
            },
            writeOption: static function (array $value) use (&$writes): bool {
                ++$writes;

                throw new \RuntimeException('option store unavailable');
            },
            pluginVersion: static fn (): string => '9.9.9',
        );

        self::assertNull($report->lastReport(), 'A failing option read reads as an absent report.');
        self::assertSame(OutdatedSoftwareReport::STATUS_NOT_RECORDED, $report->run(), 'A failing option write is reported as not recorded, never as a stored outcome.');
        self::assertSame(1, $writes);
    }

    public function testAWriteReturningFalseIsReportedAsNotRecorded(): void
    {
        $report = new OutdatedSoftwareReport(
            httpGet: static fn (string $url, array $args): mixed => str_starts_with($url, 'https://api.wordpress.org/core/')
                ? ['response' => ['code' => 200], 'body' => '{"offers":[{"current":"6.8.1"}]}']
                : null,
            coreVersion: static fn (): string => '6.8.1',
            plugins: static fn (): array => [],
            themes: static fn (): array => [],
            clock: static fn (): int => self::NOW,
            readOption: static fn (): mixed => null,
            writeOption: static fn (array $value): bool => false,
            pluginVersion: static fn (): string => '9.9.9',
        );

        self::assertSame(OutdatedSoftwareReport::STATUS_NOT_RECORDED, $report->run(), 'A rejected option write is reported as not recorded.');
        self::assertNull($report->lastReport());
    }

    public function testBoundedStringsAreStoredWithinTheirLimits(): void
    {
        $h = $this->make();
        $h['control']->plugins = ['long-name' => ['name' => str_repeat('N', 500), 'version' => str_repeat('1', 80)]];
        $h['control']->http = self::respond([
            OutdatedSoftwareReport::CORE_ENDPOINT => ['offers' => [['current' => '6.8.1']]],
            self::PLUGIN_ENDPOINT . 'long-name.json' => ['version' => str_repeat('9', 80)],
        ]);

        $h['report']->run();
        $report = $h['report']->lastReport();

        self::assertNotNull($report, 'Bounded strings keep the stored record valid.');
        self::assertLessThanOrEqual(200, strlen($report['items'][0]['name']), 'The installed name is bounded before it is stored.');
        self::assertLessThanOrEqual(50, strlen($report['items'][0]['installed']), 'The installed version is bounded before it is stored.');
        self::assertLessThanOrEqual(50, strlen($report['items'][0]['latest']), 'The published version is bounded before it is stored.');
    }

    public function testTheTotalTimeBudgetClipsTheTimeoutOfLaterRequestsAndStopsQuerying(): void
    {
        self::assertSame(20, OutdatedSoftwareReport::MAX_TOTAL_SECONDS);

        $h = $this->make();
        $control = $h['control'];
        $h['control']->plugins = [
            'first' => ['name' => 'First', 'version' => '1.0'],
            'second' => ['name' => 'Second', 'version' => '1.0'],
            'third' => ['name' => 'Third', 'version' => '1.0'],
        ];
        $h['control']->http = static function (string $url, array $args) use ($control): mixed {
            if (str_starts_with($url, 'https://api.wordpress.org/core/')) {
                $control->now += 11;

                return ['response' => ['code' => 200], 'body' => '{"offers":[{"current":"6.8.1"}]}'];
            }
            if (str_ends_with($url, '/first.json')) {
                $control->now += 9;

                return ['response' => ['code' => 200], 'body' => '{"version":"1.5"}'];
            }

            return ['response' => ['code' => 200], 'body' => '{"version":"1.5"}'];
        };

        $status = $h['report']->run();
        $report = $h['report']->lastReport();

        self::assertSame(OutdatedSoftwareReport::STATUS_PARTIAL, $status);
        self::assertCount(2, $h['calls']['http'], 'Core and one plugin were queried; the rest made no request.');
        self::assertSame(10, $h['calls']['http'][0]['args']['timeout'], 'The core request keeps the per-request timeout while the budget is ample.');
        self::assertSame(9, $h['calls']['http'][1]['args']['timeout'], 'The remaining budget clips the per-request timeout.');
        self::assertSame(
            [
                'https://api.wordpress.org/core/version-check/1.7/',
                self::PLUGIN_ENDPOINT . 'first.json',
            ],
            array_column($h['calls']['http'], 'url')
        );

        self::assertNotNull($report);
        $bySlug = [];
        foreach ($report['items'] as $item) {
            $bySlug[$item['slug']] = $item;
        }
        self::assertFalse($bySlug['first']['unknown']);
        self::assertTrue($bySlug['first']['outdated']);
        foreach (['second', 'third'] as $slug) {
            self::assertTrue($bySlug[$slug]['unknown'], $slug . ' was not queried and must be unknown, never up to date.');
            self::assertFalse($bySlug[$slug]['outdated']);
            self::assertSame('', $bySlug[$slug]['latest']);
            self::assertNull($bySlug[$slug]['age_days']);
        }
        self::assertSame(2, $report['unknown_count']);
        self::assertSame(1, $report['outdated_count']);
        self::assertSame(
            ['schema', 'checked_at', 'status', 'core', 'items', 'outdated_count', 'unknown_count', 'skipped'],
            array_keys($this->store[OutdatedSoftwareReport::REPORT_OPTION_NAME]),
            'The stored record shape is unchanged.'
        );
    }

    public function testABudgetSpentBeforeAnyItemMakesNoItemRequestAndClassifiesTheRemainderUnknown(): void
    {
        $h = $this->make();
        $control = $h['control'];
        $h['control']->plugins = [
            'akismet' => ['name' => 'Akismet', 'version' => '5.0'],
            'hello' => ['name' => 'Hello', 'version' => '1.0'],
        ];
        $h['control']->http = static function (string $url, array $args) use ($control): mixed {
            if (str_starts_with($url, 'https://api.wordpress.org/core/')) {
                $control->now += 20;

                return ['response' => ['code' => 200], 'body' => '{"offers":[{"current":"6.8.1"}]}'];
            }

            return ['response' => ['code' => 200], 'body' => '{"version":"5.1"}'];
        };

        $status = $h['report']->run();
        $report = $h['report']->lastReport();

        self::assertSame(OutdatedSoftwareReport::STATUS_UNAVAILABLE, $status);
        self::assertCount(1, $h['calls']['http'], 'Once the budget is spent no further request is made.');
        self::assertNotNull($report);
        self::assertCount(2, $report['items']);
        foreach ($report['items'] as $item) {
            self::assertTrue($item['unknown'], $item['slug'] . ' was not queried and must be unknown.');
            self::assertFalse($item['outdated']);
            self::assertSame('', $item['latest']);
        }
        self::assertSame(2, $report['unknown_count']);
        self::assertSame(0, $report['outdated_count']);
    }

    /**
     * @param array<string, mixed> $config
     * @return array<string, mixed>
     */
    private function make(array $config = []): array
    {
        $this->store = [];
        if (array_key_exists('stored', $config)) {
            $this->store[OutdatedSoftwareReport::REPORT_OPTION_NAME] = $config['stored'];
        }

        $store = &$this->store;
        $control = (object) [
            'http' => static fn (string $url, array $args): mixed => null,
            'coreVersion' => '6.8.1',
            'plugins' => [],
            'themes' => [],
            'now' => self::NOW,
        ];
        $calls = ['http' => [], 'write' => 0];

        $report = new OutdatedSoftwareReport(
            httpGet: static function (string $url, array $args) use (&$calls, $control): mixed {
                $calls['http'][] = ['url' => $url, 'args' => $args];

                return ($control->http)($url, $args);
            },
            coreVersion: static fn (): string => (string) $control->coreVersion,
            plugins: static fn (): array => (array) $control->plugins,
            themes: static fn (): array => (array) $control->themes,
            clock: static fn (): int => (int) $control->now,
            readOption: static function () use (&$store): mixed {
                return $store[OutdatedSoftwareReport::REPORT_OPTION_NAME] ?? null;
            },
            writeOption: static function (array $value) use (&$store, &$calls): bool {
                ++$calls['write'];
                $store[OutdatedSoftwareReport::REPORT_OPTION_NAME] = $value;

                return true;
            },
            pluginVersion: static fn (): string => '9.9.9',
        );

        return ['report' => $report, 'control' => $control, 'calls' => &$calls, 'store' => &$store];
    }

    /**
     * @param array<string, mixed> $map body payloads or full responses keyed by URL
     */
    private static function respond(array $map): callable
    {
        return static function (string $url, array $args) use ($map): mixed {
            if (! array_key_exists($url, $map)) {
                return ['response' => ['code' => 404], 'body' => ''];
            }

            $value = $map[$url];
            if (is_array($value) && array_key_exists('response', $value)) {
                return $value;
            }

            return ['response' => ['code' => 200], 'body' => (string) json_encode($value)];
        };
    }
}
