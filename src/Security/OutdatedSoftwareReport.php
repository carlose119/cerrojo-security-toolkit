<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use Closure;
use Throwable;

/**
 * Outdated-software report: the installed WordPress core, plugins and themes
 * compared against the latest versions published on WordPress.org, with the
 * age of the last published release.
 *
 * This is a comparison with the WordPress.org update APIs, not a vulnerability
 * feed: it never says whether a vulnerability exists, it never installs,
 * updates or deletes anything, and it writes nothing but the one stored
 * report option. Every run is bounded: one HTTPS request for core, at most
 * MAX_PLUGINS plugin requests and at most MAX_THEMES theme requests; the
 * remainder is counted as skipped. One run shares a MAX_TOTAL_SECONDS
 * wall-time budget: the request timeout is clipped to the time left and an
 * item with less than a second of budget left makes no request and is
 * classified unknown, never up to date.
 *
 * An item is `outdated` only when the published version is strictly greater
 * than the installed one, and it is `unknown` (never up to date) when the
 * answer is unreachable, non-200, not JSON — a PHP-serialized theme answer
 * included, which is refused instead of being guessed at — or when either
 * version falls outside the validated version shape. The stored record is
 * validated fail-closed on every read; a malformed stored value reads as
 * absent.
 */
final class OutdatedSoftwareReport
{
    /** The one stored option: the snapshot of the last run. */
    public const REPORT_OPTION_NAME = 'bastion_security_wp_outdated_software_report';
    public const SCHEMA_VERSION = 1;

    public const CORE_ENDPOINT = 'https://api.wordpress.org/core/version-check/1.7/';
    public const PLUGIN_ENDPOINT = 'https://api.wordpress.org/plugins/info/1.0/';
    public const THEME_ENDPOINT = 'https://api.wordpress.org/themes/info/1.2/';

    /** A run queries at most this many plugins and themes; the remainder is counted as skipped. */
    public const MAX_PLUGINS = 25;
    public const MAX_THEMES = 10;
    /** The stored item list is bounded; the counters keep the real totals. */
    public const MAX_ITEMS = 50;
    /** One run makes no further request once this total wall time is spent. */
    public const MAX_TOTAL_SECONDS = 20;

    public const STATUS_CHECKED = 'checked';
    public const STATUS_PARTIAL = 'partial';
    public const STATUS_UNAVAILABLE = 'unavailable';
    /** Returned when the run observed a status but the snapshot option could not be stored. */
    public const STATUS_NOT_RECORDED = 'not_recorded';

    private const HTTP_TIMEOUT = 10;
    private const USER_AGENT_NAME = 'Cerrojo Security Toolkit';

    /** Bounds applied to every stored string, in bytes. */
    private const MAX_VERSION_LENGTH = 50;
    private const MAX_SLUG_LENGTH = 100;
    private const MAX_NAME_LENGTH = 200;
    private const MAX_DATE_LENGTH = 64;

    /** The stored key order of the report; any other shape is not this schema. */
    private const REPORT_KEYS = [
        'schema',
        'checked_at',
        'status',
        'core',
        'items',
        'outdated_count',
        'unknown_count',
        'skipped',
    ];
    private const CORE_KEYS = ['installed', 'latest', 'outdated', 'unknown'];
    private const ITEM_KEYS = ['kind', 'slug', 'name', 'installed', 'latest', 'outdated', 'unknown', 'age_days'];
    private const STATUSES = [self::STATUS_CHECKED, self::STATUS_PARTIAL, self::STATUS_UNAVAILABLE];
    private const KINDS = ['plugin', 'theme'];

    private Closure $httpGet;
    private Closure $coreVersion;
    private Closure $plugins;
    private Closure $themes;
    private Closure $clock;
    private Closure $readOption;
    private Closure $writeOption;
    private Closure $pluginVersion;
    /** Clock value at which the current run started, or 0 when unusable. */
    private int $runStartedAt = 0;

    public function __construct(
        ?callable $httpGet = null,
        ?callable $coreVersion = null,
        ?callable $plugins = null,
        ?callable $themes = null,
        ?callable $clock = null,
        ?callable $readOption = null,
        ?callable $writeOption = null,
        ?callable $pluginVersion = null,
    ) {
        $this->httpGet = Closure::fromCallable($httpGet ?? static fn (string $url, array $args): mixed => \function_exists('wp_remote_get') ? \wp_remote_get($url, $args) : null);
        $this->coreVersion = Closure::fromCallable($coreVersion ?? static fn (): string => \function_exists('get_bloginfo') ? (string) \get_bloginfo('version') : '');
        $this->plugins = Closure::fromCallable($plugins ?? static function (): array {
            if (! \defined('ABSPATH')) {
                return [];
            }

            if (! \function_exists('get_plugins')) {
                $file = \constant('ABSPATH') . 'wp-admin/includes/plugin.php';
                if (\is_readable($file)) {
                    require_once $file;
                }
            }

            if (! \function_exists('get_plugins')) {
                return [];
            }

            $installed = [];
            foreach ((array) \get_plugins() as $file => $data) {
                if (! is_string($file) || $file === '' || ! is_array($data)) {
                    continue;
                }

                // A directory plugin takes its directory name as slug; a
                // single-file plugin takes its basename without the extension.
                $parts = explode('/', str_replace('\\', '/', $file));
                $slug = count($parts) > 1 ? $parts[0] : (string) pathinfo($parts[0], PATHINFO_FILENAME);
                if ($slug === '' || isset($installed[$slug])) {
                    continue;
                }

                $installed[$slug] = [
                    'name' => is_string($data['Name'] ?? null) ? $data['Name'] : $slug,
                    'version' => is_string($data['Version'] ?? null) ? $data['Version'] : '',
                ];
            }

            ksort($installed, SORT_STRING);

            return $installed;
        });
        $this->themes = Closure::fromCallable($themes ?? static function (): array {
            if (! \function_exists('wp_get_themes')) {
                return [];
            }

            $installed = [];
            foreach ((array) \wp_get_themes() as $slug => $theme) {
                if (! is_string($slug) || $slug === '') {
                    continue;
                }

                $name = '';
                $version = '';
                if (is_object($theme) && \method_exists($theme, 'get')) {
                    $name = (string) $theme->get('Name');
                    $version = (string) $theme->get('Version');
                } elseif (is_array($theme)) {
                    $name = is_string($theme['Name'] ?? null) ? $theme['Name'] : '';
                    $version = is_string($theme['Version'] ?? null) ? $theme['Version'] : '';
                }

                $installed[$slug] = [
                    'name' => $name === '' ? $slug : $name,
                    'version' => $version,
                ];
            }

            ksort($installed, SORT_STRING);

            return $installed;
        });
        $this->clock = Closure::fromCallable($clock ?? static fn (): int => \time());
        $this->readOption = Closure::fromCallable($readOption ?? static fn (): mixed => \get_option(self::REPORT_OPTION_NAME, null));
        $this->writeOption = Closure::fromCallable($writeOption ?? static fn (array $value): bool => \update_option(self::REPORT_OPTION_NAME, $value));
        $this->pluginVersion = Closure::fromCallable($pluginVersion ?? static function (): string {
            if (! \function_exists('get_file_data')) {
                return 'unknown';
            }

            $data = \get_file_data(\dirname(__DIR__, 2) . '/cerrojo-security-toolkit.php', ['Version' => 'Version']);
            $version = is_array($data) && is_string($data['Version'] ?? null) ? trim($data['Version']) : '';

            return $version === '' ? 'unknown' : $version;
        });
    }

    /**
     * The stored report when its shape validates completely, or null when it is
     * absent or malformed. A read never writes and never throws: a malformed or
     * unusable stored value reads as absent (fail closed).
     *
     * @return array{schema: int, checked_at: int, status: string, core: array{installed: string, latest: string, outdated: bool, unknown: bool}, items: list<array{kind: string, slug: string, name: string, installed: string, latest: string, outdated: bool, unknown: bool, age_days: ?int}>, outdated_count: int, unknown_count: int, skipped: int}|null
     */
    public function lastReport(): ?array
    {
        try {
            return self::validate(($this->readOption)());
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * One bounded report run against the WordPress.org update APIs: core, then
     * the alphabetically first MAX_PLUGINS plugins and MAX_THEMES themes; the
     * remainder is counted as skipped and never queried. One request per item,
     * nothing installed, updated or deleted, and the only write is the stored
     * report.
     *
     * @return string the resulting status: checked, partial or unavailable
     */
    public function run(): string
    {
        $now = 1;
        $this->runStartedAt = 0;
        try {
            $clock = (int) ($this->clock)();
            if ($clock >= 1) {
                $now = $clock;
                $this->runStartedAt = $clock;
            }
        } catch (Throwable) {
            $now = 1;
        }

        $pluginVersion = '';
        try {
            $pluginVersion = trim(self::bound((string) ($this->pluginVersion)(), self::MAX_VERSION_LENGTH));
        } catch (Throwable) {
            $pluginVersion = '';
        }

        $userAgent = self::USER_AGENT_NAME . '/' . ($pluginVersion === '' ? 'unknown' : $pluginVersion);

        $installedCore = '';
        try {
            $installedCore = trim(self::bound((string) ($this->coreVersion)(), self::MAX_VERSION_LENGTH));
        } catch (Throwable) {
            $installedCore = '';
        }

        $coreLatest = $this->fetchCoreLatest($userAgent);
        $coreUnknown = ! self::isVersion($installedCore) || $coreLatest === '';
        $core = [
            'installed' => $installedCore,
            'latest' => $coreLatest,
            'outdated' => ! $coreUnknown && version_compare($coreLatest, $installedCore, '>'),
            'unknown' => $coreUnknown,
        ];

        $items = [];
        $skipped = 0;
        foreach ([['plugin', self::MAX_PLUGINS], ['theme', self::MAX_THEMES]] as [$kind, $limit]) {
            $collected = $this->collect($kind === 'plugin' ? $this->plugins : $this->themes, $limit);
            $skipped += $collected['skipped'];

            foreach ($collected['items'] as $slug => $entry) {
                $url = $kind === 'plugin'
                    ? self::PLUGIN_ENDPOINT . rawurlencode($slug) . '.json'
                    : self::THEME_ENDPOINT . '?action=theme_information&request[slug]=' . rawurlencode($slug);

                $answer = $this->fetchItem($url, $userAgent, $now);
                $installedVersion = $entry['version'];
                $unknown = $answer['latest'] === '' || ! self::isVersion($installedVersion);

                $items[] = [
                    'kind' => $kind,
                    'slug' => $slug,
                    'name' => $entry['name'],
                    'installed' => $installedVersion,
                    'latest' => $answer['latest'],
                    'outdated' => ! $unknown && version_compare($answer['latest'], $installedVersion, '>'),
                    'unknown' => $unknown,
                    'age_days' => $answer['age_days'],
                ];
            }
        }

        // Outdated items first, then kind and slug, so the stored list is the
        // same for the same installed set and the most actionable rows lead.
        usort($items, static fn (array $a, array $b): int => [$a['outdated'] ? 0 : 1, $a['kind'], $a['slug']]
            <=> [$b['outdated'] ? 0 : 1, $b['kind'], $b['slug']]);

        $outdatedCount = 0;
        $unknownCount = 0;
        foreach ($items as $item) {
            if ($item['outdated']) {
                ++$outdatedCount;
            }
            if ($item['unknown']) {
                ++$unknownCount;
            }
        }

        $processed = count($items);
        if ($coreUnknown || ($processed > 0 && $unknownCount === $processed)) {
            $status = self::STATUS_UNAVAILABLE;
        } elseif ($unknownCount > 0) {
            $status = self::STATUS_PARTIAL;
        } else {
            $status = self::STATUS_CHECKED;
        }

        $record = [
            'schema' => self::SCHEMA_VERSION,
            'checked_at' => $now,
            'status' => $status,
            'core' => $core,
            'items' => count($items) > self::MAX_ITEMS ? array_slice($items, 0, self::MAX_ITEMS) : $items,
            'outdated_count' => $outdatedCount,
            'unknown_count' => $unknownCount,
            'skipped' => $skipped,
        ];

        try {
            $stored = ($this->writeOption)($record) === true;
        } catch (Throwable) {
            $stored = false;
        }

        // Nothing is claimed stored when the option write fails: the caller must
        // not redirect with a success notice over an empty state card.
        return $stored ? $status : self::STATUS_NOT_RECORDED;
    }

    /**
     * The latest published core version: `offers[0].current` of the version
     * check JSON, validated before it is trusted; empty when the answer is
     * unusable.
     */
    private function fetchCoreLatest(string $userAgent): string
    {
        $body = $this->request(self::CORE_ENDPOINT, $userAgent);
        if ($body === null) {
            return '';
        }

        $decoded = json_decode($body, true);
        if (! is_array($decoded)) {
            return '';
        }

        $offers = $decoded['offers'] ?? null;
        if (! is_array($offers) || ! isset($offers[0]) || ! is_array($offers[0])) {
            return '';
        }

        $current = $offers[0]['current'] ?? null;
        if (! is_string($current)) {
            return '';
        }

        $current = trim(self::bound($current, self::MAX_VERSION_LENGTH));

        return self::isVersion($current) ? $current : '';
    }

    /**
     * The latest published version and age of one plugin or theme.
     *
     * Only a JSON object carrying a validated `version` is trusted. A body that
     * is not JSON (a PHP-serialized theme answer included) is unknown instead
     * of being parsed on a guess. The age comes from `last_updated` when it
     * parses as a valid date, and is null otherwise.
     *
     * @return array{latest: string, age_days: ?int}
     */
    private function fetchItem(string $url, string $userAgent, int $now): array
    {
        $answer = ['latest' => '', 'age_days' => null];

        $body = $this->request($url, $userAgent);
        if ($body === null) {
            return $answer;
        }

        $decoded = json_decode($body, true);
        if (! is_array($decoded) || array_is_list($decoded)) {
            return $answer;
        }

        $candidate = $decoded['version'] ?? null;
        if (is_string($candidate)) {
            $candidate = trim(self::bound($candidate, self::MAX_VERSION_LENGTH));
            if (self::isVersion($candidate)) {
                $answer['latest'] = $candidate;
            }
        }

        $lastUpdated = $decoded['last_updated'] ?? null;
        if (is_string($lastUpdated)) {
            $answer['age_days'] = self::ageDays($lastUpdated, $now);
        }

        return $answer;
    }

    /**
     * One bounded HTTPS GET. A body is returned only for a 200 response with a
     * string body; anything else (a throwing seam, a non-array answer, another
     * status, a redirect, a missing body, or a spent run budget) is null. No
     * request is made once less than one second of the run budget is left.
     */
    private function request(string $url, string $userAgent): ?string
    {
        $remaining = $this->remainingSeconds();
        if ($remaining < 1) {
            return null;
        }

        try {
            $response = ($this->httpGet)($url, [
                'timeout' => min(self::HTTP_TIMEOUT, (int) max(1, (int) floor($remaining))),
                'sslverify' => true,
                'redirection' => 0,
                'user-agent' => $userAgent,
            ]);
        } catch (Throwable) {
            return null;
        }

        if (! is_array($response) || ($response['response']['code'] ?? null) !== 200) {
            return null;
        }

        $body = $response['body'] ?? null;

        return is_string($body) ? $body : null;
    }

    /**
     * Seconds left in the run budget. A run with no usable start clock or a
     * throwing clock seam keeps the full budget so nothing is refused on a
     * guess.
     */
    private function remainingSeconds(): int
    {
        if ($this->runStartedAt < 1) {
            return self::MAX_TOTAL_SECONDS;
        }

        try {
            $current = (int) ($this->clock)();
        } catch (Throwable) {
            return self::MAX_TOTAL_SECONDS;
        }

        if ($current < 1) {
            return self::MAX_TOTAL_SECONDS;
        }

        return self::MAX_TOTAL_SECONDS - ($current - $this->runStartedAt);
    }

    /**
     * Normalize the installed list of one kind into a slug-keyed map sorted by
     * slug, and cut it at the per-run bound.
     *
     * @param Closure(mixed): mixed $seam
     * @return array{items: array<string, array{name: string, version: string}>, skipped: int}
     */
    private function collect(Closure $seam, int $limit): array
    {
        $raw = [];
        try {
            $raw = ($seam)();
        } catch (Throwable) {
            $raw = [];
        }

        if (! is_array($raw)) {
            $raw = [];
        }

        $items = [];
        foreach ($raw as $slug => $entry) {
            if (! is_string($slug) && ! is_int($slug)) {
                continue;
            }

            $slug = trim(self::bound((string) $slug, self::MAX_SLUG_LENGTH));
            if ($slug === '' || ! is_array($entry)) {
                continue;
            }

            $name = is_string($entry['name'] ?? null) ? trim(self::bound($entry['name'], self::MAX_NAME_LENGTH)) : '';
            $version = is_string($entry['version'] ?? null) ? trim(self::bound($entry['version'], self::MAX_VERSION_LENGTH)) : '';

            $items[$slug] = ['name' => $name === '' ? $slug : $name, 'version' => $version];
        }

        ksort($items, SORT_STRING);

        $skipped = count($items) - $limit;
        if ($skipped <= 0) {
            return ['items' => $items, 'skipped' => 0];
        }

        return ['items' => array_slice($items, 0, $limit, true), 'skipped' => $skipped];
    }

    /**
     * Whole days between the published date and the run time, or null when the
     * date is missing or does not parse. A naive date without a timezone is
     * read in the server's timezone; WordPress.org publishes GMT dates. A date
     * in the future cannot produce a negative age and reads as today.
     */
    private static function ageDays(string $date, int $now): ?int
    {
        $date = trim(self::bound($date, self::MAX_DATE_LENGTH));
        if ($date === '') {
            return null;
        }

        try {
            $timestamp = strtotime($date);
        } catch (Throwable) {
            return null;
        }

        if (! is_int($timestamp)) {
            return null;
        }

        $difference = $now - $timestamp;
        if ($difference < 0) {
            $difference = 0;
        }

        return intdiv($difference, 86400);
    }

    /**
     * A version string is one to four dot-separated numeric segments after
     * trimming; anything else is refused before it is compared or stored.
     */
    private static function isVersion(string $version): bool
    {
        return preg_match('/^\d+(?:\.\d+){0,3}$/D', $version) === 1;
    }

    /** Bound a stored string by bytes so no stored field is unbounded. */
    private static function bound(string $value, int $max): string
    {
        return strlen($value) <= $max ? $value : substr($value, 0, $max);
    }

    private static function isBoundedString(mixed $value, int $max): bool
    {
        return is_string($value) && strlen($value) <= $max;
    }

    private static function isStoredLatest(mixed $value): bool
    {
        return self::isBoundedString($value, self::MAX_VERSION_LENGTH) && ($value === '' || self::isVersion($value));
    }

    /**
     * Validate a stored value into the documented report shape, or null when
     * any field is missing, extra, out of bounds or contradicts another field.
     *
     * @return array{schema: int, checked_at: int, status: string, core: array{installed: string, latest: string, outdated: bool, unknown: bool}, items: list<array{kind: string, slug: string, name: string, installed: string, latest: string, outdated: bool, unknown: bool, age_days: ?int}>, outdated_count: int, unknown_count: int, skipped: int}|null
     */
    private static function validate(mixed $stored): ?array
    {
        if (! is_array($stored) || array_keys($stored) !== self::REPORT_KEYS) {
            return null;
        }

        if ($stored['schema'] !== self::SCHEMA_VERSION) {
            return null;
        }

        $checkedAt = $stored['checked_at'];
        $status = $stored['status'];
        if (! is_int($checkedAt) || $checkedAt < 1) {
            return null;
        }
        if (! is_string($status) || ! in_array($status, self::STATUSES, true)) {
            return null;
        }

        $core = $stored['core'];
        if (! is_array($core) || array_keys($core) !== self::CORE_KEYS) {
            return null;
        }
        if (! self::isBoundedString($core['installed'], self::MAX_VERSION_LENGTH) || ! self::isStoredLatest($core['latest'])) {
            return null;
        }
        if (! is_bool($core['outdated']) || ! is_bool($core['unknown'])) {
            return null;
        }
        if ($core['unknown'] && $core['outdated']) {
            return null;
        }

        $items = $stored['items'];
        if (! is_array($items) || ! array_is_list($items) || count($items) > self::MAX_ITEMS) {
            return null;
        }

        $outdatedListed = 0;
        $unknownListed = 0;
        foreach ($items as $item) {
            if (! is_array($item) || array_keys($item) !== self::ITEM_KEYS) {
                return null;
            }
            if (! is_string($item['kind']) || ! in_array($item['kind'], self::KINDS, true)) {
                return null;
            }
            if (! self::isBoundedString($item['slug'], self::MAX_SLUG_LENGTH) || $item['slug'] === '') {
                return null;
            }
            if (! self::isBoundedString($item['name'], self::MAX_NAME_LENGTH) || $item['name'] === '') {
                return null;
            }
            if (! self::isBoundedString($item['installed'], self::MAX_VERSION_LENGTH) || ! self::isStoredLatest($item['latest'])) {
                return null;
            }
            if (! is_bool($item['outdated']) || ! is_bool($item['unknown'])) {
                return null;
            }
            if ($item['unknown'] && $item['outdated']) {
                return null;
            }

            $age = $item['age_days'];
            if ($age !== null && (! is_int($age) || $age < 0)) {
                return null;
            }

            if ($item['outdated']) {
                ++$outdatedListed;
            }
            if ($item['unknown']) {
                ++$unknownListed;
            }
        }

        $outdatedCount = $stored['outdated_count'];
        $unknownCount = $stored['unknown_count'];
        $skipped = $stored['skipped'];
        if (! is_int($outdatedCount) || $outdatedCount < 0 || $outdatedCount < $outdatedListed) {
            return null;
        }
        if (! is_int($unknownCount) || $unknownCount < 0 || $unknownCount < $unknownListed) {
            return null;
        }
        if (! is_int($skipped) || $skipped < 0) {
            return null;
        }

        return [
            'schema' => self::SCHEMA_VERSION,
            'checked_at' => $checkedAt,
            'status' => $status,
            'core' => [
                'installed' => $core['installed'],
                'latest' => $core['latest'],
                'outdated' => $core['outdated'],
                'unknown' => $core['unknown'],
            ],
            'items' => $items,
            'outdated_count' => $outdatedCount,
            'unknown_count' => $unknownCount,
            'skipped' => $skipped,
        ];
    }
}
