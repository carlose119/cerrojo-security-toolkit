<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use Closure;
use Throwable;

/**
 * Loopback check of a closed set of sensitive paths on the site's own URLs.
 *
 * One explicit run probes the site's own home, content, uploads and REST URLs:
 * no cookies, 5 s timeout, redirects not followed automatically, the generic
 * plugin user agent, the same local SSL verification rule WordPress core uses
 * for its loopback requests, a Range header for file probes, a 4 KB cap on
 * file probes and up to 64 KB for author enumeration. A probe is not_exposed
 * only when the server gave a definite answer about that exact resource (401,
 * 403, 404, 406, 410 or a 2xx whose content is not the resource); transport
 * errors, timeouts, blocked loopback, 408, 429, 5xx and other unexpected
 * codes, unfollowed redirects and incomplete bodies are unverified.
 *
 * Response bodies, header values and secrets never reach the snapshot, an
 * error string, an exception, a log or the panel: the classifier keeps only
 * the check time, each probe key, status, HTTP code, last seen exposed date,
 * exposed suffixes or user count with its at-least marker, unchecked suffixes
 * with their reasons and bounded unverified reason, plus each request key with
 * its unanswered flag, last answer date, last exposure date and last attempt
 * date. A run stops issuing requests after a total wall budget of 20 seconds;
 * probes not reached are unverified with reason budget, and a rerun runs the
 * requests left without a definite answer first, ordered by their last attempt,
 * then the rest, oldest answer first.
 *
 * The only stored state is one non-autoloaded snapshot option and a
 * short-lived lock option; both are removed on uninstall. The stored snapshot
 * is validated fail-closed on every read and read back after every write, so
 * a malformed value reads as absent and a run never reports success for a
 * snapshot that does not read back.
 */
final class ExposedFileReport
{
    public const SNAPSHOT_OPTION_NAME = 'bastion_security_wp_exposed_files_snapshot';
    public const LOCK_OPTION = 'bastion_security_wp_exposed_files_lock';
    public const SCHEMA_VERSION = 4;

    public const HTTP_TIMEOUT = 5;
    public const MAX_TOTAL_SECONDS = 20;
    public const MAX_BODY_BYTES = 4096;
    public const AUTHOR_MAX_BODY_BYTES = 65536;
    public const LOCK_STALE_SECONDS = 600;

    public const PROBE_DEBUG_LOG = 'debug_log';
    public const PROBE_ENV_FILE = 'env_file';
    public const PROBE_WP_CONFIG_BACKUP = 'wp_config_backup';
    public const PROBE_GIT_REPOSITORY = 'git_repository';
    public const PROBE_UPLOADS_LISTING = 'uploads_listing';
    public const PROBE_REST_USER_LISTING = 'rest_user_listing';
    public const PROBE_AUTHOR_ENUMERATION = 'author_enumeration';

    /** @var list<string> */
    public const PROBE_KEYS = [
        self::PROBE_DEBUG_LOG,
        self::PROBE_ENV_FILE,
        self::PROBE_WP_CONFIG_BACKUP,
        self::PROBE_GIT_REPOSITORY,
        self::PROBE_UPLOADS_LISTING,
        self::PROBE_REST_USER_LISTING,
        self::PROBE_AUTHOR_ENUMERATION,
    ];

    /** @var list<string> */
    public const WP_CONFIG_SUFFIXES = ['.bak', '.old', '.orig', '.save', '.txt', '~'];

    /** @var list<string> */
    public const REQUEST_KEYS = [
        'debug_log',
        'env_file',
        'wp_config_backup:.bak',
        'wp_config_backup:.old',
        'wp_config_backup:.orig',
        'wp_config_backup:.save',
        'wp_config_backup:.txt',
        'wp_config_backup:~',
        'git_repository',
        'uploads_listing',
        'rest_user_listing',
        'author_enumeration:1',
        'author_enumeration:2',
        'author_enumeration:3',
    ];

    public const STATUS_EXPOSED = 'exposed';
    public const STATUS_NOT_EXPOSED = 'not_exposed';
    public const STATUS_UNVERIFIED = 'unverified';

    public const REASON_TRANSPORT = 'transport';
    public const REASON_TIMEOUT = 'timeout';
    public const REASON_BLOCKED = 'blocked';
    public const REASON_BUDGET = 'budget';
    public const REASON_REDIRECT = 'redirect';
    public const REASON_HTTP_STATUS = 'http_status';
    public const REASON_INCOMPLETE = 'incomplete';
    public const REASON_COMMENTS = 'comments';
    public const REASON_FRONT_PAGE = 'front_page';
    public const REASON_NOT_JSON = 'not_json';
    public const REASON_EMPTY_PARTIAL = 'empty_partial';
    public const REASON_ERROR = 'error';
    public const REASON_CONTROL_SIGNATURE = 'control_signature';

    public const RUN_CHECKED = 'checked';
    public const RUN_PARTIAL = 'partial';
    public const RUN_UNAVAILABLE = 'unavailable';
    public const RUN_NOT_RECORDED = 'not_recorded';
    public const RUN_BUSY = 'busy';

    private const USER_AGENT_PREFIX = 'Cerrojo-Security-Toolkit';
    private const MAX_VERSION_LENGTH = 50;
    private const MAX_URL_LENGTH = 2048;
    private const MAX_LOCATION_LENGTH = 2048;
    private const MAX_REASON_LENGTH = 40;
    private const MAX_AUTHOR_IDS = 3;
    private const DEFINITE_NOT_FOUND_CODES = [401, 403, 404, 406, 410];

    private const SNAPSHOT_KEYS = ['schema', 'checked_at', 'requests', 'probes'];
    private const REQUEST_STATE_KEYS = ['key', 'unanswered', 'last_answered_at', 'last_exposed_at', 'last_attempt_at'];
    private const PROBE_BASE_KEYS = ['key', 'status', 'http_code', 'reason', 'last_exposed_at'];
    private const STATUSES = [self::STATUS_EXPOSED, self::STATUS_NOT_EXPOSED, self::STATUS_UNVERIFIED];
    private const UNVERIFIED_REASONS = [
        self::REASON_TRANSPORT,
        self::REASON_TIMEOUT,
        self::REASON_BLOCKED,
        self::REASON_BUDGET,
        self::REASON_REDIRECT,
        self::REASON_HTTP_STATUS,
        self::REASON_INCOMPLETE,
        self::REASON_COMMENTS,
        self::REASON_FRONT_PAGE,
        self::REASON_NOT_JSON,
        self::REASON_EMPTY_PARTIAL,
        self::REASON_ERROR,
        self::REASON_CONTROL_SIGNATURE,
    ];

    private Closure $httpGet;
    private Closure $homeUrl;
    private Closure $contentUrl;
    private Closure $restUrl;
    private Closure $uploadsUrl;
    private Closure $clock;
    private Closure $readOption;
    private Closure $writeOption;
    private Closure $pluginVersion;
    private Closure $sslVerify;
    private Closure $lockAcquire;
    private Closure $lockRead;
    private Closure $lockRelease;
    private Closure $authorBase;
    private Closure $addQueryArgs;

    /** Clock value at which the current run started, or 0 when unusable. */
    private int $runStartedAt = 0;

    /** @var array<string, mixed> */
    private array $control = [];
    private bool $challengeDetected = false;
    /** @var array<string, bool> */
    private array $htmlPageRequests = [];
    private string $currentRequestKey = '';
    private bool $budgetTimeout = false;

    public function __construct(
        ?callable $httpGet = null,
        ?callable $homeUrl = null,
        ?callable $contentUrl = null,
        ?callable $restUrl = null,
        ?callable $uploadsUrl = null,
        ?callable $clock = null,
        ?callable $readOption = null,
        ?callable $writeOption = null,
        ?callable $pluginVersion = null,
        ?callable $sslVerify = null,
        ?callable $lockAcquire = null,
        ?callable $lockRead = null,
        ?callable $lockRelease = null,
        ?callable $authorBase = null,
        ?callable $addQueryArgs = null,
    ) {
        $this->httpGet = Closure::fromCallable($httpGet ?? static fn (string $url, array $args): mixed => \function_exists('wp_remote_get') ? \wp_remote_get($url, $args) : null);
        $this->homeUrl = Closure::fromCallable($homeUrl ?? static fn (string $path = ''): string => \function_exists('home_url') ? (string) \home_url($path) : '');
        $this->contentUrl = Closure::fromCallable($contentUrl ?? static fn (string $path = ''): string => \function_exists('content_url') ? (string) \content_url($path) : '');
        $this->restUrl = Closure::fromCallable($restUrl ?? static fn (string $path = ''): string => \function_exists('rest_url') ? (string) \rest_url($path) : '');
        $this->uploadsUrl = Closure::fromCallable($uploadsUrl ?? static function (): string {
            if (\function_exists('wp_get_upload_dir')) {
                $dir = \wp_get_upload_dir();
                if (is_array($dir) && is_string($dir['baseurl'] ?? null) && $dir['baseurl'] !== '') {
                    return $dir['baseurl'];
                }
            }
            if (\function_exists('wp_upload_dir')) {
                $dir = \wp_upload_dir(null, false);
                if (is_array($dir) && is_string($dir['baseurl'] ?? null) && $dir['baseurl'] !== '') {
                    return $dir['baseurl'];
                }
            }

            return \function_exists('content_url') ? (string) \content_url('/uploads') : '';
        });
        $this->clock = Closure::fromCallable($clock ?? static fn (): int => \time());
        $this->readOption = Closure::fromCallable($readOption ?? static fn (): mixed => \function_exists('get_option') ? \get_option(self::SNAPSHOT_OPTION_NAME, null) : null);
        $this->writeOption = Closure::fromCallable($writeOption ?? static fn (array $value): bool => \function_exists('update_option') && (bool) \update_option(self::SNAPSHOT_OPTION_NAME, $value, false));
        $this->pluginVersion = Closure::fromCallable($pluginVersion ?? static function (): string {
            if (! \function_exists('get_file_data')) {
                return 'unknown';
            }
            $data = \get_file_data(\dirname(__DIR__, 2) . '/cerrojo-security-toolkit.php', ['Version' => 'Version']);
            $version = is_array($data) && is_string($data['Version'] ?? null) ? trim($data['Version']) : '';

            return $version === '' ? 'unknown' : $version;
        });
        // Core loopback callers (wp-admin/includes/class-wp-site-health.php:2229,
        // :3289, :3613, wp-includes/cron.php:1006 and file.php:583) pass false
        // as the https_local_ssl_verify default and then pass the filtered
        // result as sslverify.
        $this->sslVerify = Closure::fromCallable($sslVerify ?? static fn (string $url): bool => \function_exists('apply_filters') ? (bool) \apply_filters('https_local_ssl_verify', false, $url) : false);
        // Without the option API (no WordPress runtime) there is no shared lock
        // to take: the run proceeds without one instead of locking out.
        $this->lockAcquire = Closure::fromCallable($lockAcquire ?? static fn (string $name, string $token): bool => \function_exists('add_option') ? (bool) \add_option($name, $token, '', false) : true);
        $this->lockRead = Closure::fromCallable($lockRead ?? static fn (string $name): mixed => \function_exists('get_option') ? \get_option($name) : false);
        $this->lockRelease = Closure::fromCallable($lockRelease ?? static fn (string $name, string $token): bool => \function_exists('get_option') && \function_exists('delete_option') && \get_option($name) === $token ? (bool) \delete_option($name) : false);
        $this->authorBase = Closure::fromCallable($authorBase ?? static function (): string {
            global $wp_rewrite;
            $base = '';
            if (is_object($wp_rewrite) && isset($wp_rewrite->author_base) && is_string($wp_rewrite->author_base)) {
                $base = trim($wp_rewrite->author_base, '/');
            }
            if ($base === '' && \function_exists('get_option')) {
                $option = \get_option('author_base');
                if (is_string($option)) {
                    $base = trim($option, '/');
                }
            }

            return $base === '' ? 'author' : $base;
        });
        $this->addQueryArgs = Closure::fromCallable($addQueryArgs ?? static function (string $url, array $args): string {
            if (\function_exists('add_query_arg')) {
                return (string) \add_query_arg($args, $url);
            }
            if ($args === []) {
                return $url;
            }
            $fragment = '';
            $hash = strpos($url, '#');
            if ($hash !== false) {
                $fragment = substr($url, $hash);
                $url = substr($url, 0, $hash);
            }
            $separator = str_contains($url, '?') ? '&' : '?';

            return $url . $separator . http_build_query($args, '', '&', PHP_QUERY_RFC3986) . $fragment;
        });
    }

    /**
     * The stored snapshot when its shape validates completely, or null when it
     * is absent or malformed. A read never probes, never writes and never throws.
     *
     * @return array{schema: int, checked_at: int, requests: list<array<string, mixed>>, probes: list<array<string, mixed>>}|null
     */
    public function lastSnapshot(): ?array
    {
        try {
            return self::validate(($this->readOption)());
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * One bounded run of the closed request queue: requests left without a
     * definite answer by the previous run go first, ordered by last attempt
     * (answered or not), then the rest oldest answered first.
     *
     * @return string the run outcome: checked, partial, unavailable, busy or not_recorded
     */
    public function run(): string
    {
        $held = $this->lockHeld();
        if (is_string($held) && $held !== '') {
            return self::RUN_BUSY;
        }

        $token = $this->newToken();
        if ($token === null || ! $this->acquireLock($token)) {
            try {
                $again = ($this->lockRead)(self::LOCK_OPTION);
            } catch (Throwable) {
                $again = null;
            }

            return is_string($again) && $again !== '' ? self::RUN_BUSY : self::RUN_NOT_RECORDED;
        }

        try {
            return $this->runWork();
        } finally {
            $this->releaseLock($token);
        }
    }

    private function runWork(): string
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
            $pluginVersion = substr(trim((string) ($this->pluginVersion)()), 0, self::MAX_VERSION_LENGTH);
        } catch (Throwable) {
            $pluginVersion = '';
        }
        $userAgent = self::USER_AGENT_PREFIX . '/' . ($pluginVersion === '' ? 'unknown' : $pluginVersion);
        $this->control = [];
        $this->challengeDetected = false;
        $this->htmlPageRequests = [];
        $this->currentRequestKey = '';

        $token = '';
        try {
            $token = bin2hex(random_bytes(8));
        } catch (Throwable) {
            $token = substr(hash('sha256', uniqid('', true)), 0, 16);
        }
        $controlUrl = $this->urlValue($this->homeUrl, '/cerrojo-missing-' . $token);
        try {
            $this->control = $this->runControl($controlUrl, $userAgent);
        } catch (Throwable) {
            $this->control = self::controlFailure(0, self::REASON_ERROR);
        }

        $previous = $this->lastSnapshot();
        $previousByKey = [];
        $floor = 0;
        if ($previous !== null) {
            $floor = max(0, (int) $previous['checked_at']);
            foreach ($previous['requests'] as $state) {
                $previousByKey[$state['key']] = $state;
                foreach (['last_answered_at', 'last_exposed_at', 'last_attempt_at'] as $field) {
                    if (is_int($state[$field] ?? null)) {
                        $floor = max($floor, $state[$field]);
                    }
                }
            }
            foreach ($previous['probes'] as $probe) {
                if (is_int($probe['last_exposed_at'] ?? null)) {
                    $floor = max($floor, $probe['last_exposed_at']);
                }
            }
        }
        if ($floor >= $now) {
            $now = $floor + 1;
        }
        $descriptors = $this->requestDescriptors();
        $order = self::queueOrder(array_keys($descriptors), $previousByKey);
        $requestResults = [];
        $attempted = [];

        foreach ($order as $requestKey) {
            $descriptor = $descriptors[$requestKey] ?? null;
            if ($descriptor === null) {
                continue;
            }
            if ($this->remainingSeconds() < 1) {
                $requestResults[$requestKey] = self::result(self::STATUS_UNVERIFIED, 0, self::REASON_BUDGET);
                continue;
            }
            $this->currentRequestKey = $requestKey;
            $this->budgetTimeout = false;
            try {
                $result = $this->executeRequest($descriptor, $userAgent);
                $result = $this->applyControlSignature($descriptor, $result);
            } catch (Throwable) {
                $result = self::result(self::STATUS_UNVERIFIED, 0, self::REASON_ERROR);
            }
            if ($result['reason'] !== self::REASON_BUDGET && ! ($this->budgetTimeout && $result['reason'] === self::REASON_TIMEOUT)) {
                $attempted[$requestKey] = true;
            }
            $requestResults[$requestKey] = $result;
        }
        $this->currentRequestKey = '';

        if ($this->challengeDetected) {
            foreach ($requestResults as $requestKey => $result) {
                if (! isset($this->htmlPageRequests[$requestKey]) || $result['status'] === self::STATUS_EXPOSED) {
                    continue;
                }
                $requestResults[$requestKey] = self::result(self::STATUS_UNVERIFIED, (int) $result['http_code'], self::REASON_FRONT_PAGE);
            }
        }

        $requestStates = [];
        $statesByKey = [];
        foreach (self::REQUEST_KEYS as $requestKey) {
            $result = $requestResults[$requestKey] ?? self::result(self::STATUS_UNVERIFIED, 0, self::REASON_BUDGET);
            $previousState = $previousByKey[$requestKey] ?? null;
            $previousAnswered = is_array($previousState) && is_int($previousState['last_answered_at'] ?? null)
                ? max(0, $previousState['last_answered_at'])
                : 0;
            $previousExposed = is_array($previousState) && is_int($previousState['last_exposed_at'] ?? null)
                ? max(0, $previousState['last_exposed_at'])
                : 0;
            $previousAttempt = is_array($previousState) && is_int($previousState['last_attempt_at'] ?? null)
                ? max(0, $previousState['last_attempt_at'])
                : 0;
            if (in_array($result['status'], [self::STATUS_EXPOSED, self::STATUS_NOT_EXPOSED], true)) {
                $state = [
                    'key' => $requestKey,
                    'unanswered' => false,
                    'last_answered_at' => $now,
                    'last_exposed_at' => $result['status'] === self::STATUS_EXPOSED ? $now : 0,
                    'last_attempt_at' => $now,
                ];
            } else {
                $state = [
                    'key' => $requestKey,
                    'unanswered' => true,
                    'last_answered_at' => $previousAnswered,
                    'last_exposed_at' => $previousExposed,
                    'last_attempt_at' => isset($attempted[$requestKey]) ? $now : $previousAttempt,
                ];
            }
            $requestStates[] = $state;
            $statesByKey[$requestKey] = $state;
        }

        $results = [
            self::PROBE_DEBUG_LOG => $this->aggregateSingle(self::PROBE_DEBUG_LOG, 'debug_log', $requestResults, $statesByKey),
            self::PROBE_ENV_FILE => $this->aggregateSingle(self::PROBE_ENV_FILE, 'env_file', $requestResults, $statesByKey),
            self::PROBE_WP_CONFIG_BACKUP => $this->aggregateWpConfig($requestResults, $statesByKey),
            self::PROBE_GIT_REPOSITORY => $this->aggregateSingle(self::PROBE_GIT_REPOSITORY, 'git_repository', $requestResults, $statesByKey),
            self::PROBE_UPLOADS_LISTING => $this->aggregateSingle(self::PROBE_UPLOADS_LISTING, 'uploads_listing', $requestResults, $statesByKey),
            self::PROBE_REST_USER_LISTING => $this->aggregateSingle(self::PROBE_REST_USER_LISTING, 'rest_user_listing', $requestResults, $statesByKey),
            self::PROBE_AUTHOR_ENUMERATION => $this->aggregateAuthor($requestResults, $statesByKey),
        ];
        $probes = [];
        foreach (self::PROBE_KEYS as $key) {
            $probes[] = $results[$key];
        }

        $record = [
            'schema' => self::SCHEMA_VERSION,
            'checked_at' => $now,
            'requests' => $requestStates,
            'probes' => $probes,
        ];

        if (self::validate($record) === null) {
            return self::RUN_NOT_RECORDED;
        }

        try {
            $stored = ($this->writeOption)($record) === true;
        } catch (Throwable) {
            $stored = false;
        }
        if (! $stored) {
            return self::RUN_NOT_RECORDED;
        }
        if ($this->lastSnapshot() !== $record) {
            return self::RUN_NOT_RECORDED;
        }

        $unverified = 0;
        $incompleteExposure = false;
        foreach ($probes as $probe) {
            if ($probe['status'] === self::STATUS_UNVERIFIED) {
                ++$unverified;
            }
            if ($probe['key'] === self::PROBE_WP_CONFIG_BACKUP
                && $probe['status'] === self::STATUS_EXPOSED
                && ($probe['unchecked_suffixes'] ?? []) !== []
            ) {
                $incompleteExposure = true;
            }
        }

        if ($unverified === 0 && ! $incompleteExposure) {
            return self::RUN_CHECKED;
        }
        if ($unverified === count($probes)) {
            return self::RUN_UNAVAILABLE;
        }

        return self::RUN_PARTIAL;
    }

    /**
     * @param list<string> $keys
     * @param array<string, array<string, mixed>> $previousByKey
     * @return list<string>
     */
    private static function queueOrder(array $keys, array $previousByKey): array
    {
        $index = array_flip($keys);
        $pending = [];
        $rest = [];
        foreach ($keys as $key) {
            $state = $previousByKey[$key] ?? null;
            $unanswered = $state === null || ($state['unanswered'] ?? true) === true;
            $lastAnswered = is_array($state) && is_int($state['last_answered_at'] ?? null) ? max(0, $state['last_answered_at']) : 0;
            $lastAttempt = is_array($state) && is_int($state['last_attempt_at'] ?? null) ? max(0, $state['last_attempt_at']) : 0;
            $item = ['key' => $key, 'last' => $unanswered ? $lastAttempt : $lastAnswered, 'index' => $index[$key]];
            if ($unanswered) {
                $pending[] = $item;
            } else {
                $rest[] = $item;
            }
        }
        $compare = static fn (array $a, array $b): int => [$a['last'], $a['index']] <=> [$b['last'], $b['index']];
        usort($pending, $compare);
        usort($rest, $compare);

        return array_merge(array_column($pending, 'key'), array_column($rest, 'key'));
    }

    /** @return array<string, array<string, mixed>> */
    private function requestDescriptors(): array
    {
        $descriptors = [];
        $descriptors['debug_log'] = ['key' => 'debug_log', 'probe' => self::PROBE_DEBUG_LOG, 'kind' => 'sequential', 'url' => $this->urlValue($this->contentUrl, 'debug.log')];
        $descriptors['env_file'] = ['key' => 'env_file', 'probe' => self::PROBE_ENV_FILE, 'kind' => 'sequential', 'url' => $this->urlValue($this->homeUrl, '/.env')];
        $wpConfigBase = $this->urlValue($this->homeUrl, '/wp-config.php');
        foreach (self::WP_CONFIG_SUFFIXES as $suffix) {
            $key = 'wp_config_backup:' . $suffix;
            $descriptors[$key] = ['key' => $key, 'probe' => self::PROBE_WP_CONFIG_BACKUP, 'kind' => 'sequential', 'url' => $wpConfigBase . $suffix];
        }
        $descriptors['git_repository'] = ['key' => 'git_repository', 'probe' => self::PROBE_GIT_REPOSITORY, 'kind' => 'sequential', 'url' => $this->urlValue($this->homeUrl, '/.git/HEAD')];
        $descriptors['uploads_listing'] = ['key' => 'uploads_listing', 'probe' => self::PROBE_UPLOADS_LISTING, 'kind' => 'sequential', 'url' => rtrim($this->urlValue($this->uploadsUrl), '/') . '/'];
        $descriptors['rest_user_listing'] = ['key' => 'rest_user_listing', 'probe' => self::PROBE_REST_USER_LISTING, 'kind' => 'sequential', 'url' => $this->queryUrl($this->urlValue($this->restUrl, 'wp/v2/users'), ['_fields' => 'slug', 'per_page' => 100])];
        $authorHome = $this->urlValue($this->homeUrl, '/');
        for ($id = 1; $id <= self::MAX_AUTHOR_IDS; ++$id) {
            $key = 'author_enumeration:' . $id;
            $descriptors[$key] = ['key' => $key, 'probe' => self::PROBE_AUTHOR_ENUMERATION, 'kind' => 'author', 'url' => $this->queryUrl($authorHome, ['author' => $id])];
        }

        return $descriptors;
    }

    /** @param array<string, mixed> $descriptor
     *  @return array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}
     */
    private function executeRequest(array $descriptor, string $userAgent): array
    {
        $probe = (string) ($descriptor['probe'] ?? '');
        $url = (string) ($descriptor['url'] ?? '');
        if (($descriptor['kind'] ?? '') === 'author') {
            return $this->probeAuthorId($url, $userAgent, $this->authorBaseValue());
        }

        return $this->probeSequentialResult($probe, $url, $userAgent);
    }

    /**
     * @return array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}
     */
    private function probeSequentialResult(string $key, string $url, string $userAgent): array
    {
        $isFile = self::isFileProbe($key);
        $first = $this->fetch($url, $userAgent, $isFile, self::MAX_BODY_BYTES);
        if (! $first['ok']) {
            return self::result(self::STATUS_UNVERIFIED, 0, $first['reason']);
        }

        if (self::isRedirect($first['status'])) {
            $target = $this->redirectTargetStrict($url, $first['location']);
            if ($target !== null) {
                $second = $this->fetch($target, $userAgent, $isFile, self::MAX_BODY_BYTES);
                if (! $second['ok']) {
                    return self::result(self::STATUS_UNVERIFIED, 0, $second['reason']);
                }
                if (self::isRedirect($second['status'])) {
                    if ($this->redirectMatchesControl($target, $second['status'], $second['location'])) {
                        return self::result(self::STATUS_NOT_EXPOSED, $second['status']);
                    }

                    return self::result(self::STATUS_UNVERIFIED, $second['status'], self::REASON_REDIRECT);
                }

                return $this->evaluateAnswer($key, $second);
            }
            if ($this->redirectMatchesControl($url, $first['status'], $first['location'])) {
                return self::result(self::STATUS_NOT_EXPOSED, $first['status']);
            }

            return self::result(self::STATUS_UNVERIFIED, $first['status'], self::REASON_REDIRECT);
        }

        return $this->evaluateAnswer($key, $first);
    }

    /** @param array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool} $result
     *  @param array<string, array<string, mixed>> $descriptor
     *  @return array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}
     */
    private function applyControlSignature(array $descriptor, array $result): array
    {
        if (($result['status'] ?? '') !== self::STATUS_EXPOSED) {
            return $result;
        }
        $controlStatus = (int) ($this->control['status'] ?? 0);
        if (($this->control['ok'] ?? false) !== true || $controlStatus < 200 || $controlStatus >= 300) {
            return $result;
        }
        $body = (string) ($this->control['body'] ?? '');
        if ($body === '' || ! $this->controlBodyMatchesSignature((string) ($descriptor['probe'] ?? ''), $body)) {
            return $result;
        }

        return self::result(self::STATUS_UNVERIFIED, (int) $result['http_code'], self::REASON_CONTROL_SIGNATURE);
    }

    private function controlBodyMatchesSignature(string $probe, string $body): bool
    {
        $html = self::isHtmlDocument($body);
        if ($probe === self::PROBE_DEBUG_LOG) {
            return ! $html && self::debugLogMatches($body);
        }
        if ($probe === self::PROBE_ENV_FILE) {
            return ! $html && self::envLineMatches(self::stripBom($body));
        }
        if ($probe === self::PROBE_WP_CONFIG_BACKUP) {
            if ($html) {
                return false;
            }
            $normalized = ltrim(self::stripBom($body), " \t\r\n\f");

            return strncasecmp($normalized, '<?php', 5) === 0 || str_contains($body, 'DB_NAME') || str_contains($body, 'DB_PASSWORD');
        }
        if ($probe === self::PROBE_GIT_REPOSITORY) {
            return self::gitHeadMatches($body);
        }
        if ($probe === self::PROBE_UPLOADS_LISTING) {
            return self::listingMatches($body);
        }
        if ($probe === self::PROBE_REST_USER_LISTING) {
            return self::restBodyHasUsers($body) > 0;
        }
        if ($probe === self::PROBE_AUTHOR_ENUMERATION) {
            return self::authorArchiveBody($body) || self::authorArchiveHeadLinks($body, $this->authorBaseValue());
        }

        return false;
    }

    /**
     * @param array<string, array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}> $requestResults
     * @param array<string, array<string, mixed>> $statesByKey
     * @return array<string, mixed>
     */
    private function aggregateSingle(string $probeKey, string $requestKey, array $requestResults, array $statesByKey): array
    {
        $result = $requestResults[$requestKey] ?? self::result(self::STATUS_UNVERIFIED, 0, self::REASON_BUDGET);
        $state = $statesByKey[$requestKey] ?? ['last_exposed_at' => 0];

        return self::probeRecord(
            $probeKey,
            $result['status'],
            (int) $result['http_code'],
            $result['reason'],
            (int) ($state['last_exposed_at'] ?? 0),
            [],
            [],
            [],
            (int) $result['user_count'],
            (bool) $result['user_partial'],
        );
    }

    /**
     * @param array<string, array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}> $requestResults
     * @param array<string, array<string, mixed>> $statesByKey
     * @return array<string, mixed>
     */
    private function aggregateWpConfig(array $requestResults, array $statesByKey): array
    {
        $exposed = [];
        $unchecked = [];
        $uncheckedReasons = [];
        $firstReason = '';
        $firstUncheckedCode = 0;
        $firstExposedCode = 0;
        $lastAnsweredCode = 0;
        $lastExposedAt = 0;
        foreach (self::WP_CONFIG_SUFFIXES as $suffix) {
            $requestKey = 'wp_config_backup:' . $suffix;
            $result = $requestResults[$requestKey] ?? self::result(self::STATUS_UNVERIFIED, 0, self::REASON_BUDGET);
            $state = $statesByKey[$requestKey] ?? ['last_exposed_at' => 0];
            $lastExposedAt = max($lastExposedAt, (int) ($state['last_exposed_at'] ?? 0));
            if ($result['status'] === self::STATUS_EXPOSED) {
                $exposed[] = $suffix;
                if ($firstExposedCode === 0) {
                    $firstExposedCode = (int) $result['http_code'];
                }
            } elseif ($result['status'] === self::STATUS_UNVERIFIED) {
                $unchecked[] = $suffix;
                $reason = (string) $result['reason'];
                $uncheckedReasons[$suffix] = $reason;
                if ($firstReason === '') {
                    $firstReason = $reason;
                    $firstUncheckedCode = (int) $result['http_code'];
                }
            } elseif ((int) $result['http_code'] > 0) {
                $lastAnsweredCode = (int) $result['http_code'];
            }
        }
        $exposed = self::orderSuffixes($exposed);
        $unchecked = self::orderSuffixes($unchecked);
        $orderedReasons = [];
        foreach ($unchecked as $suffix) {
            $orderedReasons[$suffix] = $uncheckedReasons[$suffix] ?? self::REASON_INCOMPLETE;
        }
        if ($exposed !== []) {
            return self::probeRecord(self::PROBE_WP_CONFIG_BACKUP, self::STATUS_EXPOSED, $firstExposedCode, '', $lastExposedAt, $exposed, $unchecked, $orderedReasons);
        }
        if ($unchecked !== []) {
            return self::probeRecord(self::PROBE_WP_CONFIG_BACKUP, self::STATUS_UNVERIFIED, $firstUncheckedCode, $firstReason, $lastExposedAt, [], $unchecked, $orderedReasons);
        }

        return self::probeRecord(self::PROBE_WP_CONFIG_BACKUP, self::STATUS_NOT_EXPOSED, $lastAnsweredCode, '', 0, [], [], []);
    }

    /**
     * @param array<string, array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}> $requestResults
     * @param array<string, array<string, mixed>> $statesByKey
     * @return array<string, mixed>
     */
    private function aggregateAuthor(array $requestResults, array $statesByKey): array
    {
        $exposedCode = 0;
        $unverifiedReason = '';
        $unverifiedCode = 0;
        $lastCode = 0;
        $lastExposedAt = 0;
        for ($id = 1; $id <= self::MAX_AUTHOR_IDS; ++$id) {
            $requestKey = 'author_enumeration:' . $id;
            $result = $requestResults[$requestKey] ?? self::result(self::STATUS_UNVERIFIED, 0, self::REASON_BUDGET);
            $state = $statesByKey[$requestKey] ?? ['last_exposed_at' => 0];
            $lastExposedAt = max($lastExposedAt, (int) ($state['last_exposed_at'] ?? 0));
            if ($result['status'] === self::STATUS_EXPOSED) {
                if ($exposedCode === 0) {
                    $exposedCode = (int) $result['http_code'];
                }
            } elseif ($result['status'] === self::STATUS_UNVERIFIED) {
                if ($unverifiedReason === '') {
                    $unverifiedReason = (string) $result['reason'];
                    $unverifiedCode = (int) $result['http_code'];
                }
            } elseif ((int) $result['http_code'] > 0) {
                $lastCode = (int) $result['http_code'];
            }
        }
        if ($exposedCode > 0) {
            return self::probeRecord(self::PROBE_AUTHOR_ENUMERATION, self::STATUS_EXPOSED, $exposedCode, '', $lastExposedAt);
        }
        if ($unverifiedReason !== '') {
            return self::probeRecord(self::PROBE_AUTHOR_ENUMERATION, self::STATUS_UNVERIFIED, $unverifiedCode, $unverifiedReason, $lastExposedAt);
        }

        return self::probeRecord(self::PROBE_AUTHOR_ENUMERATION, self::STATUS_NOT_EXPOSED, $lastCode, '', 0);
    }

    /**
     * Fetch and classify the missing-path control request.
     *
     * @return array<string, mixed>
     */
    private function runControl(string $url, string $userAgent): array
    {
        $first = $this->fetch($url, $userAgent, true, self::MAX_BODY_BYTES);
        if (! $first['ok']) {
            return self::controlFailure($first['status'], $first['reason']);
        }

        $currentUrl = $url;
        $answer = $first;
        if (self::isRedirect($first['status'])) {
            $target = $this->redirectTargetStrict($url, $first['location']);
            if ($target !== null) {
                $second = $this->fetch($target, $userAgent, true, self::MAX_BODY_BYTES);
                if (! $second['ok']) {
                    return self::controlFailure($second['status'], $second['reason']);
                }
                $currentUrl = $target;
                $answer = $second;
            }
        }

        if (self::isRedirect($answer['status'])) {
            $normalized = $this->normalizeRedirectTarget($currentUrl, $answer['location']);
            if ($normalized === null || $normalized === '') {
                return self::controlFailure($answer['status'], self::REASON_REDIRECT);
            }

            return [
                'ok' => true,
                'status' => $answer['status'],
                'status_class' => intdiv($answer['status'], 100),
                'is_redirect' => true,
                'redirect_target' => $normalized,
                'is_html_page' => false,
                'body' => '',
                'reason' => '',
            ];
        }
        if ($answer['status'] >= 200 && $answer['status'] < 300) {
            $body = self::stripBom($answer['body']);
            $html = self::isHtmlDocument($answer['body']);

            return [
                'ok' => true,
                'status' => $answer['status'],
                'status_class' => intdiv($answer['status'], 100),
                'is_redirect' => false,
                'redirect_target' => '',
                'is_html_page' => $answer['status'] === 200 && $html && trim($body) !== '',
                'body' => $answer['body'],
                'reason' => '',
            ];
        }
        if (in_array($answer['status'], self::DEFINITE_NOT_FOUND_CODES, true)) {
            return [
                'ok' => true,
                'status' => $answer['status'],
                'status_class' => intdiv($answer['status'], 100),
                'is_redirect' => false,
                'redirect_target' => '',
                'is_html_page' => false,
                'body' => $answer['body'],
                'reason' => '',
            ];
        }

        return self::controlFailure($answer['status'], self::REASON_HTTP_STATUS);
    }

    /** @return array<string, mixed> */
    private static function controlFailure(int $status, string $reason): array
    {
        return [
            'ok' => false,
            'status' => $status,
            'status_class' => intdiv($status, 100),
            'is_redirect' => false,
            'redirect_target' => '',
            'is_html_page' => false,
            'body' => '',
            'reason' => $reason,
        ];
    }

    private function redirectMatchesControl(string $requestUrl, int $status, string $location): bool
    {
        if (($this->control['ok'] ?? false) !== true || ($this->control['is_redirect'] ?? false) !== true) {
            return false;
        }
        $controlTarget = (string) ($this->control['redirect_target'] ?? '');
        if ($controlTarget === '' || (int) ($this->control['status_class'] ?? 0) !== intdiv($status, 100)) {
            return false;
        }
        $parsedRequest = self::parseUrl($requestUrl);
        $requestPath = is_array($parsedRequest) ? (string) ($parsedRequest['path'] ?? '/') : '/';
        $targetUrl = self::resolveUrl($requestUrl, $location);
        $parsedTarget = $targetUrl !== null ? self::parseUrl($targetUrl) : false;
        $targetPath = is_array($parsedTarget) ? (string) ($parsedTarget['path'] ?? '/') : '';
        if ($requestPath !== '' && $requestPath !== '/' && str_contains($targetPath, $requestPath)) {
            return false;
        }
        $probeTarget = $this->normalizeRedirectTarget($requestUrl, $location);

        return $probeTarget !== null && $probeTarget !== '' && $probeTarget === $controlTarget;
    }

    private function redirectToHome(string $requestUrl, string $location): bool
    {
        $target = self::resolveUrl($requestUrl, $location);
        $request = self::parseUrl($requestUrl);
        if ($target === null || ! is_array($request) || ! self::sameHostNormalized($requestUrl, $target)) {
            return false;
        }
        $homeParts = self::parseUrl($requestUrl);
        if (! is_array($homeParts)) {
            return false;
        }
        $homeParts['query'] = null;
        $homeParts['fragment'] = null;
        $homePath = (string) ($homeParts['path'] ?? '/');
        if ($homePath === '') {
            $homePath = '/';
        }
        $targetParts = self::parseUrl($target);
        if (! is_array($targetParts)) {
            return false;
        }
        $targetPath = (string) ($targetParts['path'] ?? '/');
        if ($targetPath === '') {
            $targetPath = '/';
        }

        $isHome = rtrim($homePath, '/') === rtrim($targetPath, '/');
        $basePath = rtrim($homePath, '/');
        $isLanguageHome = preg_match('~^' . preg_quote($basePath, '~') . '/[a-z]{2}(?:[-_][a-z]{2})?/?$~i', $targetPath) === 1;

        return ($isHome || $isLanguageHome) && (string) ($targetParts['query'] ?? '') === '';
    }

    private function normalizeRedirectTarget(string $requestUrl, string $location): ?string
    {
        $target = self::resolveUrl($requestUrl, $location);
        $request = self::parseUrl($requestUrl);
        $parsed = $target !== null ? self::parseUrl($target) : false;
        if ($target === null || ! is_array($request) || ! is_array($parsed)) {
            return null;
        }
        $requestPath = (string) ($request['path'] ?? '/');
        if ($requestPath === '') {
            $requestPath = '/';
        }
        $requestQuery = (string) ($request['query'] ?? '');
        $requestPathQuery = $requestPath . ($requestQuery !== '' ? '?' . $requestQuery : '');
        $requestFull = self::buildUrlFromParts($request);
        $variants = array_values(array_unique(array_filter([
            $requestFull,
            $requestPathQuery,
            $requestPath === '/' ? '' : $requestPath,
        ], static fn (string $value): bool => $value !== '')));

        $targetPath = (string) ($parsed['path'] ?? '/');
        if ($targetPath === '') {
            $targetPath = '/';
        }
        $query = [];
        $rawQuery = (string) ($parsed['query'] ?? '');
        if ($rawQuery !== '') {
            parse_str($rawQuery, $query);
        }
        $query = self::normalizeQueryValues($query, $variants);
        $queryString = self::canonicalQuery($query);
        $host = self::normalizeHost((string) ($parsed['host'] ?? ''));
        if ($host === '') {
            return null;
        }
        $port = self::normalizedPort($parsed);

        return $host . ($port !== null ? ':' . $port : '') . $targetPath . ($queryString !== '' ? '?' . $queryString : '');
    }

    /** @param array<string, mixed> $request */
    private static function buildUrlFromParts(array $request): string
    {
        $scheme = (string) ($request['scheme'] ?? '');
        $host = (string) ($request['host'] ?? '');
        $port = isset($request['port']) && is_int($request['port']) ? ':' . $request['port'] : '';
        $path = (string) ($request['path'] ?? '/');
        $query = (string) ($request['query'] ?? '');

        return ($scheme !== '' ? $scheme . '://' : '') . $host . $port . $path . ($query !== '' ? '?' . $query : '');
    }

    /**
     * @param array<mixed> $query
     * @param list<string> $variants
     * @return array<mixed>
     */
    private static function normalizeQueryValues(array $query, array $variants): array
    {
        foreach ($query as $key => $value) {
            if (is_array($value)) {
                $query[$key] = self::normalizeQueryValues($value, $variants);
                ksort($query[$key], SORT_STRING);
                continue;
            }
            $string = is_scalar($value) ? (string) $value : '';
            foreach ($variants as $variant) {
                $string = str_replace($variant, '{requested}', $string);
                $encoded = rawurlencode($variant);
                $string = str_replace($encoded, '{requested}', $string);
            }
            $query[$key] = $string;
        }
        ksort($query, SORT_STRING);

        return $query;
    }

    /** @param array<mixed> $query */
    private static function canonicalQuery(array $query): string
    {
        if ($query === []) {
            return '';
        }

        return http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    /** @param Closure(string): mixed $seam */
    private function urlValue(Closure $seam, string $path = ''): string
    {
        try {
            $value = $path === '' ? ($seam)() : ($seam)($path);
        } catch (Throwable) {
            return '';
        }

        return self::sanitizeUrl((string) $value);
    }

    /** @param array<string, mixed> $args */
    private function queryUrl(string $url, array $args): string
    {
        try {
            $value = ($this->addQueryArgs)($url, $args);
        } catch (Throwable) {
            return $url;
        }

        return self::sanitizeUrl((string) $value);
    }

    private function authorBaseValue(): string
    {
        try {
            $base = trim((string) ($this->authorBase)(), '/');
        } catch (Throwable) {
            $base = '';
        }

        return $base === '' ? 'author' : $base;
    }

    /**
     * @return array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}
     */
    private function probeAuthorId(string $url, string $userAgent, string $authorBase): array
    {
        $first = $this->fetch($url, $userAgent, false, self::AUTHOR_MAX_BODY_BYTES);
        if (! $first['ok']) {
            return self::result(self::STATUS_UNVERIFIED, 0, $first['reason']);
        }

        if (self::isRedirect($first['status'])) {
            if ($this->redirectRevealsAuthor($url, $first['location'], $authorBase)) {
                return self::result(self::STATUS_EXPOSED, $first['status']);
            }
            if ($this->redirectToHome($url, $first['location']) || $this->redirectMatchesControl($url, $first['status'], $first['location'])) {
                return self::result(self::STATUS_NOT_EXPOSED, $first['status']);
            }

            $target = $this->redirectTargetStrict($url, $first['location']);
            if ($target === null) {
                return self::result(self::STATUS_UNVERIFIED, $first['status'], self::REASON_REDIRECT);
            }

            $second = $this->fetch($target, $userAgent, false, self::AUTHOR_MAX_BODY_BYTES);
            if (! $second['ok']) {
                return self::result(self::STATUS_UNVERIFIED, 0, $second['reason']);
            }
            if (self::isRedirect($second['status'])) {
                if ($this->redirectRevealsAuthor($target, $second['location'], $authorBase)) {
                    return self::result(self::STATUS_EXPOSED, $second['status']);
                }
                if ($this->redirectToHome($target, $second['location']) || $this->redirectMatchesControl($target, $second['status'], $second['location'])) {
                    return self::result(self::STATUS_NOT_EXPOSED, $second['status']);
                }

                return self::result(self::STATUS_UNVERIFIED, $second['status'], self::REASON_REDIRECT);
            }

            return $this->evaluateAuthorAnswer($second, $authorBase);
        }

        return $this->evaluateAuthorAnswer($first, $authorBase);
    }

    /**
     * @param array{ok: bool, status: int, body: string, location: string, is_html: bool, truncated: bool, short_body: bool, reason: string} $answer
     * @return array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}
     */
    private function evaluateAuthorAnswer(array $answer, string $authorBase): array
    {
        $code = $answer['status'];
        if ($code === 206 && $answer['body'] === '') {
            return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_EMPTY_PARTIAL);
        }
        if ($code >= 200 && $code < 300) {
            $body = $answer['body'];
            if (self::authorArchiveBody($body) || self::authorArchiveHeadLinks($body, $authorBase)) {
                return self::result(self::STATUS_EXPOSED, $code);
            }
            if (($answer['short_body'] ?? false) === true) {
                return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_INCOMPLETE);
            }
            if (! self::hasBodyTag($body) && $answer['truncated']) {
                return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_INCOMPLETE);
            }
            if (self::isHtmlDocument($body) && trim(self::stripBom($body)) !== '') {
                if ($this->challengeDetected) {
                    return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_FRONT_PAGE);
                }
                $this->htmlPageRequests[$this->currentRequestKey !== '' ? $this->currentRequestKey : self::PROBE_AUTHOR_ENUMERATION] = true;
            }

            return self::result(self::STATUS_NOT_EXPOSED, $code);
        }
        if (in_array($code, self::DEFINITE_NOT_FOUND_CODES, true)) {
            return self::result(self::STATUS_NOT_EXPOSED, $code);
        }

        return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_HTTP_STATUS);
    }

    private static function hasBodyTag(string $body): bool
    {
        return preg_match('/<body\b/i', $body) === 1;
    }

    private static function authorArchiveHeadLinks(string $body, string $authorBase): bool
    {
        if (preg_match_all('/<link\b[^>]*>/i', $body, $matches) === false || $matches[0] === []) {
            return false;
        }
        $base = trim($authorBase, '/');
        if ($base === '') {
            $base = 'author';
        }
        foreach ($matches[0] as $tag) {
            $rel = strtolower(self::htmlAttribute($tag, 'rel'));
            $href = trim(self::htmlAttribute($tag, 'href'));
            $type = strtolower(self::htmlAttribute($tag, 'type'));
            if ($href === '') {
                continue;
            }
            $isFeed = str_contains($rel, 'alternate') && str_contains($type, 'application/rss+xml');
            $isCanonical = str_contains($rel, 'canonical');
            if (! $isFeed && ! $isCanonical) {
                continue;
            }
            $parts = self::parseUrl($href);
            if (! is_array($parts)) {
                continue;
            }
            $path = (string) ($parts['path'] ?? '');
            $query = (string) ($parts['query'] ?? '');
            if (preg_match('~/(?:' . preg_quote($base, '~') . ')/([^/?#]+)~i', $path, $author) === 1 && trim($author[1]) !== '') {
                return true;
            }
            if (preg_match('/(?:^|&)author=\d+(?:&|$)/', $query) === 1) {
                return true;
            }
        }

        return false;
    }

    private static function htmlAttribute(string $tag, string $name): string
    {
        $pattern = '/(?:^|[\s\/])' . preg_quote($name, '/') . '\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))/i';
        if (preg_match($pattern, $tag, $matches) !== 1) {
            return '';
        }
        $first = $matches[1] ?? '';
        $second = $matches[2] ?? '';
        $third = $matches[3] ?? '';
        $value = $first !== '' ? $first : ($second !== '' ? $second : $third);

        return html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    private function redirectRevealsAuthor(string $baseUrl, string $location, string $authorBase): bool
    {
        $target = self::resolveUrl($baseUrl, $location);
        if ($target === null || ! self::sameHostNormalized($baseUrl, $target)) {
            return false;
        }
        $parts = self::parseUrl($target);
        if (! is_array($parts)) {
            return false;
        }
        $path = (string) ($parts['path'] ?? '');
        $base = trim($authorBase, '/');
        if ($base === '') {
            $base = 'author';
        }
        $pattern = '~/(?:' . preg_quote($base, '~') . ')/([^/?#]+)~i';

        return preg_match($pattern, $path, $matches) === 1 && trim($matches[1]) !== '';
    }

    private static function authorArchiveBody(string $body): bool
    {
        if (preg_match('/<body\b[^>]*>/i', $body, $matches) !== 1) {
            return false;
        }
        $classAttribute = trim(self::htmlAttribute($matches[0], 'class'));
        if ($classAttribute === '') {
            return false;
        }
        $classes = preg_split('/\s+/', $classAttribute);
        if (! is_array($classes)) {
            return false;
        }
        foreach ($classes as $class) {
            if ($class === 'author' || preg_match('/^author-\d+$/i', $class) === 1) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array{ok: bool, status: int, body: string, location: string, is_html: bool, truncated: bool, short_body: bool, reason: string} $answer
     * @return array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}
     */
    private function evaluateAnswer(string $key, array $answer): array
    {
        $code = $answer['status'];
        if ($code === 206 && $answer['body'] === '') {
            return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_EMPTY_PARTIAL);
        }
        if ($code >= 200 && $code < 300) {
            if ($key === self::PROBE_REST_USER_LISTING) {
                return $this->evaluateRestUsers($answer);
            }

            return $this->evaluateSuccess($key, $answer);
        }
        if (in_array($code, self::DEFINITE_NOT_FOUND_CODES, true)) {
            return self::result(self::STATUS_NOT_EXPOSED, $code);
        }

        return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_HTTP_STATUS);
    }

    /**
     * @param array{ok: bool, status: int, body: string, location: string, is_html: bool, truncated: bool, short_body: bool, reason: string} $answer
     * @return array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}
     */
    private function evaluateSuccess(string $key, array $answer): array
    {
        $code = $answer['status'];
        $body = $answer['body'];
        $htmlPage = self::isHtmlDocument($body) && trim(self::stripBom($body)) !== '';
        $shortBody = ($answer['short_body'] ?? false) === true;

        if (in_array($key, [self::PROBE_DEBUG_LOG, self::PROBE_ENV_FILE, self::PROBE_WP_CONFIG_BACKUP], true)) {
            if ($htmlPage) {
                if ($shortBody) {
                    return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_INCOMPLETE);
                }

                return $this->notExposedHtmlPage($key, $code);
            }
            if ($key === self::PROBE_ENV_FILE) {
                $normalized = self::stripBom($body);
                if (self::envLineMatches($normalized)) {
                    return self::result(self::STATUS_EXPOSED, $code);
                }
                if ($shortBody) {
                    return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_INCOMPLETE);
                }
                if (self::isCommentsOnly($normalized)) {
                    return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_COMMENTS);
                }

                return self::result(self::STATUS_NOT_EXPOSED, $code);
            }
            if ($key === self::PROBE_WP_CONFIG_BACKUP) {
                $normalized = ltrim(self::stripBom($body), " \t\r\n\f");
                if (strncasecmp($normalized, '<?php', 5) === 0
                    || str_contains($body, 'DB_NAME')
                    || str_contains($body, 'DB_PASSWORD')) {
                    return self::result(self::STATUS_EXPOSED, $code);
                }
                if ($shortBody) {
                    return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_INCOMPLETE);
                }

                return self::result(self::STATUS_NOT_EXPOSED, $code);
            }
            if (self::debugLogMatches($body)) {
                return self::result(self::STATUS_EXPOSED, $code);
            }
            if ($shortBody) {
                return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_INCOMPLETE);
            }

            return self::result(self::STATUS_NOT_EXPOSED, $code);
        }

        $exposed = match ($key) {
            self::PROBE_GIT_REPOSITORY => self::gitHeadMatches($body),
            self::PROBE_UPLOADS_LISTING => self::listingMatches($body),
            default => false,
        };
        if ($exposed) {
            return self::result(self::STATUS_EXPOSED, $code);
        }
        if ($shortBody) {
            return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_INCOMPLETE);
        }
        if ($htmlPage) {
            return $this->notExposedHtmlPage($key, $code);
        }

        return self::result(self::STATUS_NOT_EXPOSED, $code);
    }

    /** @return array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool} */
    private function notExposedHtmlPage(string $key, int $code): array
    {
        if ($this->challengeDetected) {
            return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_FRONT_PAGE);
        }
        $this->htmlPageRequests[$this->currentRequestKey !== '' ? $this->currentRequestKey : $key] = true;

        return self::result(self::STATUS_NOT_EXPOSED, $code);
    }

    private static function stripBom(string $body): string
    {
        return str_starts_with($body, "\xEF\xBB\xBF") ? substr($body, 3) : $body;
    }

    private static function envLineMatches(string $body): bool
    {
        return preg_match('/^[\t ]*(?:export[\t ]+)?[A-Za-z_][A-Za-z0-9_]*[\t ]*=/mi', $body) === 1;
    }

    private static function isCommentsOnly(string $body): bool
    {
        $seenComment = false;
        foreach (preg_split('/\r\n|\n|\r/', $body) ?: [] as $line) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }
            if (str_starts_with($trimmed, '#')) {
                $seenComment = true;

                continue;
            }

            return false;
        }

        return $seenComment;
    }

    private static function debugLogMatches(string $body): bool
    {
        $body = self::stripBom($body);

        return preg_match(
            '/^(?:\[[0-9]{2}-[A-Za-z]{3}-[0-9]{4}|PHP (?:Fatal error|Parse error|Core Warning|Warning|Notice|Deprecated|Recoverable fatal error):|PHP Stack trace:|Stack trace:|#\d+ .+\(\d+\):)/m',
            $body,
        ) === 1;
    }

    private static function gitHeadMatches(string $body): bool
    {
        if (str_starts_with($body, 'ref: ')) {
            return true;
        }
        $trimmed = trim($body);
        if (strlen($trimmed) === 40) {
            return preg_match('/^[0-9a-fA-F]{40}$/', $trimmed) === 1;
        }
        if (strlen($trimmed) === 64) {
            return preg_match('/^[0-9a-fA-F]{64}$/', $trimmed) === 1;
        }

        return false;
    }

    private static function listingMatches(string $body): bool
    {
        $texts = self::titleAndHeadingText($body);
        foreach ($texts as $text) {
            if (stripos($text, 'Index of /') !== false) {
                return true;
            }
        }
        if (stripos($body, '[To Parent Directory]') !== false) {
            foreach ($texts as $text) {
                if (preg_match('/\s-\s\//', $text) === 1) {
                    return true;
                }
            }
        }

        return false;
    }

    /** @return list<string> */
    private static function titleAndHeadingText(string $body): array
    {
        $texts = [];
        if (preg_match_all('/<(?:title|h1|h2)\b[^>]*>(.*?)<\/(?:title|h1|h2)>/is', $body, $matches) > 0) {
            foreach ($matches[1] as $raw) {
                $text = html_entity_decode(strip_tags($raw), ENT_QUOTES | ENT_HTML5, 'UTF-8');
                $text = trim((string) preg_replace('/\s+/', ' ', $text));
                if ($text !== '') {
                    $texts[] = $text;
                }
            }
        }

        return $texts;
    }

    /**
     * @param array{ok: bool, status: int, body: string, location: string, is_html: bool, truncated: bool, short_body: bool, reason: string} $answer
     * @return array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}
     */
    private function evaluateRestUsers(array $answer): array
    {
        $code = $answer['status'];
        $rawBody = $answer['body'];
        $htmlPage = self::isHtmlDocument($rawBody) && trim(self::stripBom($rawBody)) !== '';
        if (($this->control['is_html_page'] ?? false) === true && $htmlPage) {
            $this->challengeDetected = true;

            return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_FRONT_PAGE);
        }

        $body = self::stripLeadingPhpNotices($rawBody);
        if ($body === '' || ($body[0] !== '[' && $body[0] !== '{')) {
            if (($answer['short_body'] ?? false) === true) {
                return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_INCOMPLETE);
            }

            return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_NOT_JSON);
        }
        if ($body[0] === '{') {
            $decoded = json_decode($body, true);
            if (json_last_error() === JSON_ERROR_NONE && is_array($decoded)) {
                $count = self::countSlugUsers($decoded);
                if ($count > 0) {
                    return self::result(self::STATUS_EXPOSED, $code, '', $count, (bool) $answer['truncated'] || $count >= 100);
                }
                if ($answer['truncated']) {
                    return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_INCOMPLETE);
                }

                return self::result(self::STATUS_NOT_EXPOSED, $code);
            }

            $count = self::countCompleteUserObjects($body);
            if ($count > 0) {
                return self::result(self::STATUS_EXPOSED, $code, '', $count, true);
            }

            return self::result(self::STATUS_UNVERIFIED, $code, $answer['truncated'] ? self::REASON_INCOMPLETE : self::REASON_NOT_JSON);
        }

        $decoded = json_decode($body, true);
        if (json_last_error() === JSON_ERROR_NONE) {
            if (! is_array($decoded) || ! array_is_list($decoded)) {
                return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_NOT_JSON);
            }
            $count = self::countSlugUsers($decoded);
            if ($count > 0) {
                return self::result(self::STATUS_EXPOSED, $code, '', $count, (bool) $answer['truncated'] || $count >= 100);
            }
            if ($answer['truncated']) {
                return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_INCOMPLETE);
            }

            return self::result(self::STATUS_NOT_EXPOSED, $code);
        }

        $count = self::countCompleteUserObjects($body);
        if ($count > 0) {
            return self::result(self::STATUS_EXPOSED, $code, '', $count, true);
        }

        return self::result(self::STATUS_UNVERIFIED, $code, self::REASON_INCOMPLETE);
    }

    private static function countSlugUsers(mixed $decoded): int
    {
        if (! is_array($decoded)) {
            return 0;
        }
        $count = 0;
        if (array_is_list($decoded)) {
            foreach ($decoded as $item) {
                if (is_array($item) && is_string($item['slug'] ?? null) && $item['slug'] !== '') {
                    ++$count;
                }
            }

            return $count;
        }
        foreach ($decoded as $value) {
            if (! is_array($value)) {
                continue;
            }
            if (is_string($value['slug'] ?? null) && $value['slug'] !== '') {
                ++$count;
                continue;
            }
            if (array_is_list($value)) {
                foreach ($value as $item) {
                    if (is_array($item) && is_string($item['slug'] ?? null) && $item['slug'] !== '') {
                        ++$count;
                    }
                }
            }
        }
        if ($count === 0 && is_string($decoded['slug'] ?? null) && $decoded['slug'] !== '') {
            return 1;
        }

        return $count;
    }

    private static function restBodyHasUsers(string $body): int
    {
        $clean = self::stripLeadingPhpNotices($body);
        if ($clean === '' || ($clean[0] !== '[' && $clean[0] !== '{')) {
            return 0;
        }
        $decoded = json_decode($clean, true);
        if (json_last_error() === JSON_ERROR_NONE && is_array($decoded)) {
            return self::countSlugUsers($decoded);
        }
        return self::countCompleteUserObjects($clean);
    }

    private static function stripLeadingPhpNotices(string $body, bool $allowRawPhp = true): string
    {
        $body = self::stripBom($body);
        for ($i = 0; $i < 20; ++$i) {
            $trimmed = ltrim($body, " \t\r\n\f");
            $withoutBreaks = preg_replace('~^(?:<br\s*/?>\s*)+~i', '', $trimmed);
            $trimmed = $withoutBreaks ?? $trimmed;
            if ($trimmed === '' || $trimmed[0] === '[' || $trimmed[0] === '{') {
                return $trimmed;
            }
            $phpPrefix = $allowRawPhp ? '(?:PHP\s+)?' : '';
            $pattern = '~^(?:<b>|<strong>)?' . $phpPrefix . '(?:Notice|Warning|Deprecated|Strict Standards|Recoverable fatal error|Fatal error|Core Warning)(?:</b>|</strong>)?\s*:\s*[^\r\n]*(?:\r?\n|<br\s*/?>|$)~i';
            if (preg_match($pattern, $trimmed, $matches) !== 1) {
                break;
            }
            $body = ltrim(substr($trimmed, strlen($matches[0])), " \t\r\n\f");
        }

        return ltrim($body, " \t\r\n\f");
    }

    private static function countCompleteUserObjects(string $body): int
    {
        if (str_starts_with(ltrim($body), '{')) {
            return self::countCompleteObjectUsers($body);
        }
        $start = strpos($body, '[');
        if ($start === false) {
            return 0;
        }
        $length = strlen($body);
        $index = $start + 1;
        $count = 0;
        while ($index < $length) {
            while ($index < $length && (ctype_space($body[$index]) || $body[$index] === ',')) {
                ++$index;
            }
            if ($index >= $length || $body[$index] === ']') {
                break;
            }
            if ($body[$index] !== '{') {
                break;
            }
            $objectStart = $index;
            $depth = 0;
            $inString = false;
            $escaped = false;
            $complete = false;
            for (; $index < $length; ++$index) {
                $char = $body[$index];
                if ($inString) {
                    if ($escaped) {
                        $escaped = false;
                    } elseif ($char === '\\') {
                        $escaped = true;
                    } elseif ($char === '"') {
                        $inString = false;
                    }

                    continue;
                }
                if ($char === '"') {
                    $inString = true;

                    continue;
                }
                if ($char === '{') {
                    ++$depth;
                } elseif ($char === '}') {
                    --$depth;
                    if ($depth === 0) {
                        $object = substr($body, $objectStart, $index - $objectStart + 1);
                        ++$index;
                        $complete = true;
                        $decoded = json_decode($object, true);
                        if (is_array($decoded) && is_string($decoded['slug'] ?? null) && $decoded['slug'] !== '') {
                            ++$count;
                        }
                        break;
                    }
                }
            }
            if (! $complete) {
                break;
            }
        }

        return $count;
    }

    private static function countCompleteObjectUsers(string $body): int
    {
        $length = strlen($body);
        $depth = 0;
        $inString = false;
        $escaped = false;
        $objectStart = null;
        $count = 0;
        for ($index = 0; $index < $length; ++$index) {
            $char = $body[$index];
            if ($inString) {
                if ($escaped) {
                    $escaped = false;
                } elseif ($char === '\\') {
                    $escaped = true;
                } elseif ($char === '"') {
                    $inString = false;
                }

                continue;
            }
            if ($char === '"') {
                $inString = true;
            } elseif ($char === '{') {
                ++$depth;
                if ($depth === 2) {
                    $objectStart = $index;
                }
            } elseif ($char === '}') {
                if ($depth === 2 && $objectStart !== null) {
                    $decoded = json_decode(substr($body, $objectStart, $index - $objectStart + 1), true);
                    if (is_array($decoded) && is_string($decoded['slug'] ?? null) && $decoded['slug'] !== '') {
                        ++$count;
                    }
                    $objectStart = null;
                }
                if ($depth > 0) {
                    --$depth;
                }
            }
        }

        return $count;
    }

    /**
     * @return array{status: string, http_code: int, reason: string, user_count: int, user_partial: bool}
     */
    private static function result(string $status, int $httpCode, string $reason = '', int $userCount = 0, bool $userPartial = false): array
    {
        return [
            'status' => $status,
            'http_code' => $httpCode,
            'reason' => $reason,
            'user_count' => $userCount,
            'user_partial' => $userPartial,
        ];
    }

    private static function isFileProbe(string $key): bool
    {
        return in_array($key, [
            self::PROBE_DEBUG_LOG,
            self::PROBE_ENV_FILE,
            self::PROBE_WP_CONFIG_BACKUP,
            self::PROBE_GIT_REPOSITORY,
        ], true);
    }

    /**
     * @return array{ok: bool, status: int, body: string, location: string, is_html: bool, truncated: bool, short_body: bool, reason: string}
     */
    private function fetch(string $url, string $userAgent, bool $fileProbe, int $limit = self::MAX_BODY_BYTES): array
    {
        $remaining = $this->remainingSeconds();
        if ($remaining < 1) {
            return self::failedFetch(self::REASON_BUDGET);
        }
        if (! self::isHttpUrl($url)) {
            return self::failedFetch(self::REASON_BLOCKED);
        }

        $sslVerify = false;
        try {
            $sslVerify = (bool) ($this->sslVerify)($url);
        } catch (Throwable) {
            $sslVerify = false;
        }

        try {
            $response = ($this->httpGet)($url, [
                'timeout' => min(self::HTTP_TIMEOUT, (int) max(1, (int) floor($remaining))),
                'sslverify' => $sslVerify,
                'redirection' => 0,
                'user-agent' => $userAgent,
                'cookies' => [],
                'limit_response_size' => $limit,
                'headers' => $fileProbe ? ['Range' => 'bytes=0-4095', 'Accept-Encoding' => 'identity'] : [],
            ]);
        } catch (Throwable $exception) {
            return $this->failedTransport($exception->getMessage(), $remaining);
        }

        if (is_object($response) && method_exists($response, 'get_error_message')) {
            try {
                $message = $response->get_error_message();
            } catch (Throwable) {
                $message = '';
            }

            return $this->failedTransport(is_string($message) ? $message : '', $remaining);
        }

        if (! is_array($response)) {
            return self::failedFetch(self::REASON_TRANSPORT);
        }

        $code = $response['response']['code'] ?? null;
        if (! is_int($code) || $code <= 0 || $code > 599) {
            return self::failedFetch(self::REASON_TRANSPORT);
        }

        $rawBody = $response['body'] ?? '';
        if (! is_string($rawBody)) {
            $rawBody = '';
        }
        $headers = $response['headers'] ?? null;
        $declaredLength = self::declaredContentLength($headers);
        $encoding = strtolower(trim(self::headerValue($headers, 'content-encoding')));
        $encoded = $encoding !== '' && $encoding !== 'identity';
        $rawLength = strlen($rawBody);
        $cutByLimit = $rawLength > $limit || $rawLength === $limit;
        $declaredShort = ! $encoded && $declaredLength !== null && $declaredLength > $rawLength;
        $truncated = $cutByLimit || $declaredShort;
        $shortBody = ! $encoded && $declaredLength !== null && $declaredLength > $rawLength && $rawLength < $limit;
        $body = substr($rawBody, 0, $limit);
        $location = self::sanitizeLocation(self::headerValue($headers, 'location'));
        $isHtml = self::isHtmlDocument($body);

        return [
            'ok' => true,
            'status' => $code,
            'body' => $body,
            'location' => $location,
            'is_html' => $isHtml,
            'truncated' => $truncated,
            'short_body' => $shortBody,
            'reason' => '',
        ];
    }

    /** @return array{ok: bool, status: int, body: string, location: string, is_html: bool, truncated: bool, short_body: bool, reason: string} */
    private static function failedFetch(string $reason): array
    {
        return [
            'ok' => false,
            'status' => 0,
            'body' => '',
            'location' => '',
            'is_html' => false,
            'truncated' => false,
            'short_body' => false,
            'reason' => $reason,
        ];
    }

    private function failedTransport(string $message, int $remaining): array
    {
        $reason = self::transportReason($message);
        if ($reason === self::REASON_TIMEOUT && $remaining < self::HTTP_TIMEOUT) {
            $this->budgetTimeout = true;
        }

        return self::failedFetch($reason);
    }

    private static function transportReason(string $message): string
    {
        $lower = strtolower($message);
        if (str_contains($lower, 'timed out') || str_contains($lower, 'timeout') || preg_match('/\bcurl error 28\b/', $lower) === 1) {
            return self::REASON_TIMEOUT;
        }
        if (str_contains($lower, 'blocked') || str_contains($lower, 'refused') || str_contains($lower, 'loopback') || str_contains($lower, 'forbidden') || preg_match('/\bcurl error 7\b/', $lower) === 1) {
            return self::REASON_BLOCKED;
        }

        return self::REASON_TRANSPORT;
    }

    private static function headerValue(mixed $headers, string $name): string
    {
        if (is_object($headers) && method_exists($headers, 'getAll')) {
            try {
                $headers = $headers->getAll();
            } catch (Throwable) {
                return '';
            }
        }
        if (! is_array($headers)) {
            return '';
        }

        $wanted = strtolower($name);
        foreach ($headers as $key => $value) {
            if (! is_string($key) || strtolower($key) !== $wanted) {
                continue;
            }
            if (is_array($value)) {
                foreach ($value as $part) {
                    if (is_string($part) && trim($part) !== '') {
                        return $part;
                    }
                }
            }
            if (is_string($value)) {
                return $value;
            }
        }

        return '';
    }

    private static function declaredContentLength(mixed $headers): ?int
    {
        $raw = trim(self::headerValue($headers, 'content-length'));

        return $raw !== '' && ctype_digit($raw) ? (int) $raw : null;
    }

    private static function isHtmlDocument(string $body): bool
    {
        $prefix = self::stripLeadingDocumentNoise($body);
        if ($prefix === '') {
            return false;
        }

        return preg_match('/^<(?:!doctype\b|html(?:\s|>|\/)|head(?:\s|>|\/)|body(?:\s|>|\/))/i', $prefix) === 1;
    }

    private static function stripLeadingDocumentNoise(string $body): string
    {
        $body = self::stripBom($body);
        for ($i = 0; $i < 20; ++$i) {
            $trimmed = ltrim($body, " \t\r\n\f");
            if (str_starts_with($trimmed, '<!--')) {
                $end = strpos($trimmed, '-->');
                if ($end === false) {
                    return $trimmed;
                }
                $body = substr($trimmed, $end + 3);
                continue;
            }
            $afterNotices = self::stripLeadingPhpNotices($trimmed, false);
            if ($afterNotices !== $trimmed) {
                $body = $afterNotices;
                continue;
            }
            break;
        }

        return ltrim($body, " \t\r\n\f");
    }

    private static function isRedirect(int $status): bool
    {
        return $status >= 300 && $status < 400 && $status !== 304;
    }

    private function redirectTargetStrict(string $baseUrl, string $location): ?string
    {
        if ($location === '') {
            return null;
        }
        $target = self::resolveUrl($baseUrl, $location);
        if ($target === null) {
            return null;
        }
        $base = self::parseUrl($baseUrl);
        $parsed = self::parseUrl($target);
        if (! is_array($base) || ! is_array($parsed)) {
            return null;
        }

        $baseScheme = strtolower((string) ($base['scheme'] ?? ''));
        $targetScheme = strtolower((string) ($parsed['scheme'] ?? ''));
        if (! in_array($baseScheme, ['http', 'https'], true) || ! in_array($targetScheme, ['http', 'https'], true)) {
            return null;
        }

        $baseHost = self::normalizeHost((string) ($base['host'] ?? ''));
        $targetHost = self::normalizeHost((string) ($parsed['host'] ?? ''));
        if ($baseHost === '' || $baseHost !== $targetHost) {
            return null;
        }

        $basePath = (string) ($base['path'] ?? '/');
        if ($basePath === '') {
            $basePath = '/';
        }
        $targetPath = (string) ($parsed['path'] ?? '/');
        if ($targetPath === '') {
            $targetPath = '/';
        }
        if ($basePath !== $targetPath && rtrim($basePath, '/') !== rtrim($targetPath, '/')) {
            return null;
        }
        if ((string) ($base['query'] ?? '') !== (string) ($parsed['query'] ?? '')) {
            return null;
        }
        if (self::normalizedPort($base) !== self::normalizedPort($parsed)) {
            return null;
        }

        $hash = strpos($target, '#');
        if ($hash !== false) {
            $target = substr($target, 0, $hash);
        }

        return $target;
    }

    /** @param array<string, mixed> $parts */
    private static function normalizedPort(array $parts): ?string
    {
        if (! isset($parts['port']) || ! is_int($parts['port'])) {
            return null;
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $port = $parts['port'];
        if (($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443)) {
            return null;
        }

        return (string) $port;
    }

    private static function resolveUrl(string $baseUrl, string $location): ?string
    {
        $location = trim($location);
        if ($location === '' || strlen($location) > self::MAX_LOCATION_LENGTH || preg_match('/[\x00-\x1F\x7F]/', $location) === 1) {
            return null;
        }

        if (str_starts_with($location, '//')) {
            $scheme = self::urlScheme($baseUrl);
            if ($scheme === '') {
                return null;
            }
            $location = $scheme . ':' . $location;
        } elseif (preg_match('~^https?://~i', $location) !== 1) {
            $baseParts = self::parseUrl($baseUrl);
            if (! is_array($baseParts) || ! is_string($baseParts['host'] ?? null) || $baseParts['host'] === '') {
                return null;
            }
            $authority = $baseParts['host'];
            if (isset($baseParts['port']) && is_int($baseParts['port'])) {
                $authority .= ':' . $baseParts['port'];
            }
            $scheme = (string) ($baseParts['scheme'] ?? 'https');
            if (str_starts_with($location, '/')) {
                $location = $scheme . '://' . $authority . $location;
            } else {
                $path = (string) ($baseParts['path'] ?? '/');
                $slash = strrpos($path, '/');
                $directory = $slash === false ? '/' : substr($path, 0, $slash + 1);
                $location = $scheme . '://' . $authority . $directory . $location;
            }
        }

        $parts = self::parseUrl($location);
        if (! is_array($parts)) {
            return null;
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = strtolower((string) ($parts['host'] ?? ''));
        if (! in_array($scheme, ['http', 'https'], true) || $host === '') {
            return null;
        }
        if (isset($parts['user']) || isset($parts['pass'])) {
            return null;
        }
        if (strlen($location) > self::MAX_LOCATION_LENGTH) {
            return null;
        }

        return $location;
    }

    private static function sameHostNormalized(string $baseUrl, string $targetUrl): bool
    {
        $base = self::parseUrl($baseUrl);
        $target = self::parseUrl($targetUrl);
        if (! is_array($base) || ! is_array($target)) {
            return false;
        }
        $baseHost = self::normalizeHost((string) ($base['host'] ?? ''));
        $targetHost = self::normalizeHost((string) ($target['host'] ?? ''));

        return $baseHost !== '' && $baseHost === $targetHost;
    }

    private static function normalizeHost(string $host): string
    {
        $host = strtolower(trim($host));
        if (str_starts_with($host, 'www.')) {
            return substr($host, 4);
        }

        return $host;
    }

    private static function urlScheme(string $url): string
    {
        $parts = self::parseUrl($url);

        return is_array($parts) ? strtolower((string) ($parts['scheme'] ?? '')) : '';
    }

    private static function isHttpUrl(string $url): bool
    {
        $url = trim($url);
        if ($url === '' || strlen($url) > self::MAX_URL_LENGTH || preg_match('/[\x00-\x1F\x7F]/', $url) === 1) {
            return false;
        }
        $parts = self::parseUrl($url);
        if (! is_array($parts)) {
            return false;
        }
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = strtolower((string) ($parts['host'] ?? ''));

        return in_array($scheme, ['http', 'https'], true)
            && $host !== ''
            && ! isset($parts['user'])
            && ! isset($parts['pass']);
    }

    /** @return array<string, mixed>|false */
    private static function parseUrl(string $url): array|false
    {
        // A hostile Location or URL must never reach a PHP warning log.
        return @parse_url($url);
    }

    private static function sanitizeUrl(string $url): string
    {
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', '', $url);
        $clean = trim($clean ?? '');

        return substr($clean, 0, self::MAX_URL_LENGTH);
    }

    private static function sanitizeLocation(string $location): string
    {
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', '', $location);
        $clean = trim($clean ?? '');

        return substr($clean, 0, self::MAX_LOCATION_LENGTH);
    }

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

    /** @param list<string> $suffixes
     *  @param list<string> $uncheckedSuffixes
     *  @param array<string, string> $uncheckedReasons
     *  @return array<string, mixed>
     */
    private static function probeRecord(
        string $key,
        string $status,
        int $httpCode,
        string $reason,
        int $lastExposedAt = 0,
        array $suffixes = [],
        array $uncheckedSuffixes = [],
        array $uncheckedReasons = [],
        int $userCount = 0,
        bool $userPartial = false,
    ): array {
        $record = [
            'key' => $key,
            'status' => $status,
            'http_code' => $httpCode,
            'reason' => $reason,
            'last_exposed_at' => $lastExposedAt,
        ];
        if ($key === self::PROBE_WP_CONFIG_BACKUP) {
            $record['suffixes'] = $suffixes;
            $record['unchecked_suffixes'] = $uncheckedSuffixes;
            $record['unchecked_reasons'] = $uncheckedReasons;
        }
        if ($key === self::PROBE_REST_USER_LISTING) {
            $record['user_count'] = $userCount;
            $record['user_count_partial'] = $userPartial;
        }

        return $record;
    }

    /** @param list<string> $suffixes @return list<string> */
    private static function orderSuffixes(array $suffixes): array
    {
        $ordered = [];
        foreach (self::WP_CONFIG_SUFFIXES as $suffix) {
            if (in_array($suffix, $suffixes, true)) {
                $ordered[] = $suffix;
            }
        }

        return $ordered;
    }

    /** The lock value when it is live, or null when absent, empty or stale. */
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
            $age = (int) ($this->clock)() - self::lockAcquiredAt($held);
        } catch (Throwable) {
            $age = 0;
        }
        if ($age > self::LOCK_STALE_SECONDS) {
            try {
                ($this->lockRelease)(self::LOCK_OPTION, $held);
            } catch (Throwable) {
            }

            return null;
        }

        return $held;
    }

    private static function lockAcquiredAt(string $token): int
    {
        $dash = strrpos($token, '-');
        if ($dash === false || preg_match('/^\d+$/', substr($token, $dash + 1)) !== 1) {
            return 0;
        }

        return (int) substr($token, $dash + 1);
    }

    private function newToken(): ?string
    {
        try {
            $now = (int) ($this->clock)();
            $token = bin2hex(random_bytes(16));
        } catch (Throwable) {
            return null;
        }
        if ($now < 1) {
            $now = 0;
        }

        return $token === '' ? null : $token . '-' . (string) $now;
    }

    private function acquireLock(string $token): bool
    {
        try {
            return (bool) ($this->lockAcquire)(self::LOCK_OPTION, $token);
        } catch (Throwable) {
            return false;
        }
    }

    private function releaseLock(string $token): void
    {
        try {
            ($this->lockRelease)(self::LOCK_OPTION, $token);
        } catch (Throwable) {
        }
    }

    /**
     * Validate a stored value into the documented shape, or null when any
     * field is missing, extra, out of bounds or contradicts another field.
     *
     * @return array{schema: int, checked_at: int, requests: list<array<string, mixed>>, probes: list<array<string, mixed>>}|null
     */
    private static function validate(mixed $stored): ?array
    {
        if (! is_array($stored) || array_is_list($stored) || array_keys($stored) !== self::SNAPSHOT_KEYS) {
            return null;
        }
        if ($stored['schema'] !== self::SCHEMA_VERSION) {
            return null;
        }
        if (! is_int($stored['checked_at']) || $stored['checked_at'] < 1) {
            return null;
        }

        $requests = $stored['requests'];
        if (! is_array($requests) || ! array_is_list($requests) || count($requests) !== count(self::REQUEST_KEYS)) {
            return null;
        }
        $byRequestKey = [];
        foreach ($requests as $state) {
            if (! is_array($state) || array_is_list($state) || array_keys($state) !== self::REQUEST_STATE_KEYS) {
                return null;
            }
            $key = $state['key'];
            if (! is_string($key) || ! in_array($key, self::REQUEST_KEYS, true) || isset($byRequestKey[$key])) {
                return null;
            }
            if (! is_bool($state['unanswered'])) {
                return null;
            }
            $answeredAt = $state['last_answered_at'];
            $exposedAt = $state['last_exposed_at'];
            $attemptAt = $state['last_attempt_at'];
            if (! is_int($answeredAt) || $answeredAt < 0 || ! is_int($exposedAt) || $exposedAt < 0 || ! is_int($attemptAt) || $attemptAt < 0) {
                return null;
            }
            if ($exposedAt !== 0 && $exposedAt !== $answeredAt) {
                return null;
            }
            if ($attemptAt < $answeredAt || (! $state['unanswered'] && $attemptAt !== $answeredAt)) {
                return null;
            }
            $byRequestKey[$key] = $state;
        }
        $orderedRequests = [];
        foreach (self::REQUEST_KEYS as $key) {
            if (! isset($byRequestKey[$key])) {
                return null;
            }
            $orderedRequests[] = $byRequestKey[$key];
        }

        $probes = $stored['probes'];
        if (! is_array($probes) || ! array_is_list($probes) || count($probes) !== count(self::PROBE_KEYS)) {
            return null;
        }

        $byKey = [];
        foreach ($probes as $probe) {
            $clean = self::validateProbe($probe);
            if ($clean === null || isset($byKey[$clean['key']])) {
                return null;
            }
            $byKey[$clean['key']] = $clean;
        }

        $ordered = [];
        foreach (self::PROBE_KEYS as $key) {
            if (! isset($byKey[$key])) {
                return null;
            }
            $ordered[] = $byKey[$key];
        }

        return [
            'schema' => self::SCHEMA_VERSION,
            'checked_at' => $stored['checked_at'],
            'requests' => $orderedRequests,
            'probes' => $ordered,
        ];
    }

    /** @return array<string, mixed>|null */
    private static function validateProbe(mixed $probe): ?array
    {
        if (! is_array($probe) || array_is_list($probe)) {
            return null;
        }

        $key = $probe['key'] ?? null;
        if (! is_string($key) || ! in_array($key, self::PROBE_KEYS, true)) {
            return null;
        }

        $expectedKeys = self::PROBE_BASE_KEYS;
        if ($key === self::PROBE_WP_CONFIG_BACKUP) {
            $expectedKeys[] = 'suffixes';
            $expectedKeys[] = 'unchecked_suffixes';
            $expectedKeys[] = 'unchecked_reasons';
        }
        if ($key === self::PROBE_REST_USER_LISTING) {
            $expectedKeys[] = 'user_count';
            $expectedKeys[] = 'user_count_partial';
        }
        if (array_keys($probe) !== $expectedKeys) {
            return null;
        }

        $status = $probe['status'];
        if (! is_string($status) || ! in_array($status, self::STATUSES, true)) {
            return null;
        }
        $httpCode = $probe['http_code'];
        if (! is_int($httpCode) || $httpCode < 0 || $httpCode > 599) {
            return null;
        }
        $reason = $probe['reason'];
        if (! is_string($reason) || strlen($reason) > self::MAX_REASON_LENGTH) {
            return null;
        }
        if ($status === self::STATUS_UNVERIFIED) {
            if (! in_array($reason, self::UNVERIFIED_REASONS, true)) {
                return null;
            }
        } elseif ($reason !== '') {
            return null;
        }

        $lastExposedAt = $probe['last_exposed_at'];
        if (! is_int($lastExposedAt) || $lastExposedAt < 0) {
            return null;
        }

        $clean = [
            'key' => $key,
            'status' => $status,
            'http_code' => $httpCode,
            'reason' => $reason,
            'last_exposed_at' => $lastExposedAt,
        ];

        if ($key === self::PROBE_WP_CONFIG_BACKUP) {
            $suffixes = $probe['suffixes'];
            if (! is_array($suffixes) || ! array_is_list($suffixes)) {
                return null;
            }
            $seen = [];
            $cleanSuffixes = [];
            foreach ($suffixes as $suffix) {
                if (! is_string($suffix) || ! in_array($suffix, self::WP_CONFIG_SUFFIXES, true) || isset($seen[$suffix])) {
                    return null;
                }
                $seen[$suffix] = true;
                $cleanSuffixes[] = $suffix;
            }
            if ($status === self::STATUS_EXPOSED && $cleanSuffixes === []) {
                return null;
            }
            if ($status !== self::STATUS_EXPOSED && $cleanSuffixes !== []) {
                return null;
            }

            $unchecked = $probe['unchecked_suffixes'];
            if (! is_array($unchecked) || ! array_is_list($unchecked)) {
                return null;
            }
            $seenUnchecked = [];
            $cleanUnchecked = [];
            foreach ($unchecked as $suffix) {
                if (! is_string($suffix) || ! in_array($suffix, self::WP_CONFIG_SUFFIXES, true) || isset($seenUnchecked[$suffix]) || isset($seen[$suffix])) {
                    return null;
                }
                $seenUnchecked[$suffix] = true;
                $cleanUnchecked[] = $suffix;
            }
            if ($status === self::STATUS_NOT_EXPOSED && $cleanUnchecked !== []) {
                return null;
            }
            if ($status === self::STATUS_UNVERIFIED && $cleanUnchecked === []) {
                return null;
            }
            $uncheckedReasons = $probe['unchecked_reasons'];
            if (! is_array($uncheckedReasons) || (array_is_list($uncheckedReasons) && $uncheckedReasons !== [])) {
                return null;
            }
            if (count($uncheckedReasons) !== count($cleanUnchecked)) {
                return null;
            }
            $cleanUncheckedReasons = [];
            foreach ($cleanUnchecked as $suffix) {
                $uncheckedReason = $uncheckedReasons[$suffix] ?? null;
                if (! is_string($uncheckedReason) || ! in_array($uncheckedReason, self::UNVERIFIED_REASONS, true)) {
                    return null;
                }
                $cleanUncheckedReasons[$suffix] = $uncheckedReason;
            }
            $clean['suffixes'] = $cleanSuffixes;
            $clean['unchecked_suffixes'] = $cleanUnchecked;
            $clean['unchecked_reasons'] = $cleanUncheckedReasons;
        }

        if ($key === self::PROBE_REST_USER_LISTING) {
            $count = $probe['user_count'];
            if (! is_int($count) || $count < 0) {
                return null;
            }
            if ($status === self::STATUS_EXPOSED && $count < 1) {
                return null;
            }
            if ($status !== self::STATUS_EXPOSED && $count !== 0) {
                return null;
            }
            $partial = $probe['user_count_partial'];
            if (! is_bool($partial)) {
                return null;
            }
            if ($status !== self::STATUS_EXPOSED && $partial) {
                return null;
            }
            $clean['user_count'] = $count;
            $clean['user_count_partial'] = $partial;
        }

        return $clean;
    }
}
