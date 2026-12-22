<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use Closure;
use Throwable;

/**
 * Shared outbound delivery for administrator-configured webhook channels.
 *
 * One call validates one normalized channel, composes the per-type request
 * body, and makes at most one HTTPS POST through the injected seam. A 2xx
 * status means the endpoint accepted the request, not that a person read it.
 * Errors are sanitized before they leave this class: they are bounded and
 * never carry the channel target or its credential. Nothing here throws.
 *
 * The attempts of one run share a MAX_TOTAL_SECONDS wall-time budget: the
 * request timeout is clipped to the time left and a channel with less than a
 * second left makes no request at all.
 */
final class WebhookSender
{
    public const ACCEPTED = 'accepted';
    public const FAILED = 'failed';

    public const SOURCE = 'cerrojo-security-toolkit';
    public const MAX_MESSAGE_LENGTH = 1800;
    public const MAX_ERROR_LENGTH = 200;
    public const MAX_URL_LENGTH = 500;
    public const MAX_CREDENTIAL_LENGTH = 128;
    public const TIMEOUT = 10;
    /** One delivery run shares this total wall-time budget across its channels. */
    public const MAX_TOTAL_SECONDS = 15;
    /** Internal code of a channel that was not attempted because the run budget was spent. */
    public const BUDGET_EXHAUSTED = 'budget_exhausted';

    private const TELEGRAM_CHAT_PATTERN = '/^(-?\d{1,20}|@[A-Za-z0-9_]{1,64})$/D';
    private const TELEGRAM_TOKEN_PATTERN = '/^\d{1,15}:[A-Za-z0-9_-]{20,100}$/D';

    /** @var Closure(string, array<string, mixed>): mixed */
    private Closure $httpPost;

    /** @var Closure(): string */
    private Closure $siteUrl;

    /** @var Closure(): int */
    private Closure $timestamp;

    /** @var Closure(): string */
    private Closure $pluginVersion;

    /** @var Closure(): float */
    private Closure $clock;

    /** Start of the current delivery run, set at the first request attempted. */
    private ?float $budgetStartedAt = null;

    public function __construct(
        ?callable $httpPost = null,
        ?callable $siteUrl = null,
        ?callable $timestamp = null,
        ?callable $pluginVersion = null,
        ?callable $clock = null,
    ) {
        $this->httpPost = Closure::fromCallable($httpPost ?? static fn (string $url, array $args): mixed => \wp_remote_post($url, $args));
        $this->siteUrl = Closure::fromCallable($siteUrl ?? static fn (): string => (string) \home_url('/'));
        $this->timestamp = Closure::fromCallable($timestamp ?? static fn (): int => \time());
        $this->pluginVersion = Closure::fromCallable($pluginVersion ?? static fn (): string => self::readPluginVersion());
        $this->clock = Closure::fromCallable($clock ?? static fn (): float => \microtime(true));
    }

    /**
     * Start a fresh total-time budget for the next delivery run over the
     * channels of one event. Without it a long-lived sender keeps the window
     * opened by its first request.
     */
    public function resetBudget(): void
    {
        $this->budgetStartedAt = null;
    }

    /**
     * Validate one normalized channel. Kept in the sender so the policy's
     * save/read checks and the sender's own defense-in-depth check share one
     * rule instead of drifting apart.
     */
    public static function isValidChannel(mixed $channel): bool
    {
        if (! is_array($channel) || array_keys($channel) !== ['type', 'target', 'credential']) {
            return false;
        }

        $type = $channel['type'];
        $target = $channel['target'];
        $credential = $channel['credential'];
        if (! is_string($type) || ! is_string($target) || ! is_string($credential)) {
            return false;
        }
        if (trim($target) !== $target || trim($credential) !== $credential) {
            return false;
        }
        if ($target === '' || strlen($target) > self::MAX_URL_LENGTH || strlen($credential) > self::MAX_CREDENTIAL_LENGTH) {
            return false;
        }

        return match ($type) {
            'slack' => $credential === '' && self::isHttpsUrl($target, ['hooks.slack.com'], null),
            'discord' => $credential === '' && self::isHttpsUrl($target, ['discord.com', 'discordapp.com'], '/api/webhooks/'),
            'json' => $credential === '' && self::isHttpsUrl($target, null, null),
            'telegram' => preg_match(self::TELEGRAM_CHAT_PATTERN, $target) === 1
                && preg_match(self::TELEGRAM_TOKEN_PATTERN, $credential) === 1,
            default => false,
        };
    }

    /**
     * Make one delivery attempt for one channel.
     *
     * Every attempt of one run shares a MAX_TOTAL_SECONDS budget measured from
     * the first request: the request timeout is clipped to the remaining
     * budget (never above TIMEOUT), and a channel with less than one second
     * left makes no request and fails with the internal code budget_exhausted.
     *
     * @param array{type: string, target: string, credential: string} $channel
     * @return array{outcome: string, error: string, code?: string}
     */
    public function send(array $channel, string $event, string $message): array
    {
        $target = is_string($channel['target'] ?? null) ? $channel['target'] : '';
        $credential = is_string($channel['credential'] ?? null) ? $channel['credential'] : '';

        try {
            if (! self::isValidChannel($channel)) {
                return $this->failure(__('The webhook channel configuration is invalid.', 'cerrojo-security-toolkit'), $credential, $target);
            }

            $text = self::boundMessage($message);
            $request = $this->buildRequest($channel, $event, $text);
            if ($request === null) {
                return $this->failure(__('The webhook channel could not build a request.', 'cerrojo-security-toolkit'), $credential, $target);
            }

            $remaining = $this->remainingSeconds();
            if ($remaining < 1.0) {
                return [
                    'outcome' => self::FAILED,
                    'error' => self::sanitizeError(
                        __('Webhook delivery time budget exhausted before this channel was attempted.', 'cerrojo-security-toolkit'),
                        $credential,
                        $target,
                    ),
                    'code' => self::BUDGET_EXHAUSTED,
                ];
            }

            $request['args']['timeout'] = min(self::TIMEOUT, (int) max(1, (int) floor($remaining)));
            $response = ($this->httpPost)($request['url'], $request['args']);

            return $this->interpret($response, $credential, $target);
        } catch (Throwable $error) {
            return $this->failure($error->getMessage(), $credential, $target);
        }
    }

    /**
     * Seconds left in the run budget after opening the window on the first
     * request. A broken clock leaves the full budget so no attempt is refused
     * on a guess.
     */
    private function remainingSeconds(): float
    {
        try {
            $now = (float) ($this->clock)();
        } catch (Throwable) {
            return (float) self::MAX_TOTAL_SECONDS;
        }

        if ($this->budgetStartedAt === null) {
            $this->budgetStartedAt = $now;
        }

        return self::MAX_TOTAL_SECONDS - ($now - $this->budgetStartedAt);
    }

    /**
     * @param array{type: string, target: string, credential: string} $channel
     * @return array{url: string, args: array<string, mixed>}|null
     */
    private function buildRequest(array $channel, string $event, string $text): ?array
    {
        $type = $channel['type'];
        $target = $channel['target'];
        $credential = $channel['credential'];

        if ($type === 'telegram') {
            $url = 'https://api.telegram.org/bot' . $credential . '/sendMessage';
            $body = http_build_query(['chat_id' => $target, 'text' => $text], '', '&', PHP_QUERY_RFC3986);
            $contentType = 'application/x-www-form-urlencoded';
        } else {
            $url = $target;
            $contentType = 'application/json';
            $payload = match ($type) {
                'slack' => ['text' => $text],
                'discord' => ['content' => $text, 'allowed_mentions' => ['parse' => []]],
                default => [
                    'source' => self::SOURCE,
                    'event' => $event,
                    'text' => $text,
                    'site' => $this->safeSiteUrl(),
                    'timestamp' => $this->safeTimestamp(),
                ],
            };
            $encoded = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if (! is_string($encoded)) {
                return null;
            }
            $body = $encoded;
        }

        return [
            'url' => $url,
            'args' => [
                'method' => 'POST',
                'timeout' => self::TIMEOUT,
                'redirection' => 0,
                'sslverify' => true,
                'headers' => [
                    'Content-Type' => $contentType,
                    'User-Agent' => $this->userAgent(),
                ],
                'body' => $body,
            ],
        ];
    }

    /** @return array{outcome: string, error: string} */
    private function interpret(mixed $response, string $credential, string $target): array
    {
        try {
            if (is_object($response) && is_callable([$response, 'get_error_message'])) {
                $message = $response->get_error_message();

                return $this->failure(
                    is_string($message) && $message !== ''
                        ? $message
                        : __('Webhook transport error.', 'cerrojo-security-toolkit'),
                    $credential,
                    $target,
                );
            }
        } catch (Throwable $error) {
            return $this->failure($error->getMessage(), $credential, $target);
        }

        if (! is_array($response)) {
            return $this->failure(__('Webhook transport error.', 'cerrojo-security-toolkit'), $credential, $target);
        }

        $code = $response['response']['code'] ?? null;
        if (is_string($code) && ctype_digit($code)) {
            $code = (int) $code;
        }
        if (! is_int($code)) {
            return $this->failure(__('Webhook transport error.', 'cerrojo-security-toolkit'), $credential, $target);
        }

        if ($code >= 200 && $code <= 299) {
            return ['outcome' => self::ACCEPTED, 'error' => ''];
        }

        return $this->failure(sprintf(__('HTTP %s', 'cerrojo-security-toolkit'), (string) $code), $credential, $target);
    }

    /** @return array{outcome: string, error: string} */
    private function failure(string $raw, string $credential, string $target): array
    {
        return [
            'outcome' => self::FAILED,
            'error' => self::sanitizeError($raw, $credential, $target),
        ];
    }

    private static function sanitizeError(string $raw, string $credential, string $target): string
    {
        $value = preg_replace('/[\r\n\t\x00-\x1F\x7F]+/', ' ', $raw) ?? '';
        foreach ([$credential, $target] as $secret) {
            if ($secret === '') {
                continue;
            }
            $value = str_replace($secret, '[redacted]', $value);
            $encoded = rawurlencode($secret);
            if ($encoded !== '' && $encoded !== $secret) {
                $value = str_replace($encoded, '[redacted]', $value);
            }
        }

        $value = trim($value);
        if ($value === '') {
            $value = __('Webhook request failed.', 'cerrojo-security-toolkit');
        }

        return self::truncate($value, self::MAX_ERROR_LENGTH);
    }

    private static function boundMessage(string $message): string
    {
        return self::truncate(trim($message), self::MAX_MESSAGE_LENGTH);
    }

    private static function truncate(string $value, int $limit): string
    {
        if (function_exists('mb_substr')) {
            return \mb_substr($value, 0, $limit, 'UTF-8');
        }

        return \substr($value, 0, $limit);
    }

    private function safeSiteUrl(): string
    {
        try {
            $site = ($this->siteUrl)();

            return is_string($site) ? $site : '';
        } catch (Throwable) {
            return '';
        }
    }

    private function safeTimestamp(): int
    {
        try {
            $timestamp = ($this->timestamp)();

            return is_int($timestamp) ? $timestamp : \time();
        } catch (Throwable) {
            return \time();
        }
    }

    private function userAgent(): string
    {
        try {
            $version = ($this->pluginVersion)();
        } catch (Throwable) {
            $version = 'unknown';
        }
        $version = is_string($version) ? trim(preg_replace('/[\r\n\x00-\x1F\x7F]+/', ' ', $version) ?? '') : '';
        if ($version === '') {
            $version = 'unknown';
        }

        return 'Cerrojo Security Toolkit/' . substr($version, 0, 64);
    }

    private static function readPluginVersion(): string
    {
        $file = \dirname(__DIR__, 2) . '/cerrojo-security-toolkit.php';
        try {
            if (\function_exists('get_file_data')) {
                $data = \get_file_data($file, ['Version' => 'Version']);
                if (is_string($data['Version'] ?? null) && $data['Version'] !== '') {
                    return $data['Version'];
                }
            }
            $contents = \file_get_contents($file);
            if (is_string($contents) && preg_match('/^\s*\*\s*Version:\s*([^\r\n]+)/mi', $contents, $matches) === 1) {
                return trim($matches[1]);
            }
        } catch (Throwable) {
            // Fall through to the honest unknown version.
        }

        return 'unknown';
    }

    /** @param list<string>|null $allowedHosts @param string|null $pathPrefix */
    private static function isHttpsUrl(string $url, ?array $allowedHosts, ?string $pathPrefix): bool
    {
        if ($url === '' || strlen($url) > self::MAX_URL_LENGTH || preg_match('/[\x00-\x20\x7F]/', $url) === 1) {
            return false;
        }

        $parts = parse_url($url);
        if (! is_array($parts)
            || ! is_string($parts['scheme'] ?? null)
            || strtolower($parts['scheme']) !== 'https'
            || ! is_string($parts['host'] ?? null)
            || $parts['host'] === ''
            || isset($parts['user'])
            || isset($parts['pass'])) {
            return false;
        }

        $host = strtolower($parts['host']);
        if ($allowedHosts !== null && ! in_array($host, $allowedHosts, true)) {
            return false;
        }
        if ($pathPrefix !== null) {
            $path = $parts['path'] ?? '';
            if (! is_string($path) || ! str_starts_with($path, $pathPrefix)) {
                return false;
            }
        }

        return true;
    }
}
