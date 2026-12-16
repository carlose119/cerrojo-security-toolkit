<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use Closure;
use Throwable;

/**
 * Checks what one real response from the site's own home URL carries.
 *
 * One read-only GET, no redirects followed, no caller-supplied URL and no
 * storage. A server that answers through a page cache or a CDN is a valid
 * answer: the report describes what this server received, not what the code
 * intended to send.
 */
final class HeaderResponseVerifier
{
    public const MATCHES = 'matches';
    public const DIFFERENT = 'different';
    public const MISSING = 'missing';
    public const MAX_HEADER_ENTRIES = 64;

    private const TIMEOUT_SECONDS = 10;
    private const MAX_HEADER_VALUE_LENGTH = 512;
    private const MAX_ERROR_LENGTH = 200;
    private const MAX_URL_LENGTH = 2048;

    private Closure $httpGet;
    private Closure $homeUrl;
    private Closure $clock;
    private Closure $version;

    public function __construct(
        ?callable $httpGet = null,
        ?callable $homeUrl = null,
        ?callable $clock = null,
        ?callable $version = null,
    ) {
        $this->httpGet = Closure::fromCallable($httpGet ?? static fn (string $url, array $args): mixed => \wp_remote_get($url, $args));
        $this->homeUrl = Closure::fromCallable($homeUrl ?? static fn (): string => (string) \home_url('/'));
        $this->clock = Closure::fromCallable($clock ?? static fn (): int => \time());
        $this->version = Closure::fromCallable($version ?? self::pluginVersion(...));
    }

    /**
     * @param array<string, string> $expectedHeaders header name => expected value
     * @return array{
     *     reachable: bool,
     *     status: int,
     *     error: string,
     *     url: string,
     *     checked_at: int,
     *     headers: array<string, array{expected: string, observed: string, state: string}>
     * }
     */
    public function verify(array $expectedHeaders): array
    {
        $reachable = false;
        $status = 0;
        $error = '';
        $url = '';
        $observedHeaders = [];

        try {
            $url = $this->sanitizeUrl((string) ($this->homeUrl)());
            $response = ($this->httpGet)($url, [
                'timeout' => self::TIMEOUT_SECONDS,
                'redirection' => 0,
                'sslverify' => true,
                'user-agent' => self::userAgent((string) ($this->version)()),
            ]);

            if (is_object($response) && method_exists($response, 'get_error_message')) {
                $message = $response->get_error_message();
                $error = $this->sanitizeMessage(is_string($message) ? $message : '');
                if ($error === '') {
                    $error = 'The HTTP request failed without a transport message.';
                }
            } elseif (
                is_array($response)
                && is_array($response['response'] ?? null)
                && isset($response['response']['code'])
                && (int) $response['response']['code'] > 0
            ) {
                // A 3xx is reachable on purpose: redirection is not followed, so the
                // reported status is the first answer the site gave this server.
                $reachable = true;
                $status = (int) $response['response']['code'];
                $observedHeaders = $this->normalizeObserved($response['headers'] ?? []);
            } else {
                $error = 'The HTTP request did not return a usable response.';
            }
        } catch (Throwable $exception) {
            $error = $this->sanitizeMessage($exception->getMessage());
            if ($error === '') {
                $error = 'The HTTP request could not be completed.';
            }
        }

        $checkedAt = $this->now();

        return [
            'reachable' => $reachable,
            'status' => $status,
            'error' => $error,
            'url' => $url,
            'checked_at' => $checkedAt,
            'headers' => $this->compare($expectedHeaders, $observedHeaders),
        ];
    }

    private static function userAgent(string $version): string
    {
        $version = trim($version);

        return 'Cerrojo Security Toolkit/' . ($version === '' ? 'unknown' : $version);
    }

    private static function pluginVersion(): string
    {
        $header = \dirname(__DIR__, 2) . '/cerrojo-security-toolkit.php';

        if (! is_readable($header)) {
            return 'unknown';
        }

        $source = file_get_contents($header);
        if (! is_string($source) || preg_match('/^\s*\*\s*Version:\s*(\S+)/m', $source, $matches) !== 1) {
            return 'unknown';
        }

        return $matches[1];
    }

    private function now(): int
    {
        try {
            $now = ($this->clock)();
        } catch (Throwable) {
            return \time();
        }

        return is_int($now) && $now > 0 ? $now : \time();
    }

    /**
     * @param array<array-key, mixed> $expectedHeaders
     * @param array<string, string> $observedHeaders lower-cased name => value
     * @return array<string, array{expected: string, observed: string, state: string}>
     */
    private function compare(array $expectedHeaders, array $observedHeaders): array
    {
        $entries = [];

        foreach (array_slice($expectedHeaders, 0, self::MAX_HEADER_ENTRIES, true) as $name => $expected) {
            if (! is_string($name) || ! is_string($expected) || $name === '') {
                continue;
            }

            $expectedValue = trim($expected);
            $observed = $observedHeaders[strtolower($name)] ?? '';

            if ($observed === '') {
                $state = self::MISSING;
            } elseif ($observed === $expectedValue) {
                $state = self::MATCHES;
            } else {
                $state = self::DIFFERENT;
            }

            $entries[$name] = [
                'expected' => $expectedValue,
                'observed' => $observed,
                'state' => $state,
            ];
        }

        return $entries;
    }

    /** @return array<string, string> lower-cased name => value */
    private function normalizeObserved(mixed $headers): array
    {
        if (is_object($headers) && method_exists($headers, 'getAll')) {
            try {
                $headers = $headers->getAll();
            } catch (Throwable) {
                return [];
            }
        }

        if (! is_array($headers)) {
            return [];
        }

        $normalized = [];

        foreach ($headers as $name => $value) {
            if (! is_string($name) || $name === '') {
                continue;
            }

            if (is_array($value)) {
                $parts = [];
                foreach ($value as $part) {
                    if (is_string($part)) {
                        $parts[] = $part;
                    }
                }
                $value = implode(', ', $parts);
            }

            if (! is_string($value)) {
                continue;
            }

            $normalized[strtolower($name)] = $this->sanitizeHeaderValue($value);
        }

        return $normalized;
    }

    private function sanitizeHeaderValue(string $value): string
    {
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value);
        $clean = trim($clean ?? '');

        return substr($clean, 0, self::MAX_HEADER_VALUE_LENGTH);
    }

    private function sanitizeMessage(string $message): string
    {
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', ' ', strip_tags($message));
        $clean = trim($clean ?? '');

        return substr($clean, 0, self::MAX_ERROR_LENGTH);
    }

    private function sanitizeUrl(string $url): string
    {
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', '', $url);
        $clean = trim($clean ?? '');

        return substr($clean, 0, self::MAX_URL_LENGTH);
    }
}
