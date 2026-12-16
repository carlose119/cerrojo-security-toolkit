<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use Closure;

final class LoginProtectionPolicy
{
    public const CONFIG_OPTION = 'bastion_security_wp_login_protection';
    public const METRICS_OPTION = 'bastion_security_wp_login_protection_metrics';
    public const ERROR_CODE = 'bastion_login_throttled';
    public const ERROR_MESSAGE = 'Authentication is temporarily unavailable. Please wait and try again.';

    private const WINDOW = 900;
    private const MAX_COOLDOWN = 900;
    private const TRANSIENT_EXPIRATION = self::WINDOW + self::MAX_COOLDOWN;
    private const MAX_INT = 2147483647;
    private const IDENTITY_THRESHOLDS = [5 => 60, 8 => 300, 12 => 900];
    private const IP_THRESHOLDS = [50 => 60, 100 => 300, 200 => 900];
    private const MAX_TRUSTED_PROXIES = 32;
    private const MAX_FORWARDED_ENTRIES = 20;

    private Closure $clock;
    private Closure $readConfig;
    private Closure $writeConfig;
    private Closure $readMetrics;
    private Closure $writeMetrics;
    private Closure $readTransient;
    private Closure $writeTransient;
    private Closure $deleteTransient;
    private Closure $directAddress;
    private Closure $secret;
    private Closure $errorFactory;
    private Closure $sanitizeIdentity;
    private Closure $isUser;
    private Closure $proxyHeaders;

    public function __construct(
        ?callable $clock = null,
        ?callable $readConfig = null,
        ?callable $writeConfig = null,
        ?callable $readMetrics = null,
        ?callable $writeMetrics = null,
        ?callable $readTransient = null,
        ?callable $writeTransient = null,
        ?callable $deleteTransient = null,
        ?callable $directAddress = null,
        ?callable $secret = null,
        ?callable $errorFactory = null,
        ?callable $sanitizeIdentity = null,
        ?callable $isUser = null,
        ?callable $proxyHeaders = null,
    ) {
        $this->clock = Closure::fromCallable($clock ?? static fn (): int => time());
        $this->readConfig = Closure::fromCallable($readConfig ?? static fn (): mixed => \get_option(self::CONFIG_OPTION, []));
        $this->writeConfig = Closure::fromCallable($writeConfig ?? static fn (array $value): bool => \update_option(self::CONFIG_OPTION, $value));
        $this->readMetrics = Closure::fromCallable($readMetrics ?? static fn (): mixed => \get_option(self::METRICS_OPTION, []));
        $this->writeMetrics = Closure::fromCallable($writeMetrics ?? static fn (array $value): bool => \update_option(self::METRICS_OPTION, $value));
        $this->readTransient = Closure::fromCallable($readTransient ?? static fn (string $key): mixed => \get_transient($key));
        $this->writeTransient = Closure::fromCallable($writeTransient ?? static fn (string $key, array $value, int $expiration): bool => \set_transient($key, $value, $expiration));
        $this->deleteTransient = Closure::fromCallable($deleteTransient ?? static fn (string $key): bool => \delete_transient($key));
        $this->directAddress = Closure::fromCallable($directAddress ?? static fn (): mixed => is_string($_SERVER['REMOTE_ADDR'] ?? null)
            ? \sanitize_text_field(\wp_unslash($_SERVER['REMOTE_ADDR']))
            : null);
        $this->secret = Closure::fromCallable($secret ?? static fn (): string => \wp_salt('auth'));
        $this->errorFactory = Closure::fromCallable($errorFactory ?? static fn (string $code, string $message): object => new \WP_Error($code, $message));
        $this->sanitizeIdentity = Closure::fromCallable($sanitizeIdentity ?? static fn (string $identity): string => \sanitize_user($identity));
        $this->isUser = Closure::fromCallable($isUser ?? static fn (mixed $value): bool => $value instanceof \WP_User);
        $this->proxyHeaders = Closure::fromCallable($proxyHeaders ?? static fn (): array => [
            'cf_connecting_ip' => is_string($_SERVER['HTTP_CF_CONNECTING_IP'] ?? null)
                ? \sanitize_text_field(\wp_unslash($_SERVER['HTTP_CF_CONNECTING_IP']))
                : null,
            'x_forwarded_for' => is_string($_SERVER['HTTP_X_FORWARDED_FOR'] ?? null)
                ? \sanitize_text_field(\wp_unslash($_SERVER['HTTP_X_FORWARDED_FOR']))
                : null,
        ]);
    }

    /** @return array{enabled: bool, generation: int} */
    public function state(): array
    {
        $value = ($this->readConfig)();

        if (! is_array($value)) {
            return ['enabled' => false, 'generation' => 1];
        }

        $enabled = $value['enabled'] ?? null;
        $generation = $value['generation'] ?? null;
        if (! is_bool($enabled) || ! is_int($generation) || $generation < 1 || $generation > self::MAX_INT) {
            return ['enabled' => false, 'generation' => 1];
        }

        return ['enabled' => $enabled, 'generation' => $generation];
    }

    public function isEnabled(): bool
    {
        return $this->state()['enabled'];
    }

    /** @return array{failed_attempts: int, throttled_attempts: int, last_failed_at: int, last_throttled_at: int} */
    public function metrics(): array
    {
        $value = ($this->readMetrics)();
        $value = is_array($value) ? $value : [];

        return [
            'failed_attempts' => $this->boundedInt($value['failed_attempts'] ?? null),
            'throttled_attempts' => $this->boundedInt($value['throttled_attempts'] ?? null),
            'last_failed_at' => $this->boundedInt($value['last_failed_at'] ?? null),
            'last_throttled_at' => $this->boundedInt($value['last_throttled_at'] ?? null),
        ];
    }

    public function peerAvailable(): bool
    {
        return $this->clientAddress() !== null;
    }

    /**
     * Client identity resolution mode for the current request.
     *
     * @return 'direct'|'proxied'|'degraded'
     */
    public function identityMode(): string
    {
        $peer = $this->canonicalAddress();
        if ($peer === null || ! $this->isTrustedAddress($peer)) {
            return 'direct';
        }

        return $this->proxiedClientAddress() === null ? 'degraded' : 'proxied';
    }

    /** @return list<string> */
    public function trustedProxies(): array
    {
        $entries = [];
        foreach ($this->trustedRanges() as $range) {
            $entries[] = $this->formatRange($range['packed'], $range['prefix']);
        }

        return $entries;
    }

    /**
     * Validates and stores the trusted proxy list, one entry per line.
     *
     * @return 'saved'|'invalid_proxies'|'write_failed'
     */
    public function setTrustedProxies(string $lines): string
    {
        $entries = [];
        foreach (preg_split('/\r\n|\r|\n/', $lines) ?: [] as $line) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }
            $entries[] = $trimmed;
        }
        if (count($entries) > self::MAX_TRUSTED_PROXIES) {
            return 'invalid_proxies';
        }

        $normalized = [];
        foreach ($entries as $entry) {
            $range = $this->parseRange($entry);
            if ($range === null) {
                return 'invalid_proxies';
            }
            $normalized[] = $this->formatRange($range['packed'], $range['prefix']);
        }

        $next = $this->rawConfig();
        $next['trusted_proxies'] = array_values(array_unique($normalized));

        return ($this->writeConfig)($next) ? 'saved' : 'write_failed';
    }

    public function setEnabled(bool $enabled): string
    {
        $state = $this->state();

        if ($state['enabled'] === $enabled) {
            return 'unchanged';
        }

        $next = $this->rawConfig();
        $next['enabled'] = $enabled;
        $next['generation'] = $enabled ? $state['generation'] : $this->nextGeneration($state['generation']);

        if (! ($this->writeConfig)($next)) {
            return 'write_failed';
        }

        return $enabled ? 'enabled' : 'disabled';
    }

    public function resetBlocks(): string
    {
        $state = $this->state();
        $next = $this->rawConfig();
        $next['enabled'] = $state['enabled'];
        $next['generation'] = $this->nextGeneration($state['generation']);

        return ($this->writeConfig)($next) ? 'reset' : 'write_failed';
    }

    public function filterAuthentication(mixed $user, string $username, string $password): mixed
    {
        if (! $this->isEnabled()) {
            return $user;
        }

        $now = ($this->clock)();
        $identityKey = $this->identityKey($username);
        $ipKey = $this->ipKey();

        if (($identityKey !== null && $this->isBlocked($identityKey, $now))
            || ($ipKey !== null && $this->isBlocked($ipKey, $now))) {
            $this->incrementMetric('throttled_attempts', 'last_throttled_at', $now);

            return ($this->errorFactory)(self::ERROR_CODE, self::ERROR_MESSAGE);
        }

        if (($this->isUser)($user) && $identityKey !== null) {
            ($this->deleteTransient)($identityKey);
        }

        return $user;
    }

    public function recordFailure(string $username, mixed $error = null): void
    {
        if (! $this->isEnabled() || $this->errorCode($error) === self::ERROR_CODE) {
            return;
        }

        $now = ($this->clock)();
        $identityKey = $this->identityKey($username);
        $ipKey = $this->ipKey();

        if ($identityKey !== null) {
            $this->appendFailure($identityKey, self::IDENTITY_THRESHOLDS, 12, $now);
        }
        if ($ipKey !== null) {
            $this->appendFailure($ipKey, self::IP_THRESHOLDS, 200, $now);
        }

        $this->incrementMetric('failed_attempts', 'last_failed_at', $now);
    }

    public function recordSuccess(string $username, mixed $user = null): void
    {
        if (! $this->isEnabled()) {
            return;
        }

        $key = $this->identityKey($username);
        if ($key !== null) {
            ($this->deleteTransient)($key);
        }
    }

    private function appendFailure(string $key, array $thresholds, int $cap, int $now): void
    {
        $bucket = $this->bucket($key, $now);
        $timestamps = $bucket['timestamps'];
        $timestamps[] = $now;
        if (count($timestamps) > $cap) {
            $timestamps = array_slice($timestamps, -$cap);
        }

        $count = count($timestamps);
        $cooldown = 0;
        foreach ($thresholds as $threshold => $seconds) {
            if ($count >= $threshold) {
                $cooldown = $seconds;
            }
        }

        ($this->writeTransient)($key, [
            'timestamps' => $timestamps,
            'blocked_until' => $cooldown > 0 ? $now + $cooldown : 0,
        ], self::TRANSIENT_EXPIRATION);
    }

    private function isBlocked(string $key, int $now): bool
    {
        return $this->bucket($key, $now)['blocked_until'] > $now;
    }

    /** @return array{timestamps: list<int>, blocked_until: int} */
    private function bucket(string $key, int $now): array
    {
        $value = ($this->readTransient)($key);
        $cap = str_starts_with($key, 'bastion_lpu_') ? 12 : 200;
        if (! is_array($value) || array_keys($value) !== ['timestamps', 'blocked_until']
            || ! is_array($value['timestamps']) || ! array_is_list($value['timestamps'])
            || count($value['timestamps']) > $cap || ! is_int($value['blocked_until'])) {
            return ['timestamps' => [], 'blocked_until' => 0];
        }

        $timestamps = [];
        $previous = null;
        foreach ($value['timestamps'] as $timestamp) {
            if (! is_int($timestamp) || $timestamp > $now || ($previous !== null && $timestamp < $previous)) {
                return ['timestamps' => [], 'blocked_until' => 0];
            }
            $previous = $timestamp;
            if ($timestamp >= $now - self::WINDOW) {
                $timestamps[] = $timestamp;
            }
        }

        $blockedUntil = $value['blocked_until'];
        if ($blockedUntil < 0 || $blockedUntil > $now + self::MAX_COOLDOWN) {
            return ['timestamps' => [], 'blocked_until' => 0];
        }

        return [
            'timestamps' => $timestamps,
            'blocked_until' => $blockedUntil > $now ? $blockedUntil : 0,
        ];
    }

    private function identityKey(string $username): ?string
    {
        $identity = strtolower(trim((string) ($this->sanitizeIdentity)($username)));

        return $identity === '' ? null : $this->key('bastion_lpu_', $identity);
    }

    private function ipKey(): ?string
    {
        $address = $this->clientAddress();

        return $address === null ? null : $this->key('bastion_lpi_', $address);
    }

    private function key(string $prefix, string $value): string
    {
        return $prefix . $this->state()['generation'] . '_' . hash_hmac('sha256', $value, (string) ($this->secret)());
    }

    private function canonicalAddress(): ?string
    {
        return $this->canonicalIp(($this->directAddress)());
    }

    private function canonicalIp(mixed $candidate): ?string
    {
        if (! is_string($candidate) || filter_var($candidate, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $packed = @inet_pton($candidate);
        if ($packed === false) {
            return null;
        }

        if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            $packed = substr($packed, 12);
        }

        $canonical = @inet_ntop($packed);

        return is_string($canonical) ? $canonical : null;
    }

    /**
     * The address the IP bucket is derived from, or null when no IP bucket applies.
     * Forwarded headers are consulted only when the direct peer is a configured trusted proxy.
     */
    private function clientAddress(): ?string
    {
        $peer = $this->canonicalAddress();
        if ($peer === null) {
            return null;
        }

        if (! $this->isTrustedAddress($peer)) {
            return $peer;
        }

        return $this->proxiedClientAddress();
    }

    private function proxiedClientAddress(): ?string
    {
        $headers = ($this->proxyHeaders)();
        if (! is_array($headers)) {
            return null;
        }

        $connecting = $headers['cf_connecting_ip'] ?? null;
        if (is_string($connecting)) {
            $canonical = $this->canonicalIp(trim($connecting));
            if ($canonical !== null) {
                return $canonical;
            }
        }

        $forwarded = $headers['x_forwarded_for'] ?? null;
        if (! is_string($forwarded)) {
            return null;
        }

        $remaining = $forwarded;
        for ($inspected = 0; $inspected < self::MAX_FORWARDED_ENTRIES; $inspected++) {
            $comma = strrpos($remaining, ',');
            $entry = $comma === false ? $remaining : substr($remaining, $comma + 1);
            $candidate = $this->canonicalIp(trim($entry));
            if ($candidate !== null && ! $this->isTrustedAddress($candidate)) {
                return $candidate;
            }
            if ($comma === false) {
                break;
            }
            $remaining = substr($remaining, 0, $comma);
        }

        return null;
    }

    /** @return array<string, mixed> */
    private function rawConfig(): array
    {
        $value = ($this->readConfig)();

        return is_array($value) ? $value : [];
    }

    /** @return list<array{packed: string, prefix: int}> */
    private function trustedRanges(): array
    {
        $value = $this->rawConfig()['trusted_proxies'] ?? null;
        if (! is_array($value) || ! array_is_list($value) || count($value) > self::MAX_TRUSTED_PROXIES) {
            return [];
        }

        $ranges = [];
        foreach ($value as $entry) {
            if (! is_string($entry)) {
                return [];
            }
            $range = $this->parseRange($entry);
            if ($range === null) {
                return [];
            }
            $ranges[] = $range;
        }

        return $ranges;
    }

    private function isTrustedAddress(string $canonical): bool
    {
        $packed = @inet_pton($canonical);
        if ($packed === false) {
            return false;
        }

        foreach ($this->trustedRanges() as $range) {
            if ($this->rangeContains($range['packed'], $range['prefix'], $packed)) {
                return true;
            }
        }

        return false;
    }

    private function rangeContains(string $network, int $prefix, string $address): bool
    {
        if (strlen($network) !== strlen($address)) {
            return false;
        }

        $bytes = intdiv($prefix, 8);
        $bits = $prefix % 8;
        if ($bytes > 0 && substr($network, 0, $bytes) !== substr($address, 0, $bytes)) {
            return false;
        }
        if ($bits === 0) {
            return true;
        }

        $mask = (0xff << (8 - $bits)) & 0xff;

        return (ord($network[$bytes]) & $mask) === (ord($address[$bytes]) & $mask);
    }

    /** @return array{packed: string, prefix: int}|null */
    private function parseRange(string $entry): ?array
    {
        $entry = trim($entry);
        if ($entry === '') {
            return null;
        }

        $parts = explode('/', $entry);
        if (count($parts) > 2) {
            return null;
        }

        $address = $this->canonicalIp(trim($parts[0]));
        if ($address === null) {
            return null;
        }
        $packed = @inet_pton($address);
        if ($packed === false) {
            return null;
        }

        $maxBits = strlen($packed) * 8;
        if (count($parts) === 1) {
            return ['packed' => $packed, 'prefix' => $maxBits];
        }

        $prefixText = trim($parts[1]);
        if (preg_match('/^(?:0|[1-9][0-9]{0,2})$/', $prefixText) !== 1) {
            return null;
        }
        $prefix = (int) $prefixText;
        if ($prefix < 0 || $prefix > $maxBits) {
            return null;
        }

        return ['packed' => $packed, 'prefix' => $prefix];
    }

    private function formatRange(string $packed, int $prefix): string
    {
        $address = @inet_ntop($packed);
        $address = is_string($address) ? $address : '';

        return $prefix === strlen($packed) * 8 ? $address : $address . '/' . $prefix;
    }

    private function errorCode(mixed $error): ?string
    {
        if (is_object($error) && method_exists($error, 'get_error_code')) {
            $code = $error->get_error_code();
            return is_string($code) ? $code : null;
        }
        if (is_object($error) && isset($error->code) && is_string($error->code)) {
            return $error->code;
        }

        return null;
    }

    private function incrementMetric(string $counter, string $timestamp, int $now): void
    {
        $metrics = $this->metrics();
        $metrics[$counter] = min(self::MAX_INT, $metrics[$counter] + 1);
        $metrics[$timestamp] = max(0, min(self::MAX_INT, $now));
        ($this->writeMetrics)($metrics);
    }

    private function boundedInt(mixed $value): int
    {
        return is_int($value) ? max(0, min(self::MAX_INT, $value)) : 0;
    }

    private function nextGeneration(int $generation): int
    {
        return $generation >= self::MAX_INT ? 1 : $generation + 1;
    }
}
