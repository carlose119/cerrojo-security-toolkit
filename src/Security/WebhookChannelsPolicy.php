<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use Closure;
use Throwable;

/**
 * Opt-in outbound webhook channels: bounded validation, fail-closed save,
 * non-fatal read, secret-free descriptions, and one shared sender for alerts
 * and the test control.
 *
 * Saving replaces the whole channel list; setEnabled() changes only the
 * enabled flag and keeps the stored channel list untouched. Stored targets
 * and credentials are counted per type for the panel and are never returned
 * as display text.
 */
final class WebhookChannelsPolicy
{
    public const OPTION_NAME = 'bastion_security_wp_webhook_channels';
    public const SCHEMA_VERSION = 1;
    public const MAX_CHANNELS = 8;
    public const TYPES = ['slack', 'discord', 'telegram', 'json'];

    /** @var Closure(): mixed */
    private Closure $readOption;

    /** @var Closure(array<string, mixed>): bool */
    private Closure $writeOption;

    /** @var Closure(): int */
    private Closure $clock;

    /** @var Closure(): string */
    private Closure $siteName;

    private WebhookSender $sender;

    public function __construct(
        ?callable $readOption = null,
        ?callable $writeOption = null,
        ?callable $httpPost = null,
        ?callable $siteUrl = null,
        ?callable $clock = null,
        ?callable $siteName = null,
    ) {
        $this->readOption = Closure::fromCallable($readOption ?? static fn (): mixed => \get_option(self::OPTION_NAME, null));
        $this->writeOption = Closure::fromCallable($writeOption ?? static fn (array $value): bool => (bool) \update_option(self::OPTION_NAME, $value));
        $this->clock = Closure::fromCallable($clock ?? static fn (): int => \time());
        $this->siteName = Closure::fromCallable($siteName ?? static fn (): string => (string) \wp_specialchars_decode((string) \get_bloginfo('name'), ENT_QUOTES));
        $this->sender = new WebhookSender(httpPost: $httpPost, siteUrl: $siteUrl, timestamp: $this->clock);
    }

    /** @return array{schema: int, enabled: bool, channels: list<array{type: string, target: string, credential: string}>} */
    public function state(): array
    {
        try {
            $stored = ($this->readOption)();

            return $this->normalizeStoredConfiguration($stored) ?? $this->defaultState();
        } catch (Throwable) {
            return $this->defaultState();
        }
    }

    public function isEnabled(): bool
    {
        return $this->state()['enabled'];
    }

    /**
     * Save the enabled flag and replace the whole channel list.
     *
     * @return string saved|unchanged|invalid_channels|write_failed
     */
    public function setConfiguration(mixed $enabled, mixed $lines): string
    {
        if (! is_bool($enabled) || ! is_string($lines)) {
            return 'invalid_channels';
        }

        $channels = $this->parseLines($lines);
        if ($channels === null) {
            return 'invalid_channels';
        }

        $current = $this->state();
        $next = [
            'schema' => self::SCHEMA_VERSION,
            'enabled' => $enabled,
            'channels' => $channels,
        ];

        if ($next === $current) {
            return 'unchanged';
        }

        try {
            return ($this->writeOption)($next) ? 'saved' : 'write_failed';
        } catch (Throwable) {
            return 'write_failed';
        }
    }

    /**
     * Change only the enabled flag, keeping the stored channel list untouched
     * without parsing or reserializing channel lines.
     *
     * @return string updated|unchanged|write_failed
     */
    public function setEnabled(bool $enabled): string
    {
        $current = $this->state();
        $next = [
            'schema' => self::SCHEMA_VERSION,
            'enabled' => $enabled,
            'channels' => $current['channels'],
        ];

        if ($next === $current) {
            return 'unchanged';
        }

        try {
            return ($this->writeOption)($next) ? 'updated' : 'write_failed';
        } catch (Throwable) {
            return 'write_failed';
        }
    }

    /**
     * Per-type channel counts, never endpoints or credentials.
     *
     * @return array{slack: int, discord: int, telegram: int, json: int}
     */
    public function describe(): array
    {
        $counts = ['slack' => 0, 'discord' => 0, 'telegram' => 0, 'json' => 0];
        foreach ($this->state()['channels'] as $channel) {
            if (isset($counts[$channel['type']])) {
                $counts[$channel['type']]++;
            }
        }

        return $counts;
    }

    /**
     * Deliver one event to every configured channel: one attempt per channel,
     * never through a channel the administrator did not configure.
     *
     * @return string disabled|no_channels|sent|partial|failed
     */
    public function notify(string $event, string $message): string
    {
        $state = $this->state();
        if (! $state['enabled']) {
            return 'disabled';
        }
        if ($state['channels'] === []) {
            return 'no_channels';
        }

        $accepted = 0;
        $failed = 0;
        foreach ($state['channels'] as $channel) {
            try {
                $result = $this->sender->send($channel, $event, $message);
                if (($result['outcome'] ?? '') === WebhookSender::ACCEPTED) {
                    $accepted++;
                } else {
                    $failed++;
                }
            } catch (Throwable) {
                $failed++;
            }
        }

        if ($accepted === 0) {
            return 'failed';
        }

        return $failed > 0 ? 'partial' : 'sent';
    }

    /** @return string disabled|no_channels|sent|partial|failed */
    public function sendTest(): string
    {
        $state = $this->state();
        if (! $state['enabled']) {
            return 'disabled';
        }
        if ($state['channels'] === []) {
            return 'no_channels';
        }

        $site = $this->cleanSiteName(($this->siteName)());
        $date = \gmdate('Y-m-d H:i:s T', ($this->clock)());
        $message = \sprintf(
            __('Test webhook message from Cerrojo Security Toolkit on %1$s at %2$s. A 2xx answer means the endpoint accepted the request, not that a person read it.', 'cerrojo-security-toolkit'),
            $site,
            $date,
        );

        return $this->notify('test', $message);
    }

    /** @return list<array{type: string, target: string, credential: string}>|null */
    private function parseLines(string $lines): ?array
    {
        $parts = preg_split('/\r\n|\r|\n/', $lines);
        if (! is_array($parts)) {
            return null;
        }

        $channels = [];
        foreach ($parts as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }

            $fields = explode('|', $line);
            if (count($fields) < 2 || count($fields) > 3) {
                return null;
            }

            $channel = [
                'type' => strtolower(trim($fields[0])),
                'target' => trim($fields[1]),
                'credential' => isset($fields[2]) ? trim($fields[2]) : '',
            ];
            if (! WebhookSender::isValidChannel($channel)) {
                return null;
            }

            $channels[] = $channel;
            if (count($channels) > self::MAX_CHANNELS) {
                return null;
            }
        }

        return $channels;
    }

    /** @return array{schema: int, enabled: bool, channels: list<array{type: string, target: string, credential: string}>}|null */
    private function normalizeStoredConfiguration(mixed $value): ?array
    {
        if (! is_array($value) || array_keys($value) !== ['schema', 'enabled', 'channels']) {
            return null;
        }
        if ($value['schema'] !== self::SCHEMA_VERSION || ! is_bool($value['enabled'])) {
            return null;
        }
        if (! is_array($value['channels']) || ! array_is_list($value['channels']) || count($value['channels']) > self::MAX_CHANNELS) {
            return null;
        }

        $channels = [];
        foreach ($value['channels'] as $channel) {
            if (! WebhookSender::isValidChannel($channel)) {
                return null;
            }
            $channels[] = [
                'type' => $channel['type'],
                'target' => $channel['target'],
                'credential' => $channel['credential'],
            ];
        }

        return [
            'schema' => self::SCHEMA_VERSION,
            'enabled' => $value['enabled'],
            'channels' => $channels,
        ];
    }

    /** @return array{schema: int, enabled: false, channels: list<array{type: string, target: string, credential: string}>} */
    private function defaultState(): array
    {
        return ['schema' => self::SCHEMA_VERSION, 'enabled' => false, 'channels' => []];
    }

    private function cleanSiteName(mixed $value): string
    {
        if (! is_string($value)) {
            return __('Unnamed site', 'cerrojo-security-toolkit');
        }

        $value = trim((string) preg_replace('/[\r\n\x00-\x1F\x7F]+/', ' ', $value));

        return $value === '' ? __('Unnamed site', 'cerrojo-security-toolkit') : substr($value, 0, 200);
    }
}
