<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use Closure;
use Throwable;

/**
 * Conditional compare-and-swap for one WordPress option row.
 *
 * Reads bypass get_option() and write only if the stored option_value still
 * holds the exact byte sequence just read (binary comparison, serialized values
 * included). The unique option_name key arbitrates an absent row. A value
 * unchanged by the update is reported as unchanged rather than conflict, since
 * MySQL reports zero affected rows for an identical serialized value.
 */
final class OptionCompareAndSwap
{
    public const WRITTEN = 'written';
    public const UNCHANGED = 'unchanged';
    public const CONFLICT = 'conflict';
    public const ERROR = 'error';

    private readonly string $optionName;
    /** @var object|null */
    private readonly ?object $db;
    /** @var Closure|null */
    private readonly ?Closure $rawReader;
    /** @var Closure|null */
    private readonly ?Closure $rawSwapper;

    public function __construct(
        string $optionName,
        ?object $db = null,
        ?callable $readRaw = null,
        ?callable $swapRaw = null,
    ) {
        $this->optionName = $optionName;
        if ($db === null && isset($GLOBALS['wpdb']) && is_object($GLOBALS['wpdb'])) {
            $db = $GLOBALS['wpdb'];
        }
        $this->db = $db;
        $this->rawReader = $readRaw === null ? null : Closure::fromCallable($readRaw);
        $this->rawSwapper = $swapRaw === null ? null : Closure::fromCallable($swapRaw);
    }

    public function available(): bool
    {
        return $this->rawReader !== null && $this->rawSwapper !== null ? true : $this->table() !== null;
    }

    /** Raw serialized option value, null when absent, false when unavailable. */
    public function readRaw(): string|false|null
    {
        if ($this->rawReader !== null) {
            try {
                $value = ($this->rawReader)();
            } catch (Throwable) {
                return false;
            }

            return is_string($value) || $value === null || $value === false ? $value : false;
        }
        $table = $this->table();
        if ($table === null || ! is_object($this->db)) {
            return false;
        }
        $sql = $this->prepared($table, "SELECT option_value FROM {$table} WHERE option_name = %s LIMIT 1", [$this->optionName]);
        if ($sql === null) {
            return false;
        }
        try {
            $value = $this->db->get_var($sql);
        } catch (Throwable) {
            return false;
        }
        if ($value === null || $value === false) {
            $error = $this->db->last_error ?? '';
            if (is_string($error) && $error !== '') {
                return false;
            }
            // WordPress wpdb::get_var() answers null for an empty string; the
            // row is still present when num_rows reports one row.
            $rows = $this->db->num_rows ?? 0;
            if (is_numeric($rows) && (int) $rows > 0) {
                return '';
            }

            return null;
        }

        return is_string($value) ? $value : (is_scalar($value) ? (string) $value : false);
    }

    public function swapRaw(?string $expectedRaw, string $newRaw, string $autoload = 'no'): string
    {
        if ($this->rawSwapper !== null) {
            if ($expectedRaw !== null && $newRaw === $expectedRaw) {
                $this->forgetCache();

                return self::UNCHANGED;
            }
            try {
                $result = ($this->rawSwapper)($expectedRaw, $newRaw, $autoload);
            } catch (Throwable) {
                return self::ERROR;
            }
            if ($result === self::ERROR || $result === false) {
                return self::ERROR;
            }
            if (in_array($result, [self::WRITTEN, self::UNCHANGED, self::CONFLICT], true)) {
                $this->forgetCache();

                return $result;
            }

            return self::WRITTEN;
        }

        $table = $this->table();
        if ($table === null) {
            return self::ERROR;
        }

        if ($expectedRaw === null) {
            $result = $this->runQuery($table,
                "INSERT IGNORE INTO {$table} (option_name, option_value, autoload) VALUES (%s, %s, %s)",
                $this->optionName,
                $newRaw,
                $autoload
            );
            if ($result === false) {
                return self::ERROR;
            }
            if ($result > 0) {
                $this->forgetCache();
                $this->fireAdded($newRaw);

                return self::WRITTEN;
            }
            $this->forgetCache();

            return self::CONFLICT;
        }

        if ($newRaw === $expectedRaw) {
            $current = $this->readRaw();
            if ($current === false) {
                return self::ERROR;
            }
            $this->forgetCache();

            return $current === $expectedRaw ? self::UNCHANGED : self::CONFLICT;
        }

        $result = $this->runQuery($table,
            "UPDATE {$table} SET option_value = %s, autoload = %s WHERE option_name = %s AND CAST(option_value AS BINARY) = CAST(%s AS BINARY)",
            $newRaw,
            $autoload,
            $this->optionName,
            $expectedRaw
        );
        if ($result === false) {
            return self::ERROR;
        }
        if ($result > 0) {
            $this->forgetCache();
            $this->fireUpdated($expectedRaw, $newRaw);

            return self::WRITTEN;
        }
        $this->forgetCache();

        return self::CONFLICT;
    }

    public static function encode(mixed $value): string
    {
        if (\function_exists('maybe_serialize')) {
            $encoded = \maybe_serialize($value);

            return is_string($encoded) ? $encoded : (string) $encoded;
        }
        if (is_array($value) || is_object($value)) {
            return serialize($value);
        }
        if (is_string($value)) {
            return $value;
        }
        if (is_bool($value)) {
            return $value ? '1' : '';
        }

        return (string) $value;
    }

    public static function decode(?string $raw): mixed
    {
        if ($raw === null) {
            return null;
        }
        if (\function_exists('maybe_unserialize')) {
            return \maybe_unserialize($raw);
        }
        if ($raw === 'b:0;') {
            return false;
        }
        if (preg_match('/^(?:[aOsbid]:|N;)/', $raw) === 1) {
            $decoded = @unserialize($raw, ['allowed_classes' => false]);
            if ($decoded !== false || $raw === 'b:0;') {
                return $decoded;
            }
        }

        return $raw;
    }

    private function table(): ?string
    {
        if (! is_object($this->db)) {
            return null;
        }
        $options = $this->db->options ?? null;
        if (
            ! is_string($options)
            || $options === ''
            || ! method_exists($this->db, 'prepare')
            || ! method_exists($this->db, 'query')
            || ! method_exists($this->db, 'get_var')
        ) {
            return null;
        }

        return $options;
    }

    /** @param list<int|float|string|null> $args */
    private function prepared(string $table, string $sql, array $args): ?string
    {
        if (! is_object($this->db)) {
            return null;
        }
        try {
            $prepared = $this->db->prepare($sql, ...$args);
        } catch (Throwable) {
            return null;
        }

        return is_string($prepared) && $prepared !== '' ? $prepared : null;
    }

    /** @param list<int|float|string|null> $args */
    private function runQuery(string $table, string $sql, int|float|string|null ...$args): int|false
    {
        if (! is_object($this->db)) {
            return false;
        }
        $prepared = $this->prepared($table, $sql, $args);
        if ($prepared === null) {
            return false;
        }
        for ($attempt = 0; $attempt < 5; ++$attempt) {
            try {
                $result = $this->db->query($prepared);
            } catch (Throwable) {
                return false;
            }
            if ($result === false) {
                if (self::isDeadlock($this->db) && $attempt < 4) {
                    usleep(10000 * ($attempt + 1));
                    continue;
                }

                return false;
            }

            return is_int($result) ? $result : (is_numeric($result) ? (int) $result : false);
        }

        return false;
    }

    private static function isDeadlock(object $db): bool
    {
        $errno = $db->last_errno ?? null;
        if ($errno === 1213 || $errno === '1213') {
            return true;
        }
        $error = $db->last_error ?? '';

        return is_string($error) && stripos($error, 'deadlock') !== false;
    }

    private function forgetCache(): void
    {
        if (! \function_exists('wp_cache_delete')) {
            return;
        }
        try {
            \wp_cache_delete($this->optionName, 'options');
            \wp_cache_delete('alloptions', 'options');
            \wp_cache_delete('notoptions', 'options');
        } catch (Throwable) {
        }
    }

    private function fireAdded(string $newRaw): void
    {
        if (! \function_exists('do_action')) {
            return;
        }
        $value = self::decode($newRaw);
        try {
            \do_action("add_option_{$this->optionName}", $this->optionName, $value);
            \do_action('add_option', $this->optionName, $value);
        } catch (Throwable) {
        }
    }

    private function fireUpdated(string $oldRaw, string $newRaw): void
    {
        if (! \function_exists('do_action')) {
            return;
        }
        $old = self::decode($oldRaw);
        $new = self::decode($newRaw);
        try {
            \do_action("update_option_{$this->optionName}", $old, $new, $this->optionName);
            \do_action('updated_option', $this->optionName, $old, $new);
            \do_action('update_option', $this->optionName, $old, $new);
        } catch (Throwable) {
        }
    }
}
