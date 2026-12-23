<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use Closure;
use Throwable;

/**
 * One shared option lock arbitrated directly by the database row.
 *
 * The options table has a unique key on option_name, so an ignored insert is
 * atomic: only one process can create the row. A stale lock is taken over only
 * by a conditional update against the exact stale value, and release deletes
 * only the caller's own token. Reads bypass get_option(), so a request cache or
 * a persistent object cache can never hide or fake the lock. When no usable
 * database handle is available every operation refuses instead of running
 * unlocked.
 */
final class OptionLock
{
    public const DEFAULT_STALE_SECONDS = 600;

    private readonly string $optionName;
    private readonly int $staleSeconds;
    /** @var object|null */
    private readonly ?object $db;
    /** @var Closure(): int */
    private readonly Closure $clock;

    public function __construct(
        string $optionName,
        int $staleSeconds = self::DEFAULT_STALE_SECONDS,
        ?object $db = null,
        ?callable $clock = null,
    ) {
        $this->optionName = $optionName;
        $this->staleSeconds = max(1, $staleSeconds);
        if ($db === null && isset($GLOBALS['wpdb']) && is_object($GLOBALS['wpdb'])) {
            $db = $GLOBALS['wpdb'];
        }
        $this->db = $db;
        $this->clock = Closure::fromCallable($clock ?? static fn (): int => \function_exists('time') ? \time() : 0);
    }

    public function available(): bool
    {
        return $this->table() !== null;
    }

    /** The stored lock value when it is live, or null when absent or stale. */
    public function held(): ?string
    {
        $value = $this->readRaw();
        if (! is_string($value) || $value === '') {
            return null;
        }

        return $this->isLive($value) ? $value : null;
    }

    public function acquire(string $token): bool
    {
        $table = $this->table();
        if ($table === null || $token === '') {
            return false;
        }

        for ($attempt = 0; $attempt < 3; ++$attempt) {
            $insert = $this->runQuery($table,
                "INSERT IGNORE INTO {$table} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
                $this->optionName,
                $token
            );
            if ($insert === false) {
                return false;
            }
            if ($insert > 0) {
                $this->forgetCache();

                return true;
            }

            $current = $this->readRaw();
            if ($current === null) {
                continue;
            }
            if ($current !== '' && $this->isLive($current)) {
                return false;
            }

            $updated = $this->runQuery($table,
                "UPDATE {$table} SET option_value = %s WHERE option_name = %s AND option_value = %s",
                $token,
                $this->optionName,
                $current
            );
            if ($updated === false) {
                return false;
            }
            if ($updated > 0) {
                $this->forgetCache();

                return true;
            }
        }

        return false;
    }

    public function release(string $token): bool
    {
        $table = $this->table();
        if ($table === null || $token === '') {
            return false;
        }

        $deleted = $this->runQuery($table,
            "DELETE FROM {$table} WHERE option_name = %s AND option_value = %s",
            $this->optionName,
            $token
        );
        if ($deleted === false || $deleted < 1) {
            return false;
        }
        $this->forgetCache();

        return true;
    }

    /** The acquisition timestamp encoded by the current token format, or 0. */
    public static function acquiredAt(string $token): int
    {
        $dash = strrpos($token, '-');
        if ($dash === false || preg_match('/^\d+$/', substr($token, $dash + 1)) !== 1) {
            return 0;
        }

        return (int) substr($token, $dash + 1);
    }

    private function isLive(string $value): bool
    {
        if ($value === '') {
            return false;
        }

        try {
            $now = (int) ($this->clock)();
        } catch (Throwable) {
            return true;
        }

        $age = $now - self::acquiredAt($value);

        return $age <= $this->staleSeconds && $age >= -$this->staleSeconds;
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

    private function readRaw(): ?string
    {
        $table = $this->table();
        if ($table === null || ! is_object($this->db)) {
            return null;
        }

        $sql = $this->prepared("SELECT option_value FROM {$table} WHERE option_name = %s LIMIT 1", [$this->optionName]);
        if ($sql === null) {
            return null;
        }

        try {
            $value = $this->db->get_var($sql);
        } catch (Throwable) {
            return null;
        }

        if ($value === null || $value === false) {
            // WordPress wpdb::get_var() answers null for an empty string; the
            // row is still present when num_rows reports one row.
            $rows = $this->db->num_rows ?? 0;
            if (is_numeric($rows) && (int) $rows > 0) {
                return '';
            }

            return null;
        }
        if (! is_string($value)) {
            return is_scalar($value) ? (string) $value : null;
        }

        return $value;
    }

    /**
     * @param list<int|float|string|null> $args
     */
    private function runQuery(string $table, string $sql, int|float|string|null ...$args): int|false
    {
        if (! is_object($this->db)) {
            return false;
        }

        $prepared = $this->prepared(str_replace('{$table}', $table, $sql), $args);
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

    /**
     * @param list<int|float|string|null> $args
     */
    private function prepared(string $sql, array $args): ?string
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
}
