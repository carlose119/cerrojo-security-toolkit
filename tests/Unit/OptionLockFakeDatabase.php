<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use PDO;
use Throwable;

/**
 * SQLite-backed $wpdb shape for lock and compare-and-swap tests. It reproduces
 * the unique option_name key, affected-row counts and binary comparison, with
 * hooks so a test can inject another writer between a read and its conditional
 * write.
 */
final class OptionLockFakeDatabase
{
    public string $options;
    public PDO $pdo;
    public string $last_error = '';
    public int $last_errno = 0;
    /** WordPress wpdb::$num_rows after the last query. */
    public int $num_rows = 0;
    /** @var list<string> */
    public array $queries = [];
    /** @var callable(string, self): mixed|null */
    public $beforeQuery = null;
    /** @var callable(string, self): mixed|null */
    public $beforeGetVar = null;

    public function __construct(?PDO $pdo = null, string $table = 'wp_options', bool $caseInsensitiveOptionValue = false)
    {
        $this->options = $table;
        $this->pdo = $pdo ?? new PDO('sqlite::memory:');
        $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $collation = $caseInsensitiveOptionValue ? ' COLLATE NOCASE' : '';
        $this->pdo->exec("CREATE TABLE IF NOT EXISTS {$table} (option_name TEXT PRIMARY KEY, option_value TEXT NOT NULL{$collation}, autoload TEXT NOT NULL)");
    }

    public function prepare(string $sql, mixed ...$args): string
    {
        foreach ($args as $arg) {
            $sql = (string) preg_replace('/%s/', $this->pdo->quote((string) $arg), $sql, 1);
        }

        return $sql;
    }

    public function query(string $sql): int|false
    {
        $this->last_error = '';
        $this->last_errno = 0;
        $this->queries[] = $sql;
        if (is_callable($this->beforeQuery)) {
            $decision = ($this->beforeQuery)($sql, $this);
            if ($decision === false) {
                return false;
            }
            if (is_int($decision)) {
                return $decision;
            }
        }
        try {
            $stmt = $this->pdo->prepare($this->translate($sql));
            $stmt->execute();

            return $stmt->rowCount();
        } catch (Throwable $exception) {
            $this->last_error = $exception->getMessage();

            return false;
        }
    }

    public function get_var(string $sql): mixed
    {
        $this->last_error = '';
        $this->last_errno = 0;
        $this->num_rows = 0;
        $this->queries[] = $sql;
        if (is_callable($this->beforeGetVar)) {
            $value = ($this->beforeGetVar)($sql, $this);
            if ($value !== null) {
                if ($value !== false) {
                    $this->num_rows = 1;
                }

                return $value;
            }
        }
        try {
            $stmt = $this->pdo->query($this->translate($sql));
            $value = $stmt->fetchColumn();
            if ($value === false) {
                return null;
            }
            $this->num_rows = 1;

            // WordPress wpdb::get_var() returns null for an empty string; the
            // row is still present and num_rows says so.
            return $value === '' ? null : (string) $value;
        } catch (Throwable $exception) {
            $this->last_error = $exception->getMessage();

            return null;
        }
    }

    public function storedRaw(string $name): ?string
    {
        $stmt = $this->pdo->prepare("SELECT option_value FROM {$this->options} WHERE option_name = ?");
        $stmt->execute([$name]);
        $value = $stmt->fetchColumn();

        return $value === false ? null : (string) $value;
    }

    public function storedAutoload(string $name): ?string
    {
        $stmt = $this->pdo->prepare("SELECT autoload FROM {$this->options} WHERE option_name = ?");
        $stmt->execute([$name]);
        $value = $stmt->fetchColumn();

        return $value === false ? null : (string) $value;
    }

    public function putRaw(string $name, string $raw, string $autoload = 'no'): void
    {
        $stmt = $this->pdo->prepare("INSERT OR REPLACE INTO {$this->options} (option_name, option_value, autoload) VALUES (?, ?, ?)");
        $stmt->execute([$name, $raw, $autoload]);
    }

    public function removeRaw(string $name): void
    {
        $stmt = $this->pdo->prepare("DELETE FROM {$this->options} WHERE option_name = ?");
        $stmt->execute([$name]);
    }

    public function countQueries(string $pattern): int
    {
        $count = 0;
        foreach ($this->queries as $sql) {
            if (preg_match($pattern, $sql) === 1) {
                ++$count;
            }
        }

        return $count;
    }

    private function translate(string $sql): string
    {
        $sql = (string) preg_replace('/^\s*INSERT IGNORE INTO/i', 'INSERT OR IGNORE INTO', $sql);

        return str_ireplace(' AS BINARY)', ' AS BLOB)', $sql);
    }
}
