<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit {
    use BastionSecurityWP\Security\OptionLock;
    use PDO;
    use PHPUnit\Framework\TestCase;
    use Throwable;

    /**
     * Atomic shared option lock: the database unique key arbitrates absent
     * acquisition, the conditional update arbitrates stale takeover and the
     * conditional delete releases only the caller's own token.
     */
    final class OptionLockTest extends TestCase
    {
        private const NOW = 1_700_000_000;

        public function testAcquireRefusesALiveLockAndReleaseRemovesOnlyItsOwnToken(): void
        {
            $db = $this->db();
            $lock = new OptionLock('bastion_security_wp_known_vulnerabilities_lock', 600, $db, static fn (): int => self::NOW);

            self::assertNull($lock->held());
            self::assertTrue($lock->acquire('first-token-' . self::NOW));
            self::assertSame('first-token-' . self::NOW, $lock->held());
            self::assertFalse($lock->acquire('second-token-' . self::NOW), 'A live lock is never taken over.');
            self::assertSame('first-token-' . self::NOW, $this->stored($db));

            self::assertFalse($lock->release('second-token-' . self::NOW), 'Releasing a foreign token changes nothing.');
            self::assertSame('first-token-' . self::NOW, $this->stored($db));
            self::assertTrue($lock->release('first-token-' . self::NOW));
            self::assertNull($this->stored($db));
            self::assertTrue($lock->acquire('second-token-' . self::NOW));
        }

        public function testStaleTakeoverIsConditionalAndInterleavedAcquisitionsHaveOneWinner(): void
        {
            $db = $this->db();
            $table = $db->options;
            $now = self::NOW;
            $db->pdo->exec("INSERT INTO {$table} (option_name, option_value, autoload) VALUES ('"
                . 'bastion_security_wp_known_vulnerabilities_lock' . "', 'old-token-" . ($now - 601) . "', 'no')");
            $lock = new OptionLock('bastion_security_wp_known_vulnerabilities_lock', 600, $db, static fn (): int => $now);
            $other = new OptionLock('bastion_security_wp_known_vulnerabilities_lock', 600, $db, static fn (): int => $now);

            self::assertNull($lock->held(), 'A stale lock reads as not held.');
            self::assertTrue($lock->acquire('winner-' . $now), 'One run takes over the stale lock.');
            self::assertFalse($other->acquire('loser-' . $now), 'A second run cannot take the same stale lock.');
            self::assertSame('winner-' . $now, $lock->held());
            self::assertSame('winner-' . $now, $this->stored($db));

            self::assertFalse($other->release('old-token-' . ($now - 601)), 'The stale owner never releases the new lock.');
            self::assertFalse($other->release('loser-' . $now));
            self::assertSame('winner-' . $now, $this->stored($db));
            self::assertTrue($lock->release('winner-' . $now));
            self::assertTrue($other->acquire('next-' . $now));
            self::assertSame('next-' . $now, $this->stored($db));
        }

        public function testLockAcceptsTheCurrentVersionTokenFormatAndUsesTheMultisiteTableDirectly(): void
        {
            $db = $this->db('wp_7_options');
            $created = 'wp_options';
            $db->pdo->exec("CREATE TABLE {$created} (option_name TEXT PRIMARY KEY, option_value TEXT NOT NULL, autoload TEXT NOT NULL)");
            $db->pdo->exec("INSERT INTO {$created} (option_name, option_value, autoload) VALUES ('bastion_security_wp_known_vulnerabilities_lock', 'cached-foreign-" . self::NOW . "', 'no')");
            $lock = new OptionLock('bastion_security_wp_known_vulnerabilities_lock', 600, $db, static fn (): int => self::NOW);

            $token = bin2hex(random_bytes(16)) . '-' . self::NOW;
            self::assertTrue($lock->acquire($token), 'The per-site table is touched, not another table or a cached option.');
            self::assertSame($token, $this->stored($db));
            self::assertSame('cached-foreign-' . self::NOW, $this->storedNamed($db, 'wp_options'), 'No other table is written.');
            self::assertTrue($lock->release($token));
            self::assertNull($this->stored($db));

            $stale = bin2hex(random_bytes(16)) . '-' . (self::NOW - 601);
            $db->pdo->exec("INSERT INTO {$db->options} (option_name, option_value, autoload) VALUES ('bastion_security_wp_known_vulnerabilities_lock', '" . $stale . "', 'no')");
            self::assertTrue($lock->acquire($token), 'A lock value written by the current version is accepted and replaced when stale.');
            self::assertSame($token, $this->stored($db));
        }

        public function testMissingDatabaseRefusesToAcquireInsteadOfRunningUnlocked(): void
        {
            $lock = new OptionLock('bastion_security_wp_known_vulnerabilities_lock', 600, null, static fn (): int => self::NOW);

            self::assertFalse($lock->acquire('token-' . self::NOW));
            self::assertNull($lock->held());
            self::assertFalse($lock->release('token-' . self::NOW));
        }

        public function testTwoProcessesRacingForTheSameSqliteLockLeaveExactlyOneWinner(): void
        {
            $dir = sys_get_temp_dir() . '/option-lock-' . bin2hex(random_bytes(6));
            mkdir($dir, 0700, true);
            $dbPath = $dir . '/lock.sqlite';
            $releasePath = $dir . '/release';
            $root = dirname(__DIR__, 2);
            $script = <<<'PHP'
<?php
require $argv[1] . '/vendor/autoload.php';
use BastionSecurityWP\Security\OptionLock;
final class SqliteWpdb {
    public string $options = 'wp_options';
    public PDO $pdo;
    public function __construct(string $path) {
        $this->pdo = new PDO('sqlite:' . $path);
        $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $this->pdo->exec('PRAGMA busy_timeout = 5000');
    }
    public function prepare(string $sql, mixed ...$args): string {
        foreach ($args as $arg) {
            $quoted = $this->pdo->quote((string) $arg);
            $sql = preg_replace('/%s/', $quoted, $sql, 1);
        }
        return $sql;
    }
    public function query(string $sql): int|false {
        $sql = preg_replace('/^\s*INSERT IGNORE INTO/i', 'INSERT OR IGNORE INTO', $sql);
        try { $stmt = $this->pdo->prepare($sql); $stmt->execute(); return $stmt->rowCount(); } catch (Throwable) { return false; }
    }
    public function get_var(string $sql): mixed {
        try { $stmt = $this->pdo->query($sql); $value = $stmt->fetchColumn(); return $value === false ? null : (string) $value; } catch (Throwable) { return null; }
    }
}
$db = new SqliteWpdb($argv[2]);
$now = 1700000000;
$lock = new OptionLock('bastion_security_wp_known_vulnerabilities_lock', 600, $db, static fn (): int => $now);
$token = $argv[3];
$won = $lock->acquire($token);
file_put_contents($argv[4], $won ? 'won' : 'lost');
if ($won) {
    $deadline = microtime(true) + 8;
    while (! file_exists($argv[5]) && microtime(true) < $deadline) {
        usleep(10000);
    }
    $lock->release($token);
}
PHP;
            $scriptPath = $dir . '/child.php';
            file_put_contents($scriptPath, $script);
            $db = new PDO('sqlite:' . $dbPath);
            $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
            $db->exec('CREATE TABLE wp_options (option_name TEXT PRIMARY KEY, option_value TEXT NOT NULL, autoload TEXT NOT NULL)');
            $db = null;

            $processes = [];
            $pipesList = [];
            $resultPaths = [];
            for ($i = 0; $i < 4; ++$i) {
                $result = $dir . '/result-' . $i;
                $resultPaths[] = $result;
                $pipes = [];
                $processes[] = proc_open(
                    [PHP_BINARY, '-d', 'xdebug.mode=off', $scriptPath, $root, $dbPath, 'token-' . $i . '-' . self::NOW, $result, $releasePath],
                    [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                    $pipes
                );
                $pipesList[] = $pipes;
            }

            try {
                $deadline = microtime(true) + 10;
                while (microtime(true) < $deadline) {
                    $ready = true;
                    foreach ($resultPaths as $result) {
                        if (! file_exists($result)) {
                            $ready = false;
                            break;
                        }
                    }
                    if ($ready) {
                        break;
                    }
                    usleep(10000);
                }
                file_put_contents($releasePath, '1');
            } finally {
                foreach ($processes as $index => $process) {
                    $stdout = (string) stream_get_contents($pipesList[$index][1]);
                    $stderr = (string) stream_get_contents($pipesList[$index][2]);
                    fclose($pipesList[$index][1]);
                    fclose($pipesList[$index][2]);
                    $exit = proc_close($process);
                    self::assertSame(0, $exit, 'Child failed: ' . $stderr . $stdout);
                }
            }

            $winners = 0;
            foreach ($resultPaths as $result) {
                self::assertFileExists($result);
                if (trim((string) file_get_contents($result)) === 'won') {
                    ++$winners;
                }
            }
            self::assertSame(1, $winners, 'Exactly one of several processes starting together acquires the lock.');

            $check = new PDO('sqlite:' . $dbPath);
            self::assertSame(0, (int) $check->query("SELECT COUNT(*) FROM wp_options WHERE option_name = 'bastion_security_wp_known_vulnerabilities_lock'")->fetchColumn(), 'The winner releases its own lock.');

            foreach (glob($dir . '/*') ?: [] as $file) {
                if (is_file($file)) {
                    @unlink($file);
                }
            }
            @rmdir($dir);
        }

        public function testDeadlockRetriesAreBoundedAndStillYieldOnlyOneWinner(): void
        {
            $db = new OptionLockFakeDatabase();
            $attempts = 0;
            $db->beforeQuery = static function (string $sql, OptionLockFakeDatabase $database) use (&$attempts): mixed {
                if (str_contains($sql, 'INSERT IGNORE')) {
                    ++$attempts;
                    if ($attempts < 3) {
                        $database->last_error = 'Deadlock found when trying to get lock; try restarting transaction';
                        $database->last_errno = 1213;

                        return false;
                    }
                }

                return null;
            };
            $lock = new OptionLock('bastion_security_wp_known_vulnerabilities_lock', 600, $db, static fn (): int => self::NOW);
            self::assertTrue($lock->acquire('winner-' . self::NOW), 'A bounded deadlock retry still acquires once.');
            self::assertSame(3, $attempts, 'A 1213 deadlock is retried until it succeeds.');
            self::assertSame('winner-' . self::NOW, $db->storedRaw('bastion_security_wp_known_vulnerabilities_lock'));

            $db2 = new OptionLockFakeDatabase();
            $deadlocked = 0;
            $db2->beforeQuery = static function (string $sql, OptionLockFakeDatabase $database) use (&$deadlocked): mixed {
                if (str_contains($sql, 'INSERT IGNORE')) {
                    ++$deadlocked;
                    $database->last_error = 'Deadlock found when trying to get lock; try restarting transaction';
                    $database->last_errno = 1213;

                    return false;
                }

                return null;
            };
            $lock2 = new OptionLock('bastion_security_wp_known_vulnerabilities_lock', 600, $db2, static fn (): int => self::NOW);
            self::assertFalse($lock2->acquire('lose-' . self::NOW), 'Exhausted deadlock retries refuse the run.');
            self::assertLessThanOrEqual(5, $deadlocked, 'Deadlock retries are bounded.');
            self::assertGreaterThan(1, $deadlocked);
            self::assertNull($db2->storedRaw('bastion_security_wp_known_vulnerabilities_lock'));
        }

        public function testALockDatedWithinTheStalePeriodAndExactly600SecondsAheadIsStillHeld(): void
        {
            foreach ([self::NOW + 300, self::NOW + 600] as $ahead) {
                $db = new OptionLockFakeDatabase();
                $name = 'bastion_security_wp_known_vulnerabilities_lock';
                $token = 'future-token-' . $ahead;
                $db->putRaw($name, $token);
                $lock = new OptionLock($name, 600, $db, static fn (): int => self::NOW);

                self::assertSame($token, $lock->held(), 'A lock dated at or inside the stale period ahead is still held.');
                self::assertFalse($lock->acquire('mine-' . self::NOW));
                self::assertSame($token, $db->storedRaw($name));
            }
        }

        public function testAFutureLockFurtherThanTheStalePeriodCountsAsStale(): void
        {
            $db = new OptionLockFakeDatabase();
            $name = 'bastion_security_wp_known_vulnerabilities_lock';
            $future = 'future-token-' . (self::NOW + 601);
            $db->putRaw($name, $future);
            $lock = new OptionLock($name, 600, $db, static fn (): int => self::NOW);

            self::assertNull($lock->held(), 'A lock dated further in the future than the stale period is stale.');
            self::assertTrue($lock->acquire('mine-' . self::NOW), 'The future stale lock can be taken over.');
            self::assertSame('mine-' . self::NOW, $db->storedRaw($name));
        }

        public function testLockWaitTimeout1205IsTriedExactlyOnceAndNeverRetried(): void
        {
            $db = new OptionLockFakeDatabase();
            $attempts = 0;
            $db->beforeQuery = static function (string $sql, OptionLockFakeDatabase $database) use (&$attempts): mixed {
                ++$attempts;
                $database->last_error = 'Lock wait timeout exceeded; try restarting transaction';
                $database->last_errno = 1205;

                return false;
            };
            $lock = new OptionLock('bastion_security_wp_known_vulnerabilities_lock', 600, $db, static fn (): int => self::NOW);
            self::assertFalse($lock->acquire('token-' . self::NOW), 'A lock wait timeout fails at once instead of multiplying the wait.');
            self::assertSame(1, $attempts, 'A 1205 lock wait timeout is tried exactly once.');
        }

        public function testStaleTakeoverConditionRefusesToOverwriteALockTakenAfterTheStaleRead(): void
        {
            $db = new OptionLockFakeDatabase();
            $name = 'bastion_security_wp_known_vulnerabilities_lock';
            $stale = 'old-token-' . (self::NOW - 601);
            $newer = 'newer-token-' . self::NOW;
            $db->putRaw($name, $stale);
            $injected = false;
            $db->beforeQuery = static function (string $sql, OptionLockFakeDatabase $database) use (&$injected, $name, $newer): mixed {
                if (! $injected && str_starts_with(strtoupper(ltrim($sql)), 'UPDATE')) {
                    $injected = true;
                    $database->pdo->prepare("UPDATE {$database->options} SET option_value = ? WHERE option_name = ?")->execute([$newer, $name]);
                }

                return null;
            };
            $lock = new OptionLock($name, 600, $db, static fn (): int => self::NOW);
            self::assertFalse($lock->acquire('mine-' . self::NOW), 'The conditional update must fail when the stale value was already taken over.');
            self::assertTrue($injected);
            self::assertSame($newer, $db->storedRaw($name), 'The competing live takeover is never overwritten.');
        }

        private function db(string $table = 'wp_options'): object
        {
            return new class($table) {
                public string $options;
                public PDO $pdo;

                public function __construct(string $table)
                {
                    $this->options = $table;
                    $this->pdo = new PDO('sqlite::memory:');
                    $this->pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
                    $this->pdo->exec("CREATE TABLE {$table} (option_name TEXT PRIMARY KEY, option_value TEXT NOT NULL, autoload TEXT NOT NULL)");
                }

                public function prepare(string $sql, mixed ...$args): string
                {
                    foreach ($args as $arg) {
                        $sql = preg_replace('/%s/', $this->pdo->quote((string) $arg), $sql, 1);
                    }

                    return $sql;
                }

                public function query(string $sql): int|false
                {
                    $sql = preg_replace('/^\s*INSERT IGNORE INTO/i', 'INSERT OR IGNORE INTO', $sql);
                    try {
                        $stmt = $this->pdo->prepare($sql);
                        $stmt->execute();

                        return $stmt->rowCount();
                    } catch (Throwable) {
                        return false;
                    }
                }

                public function get_var(string $sql): mixed
                {
                    try {
                        $stmt = $this->pdo->query($sql);
                        $value = $stmt->fetchColumn();

                        return $value === false ? null : (string) $value;
                    } catch (Throwable) {
                        return null;
                    }
                }
            };
        }

        private function stored(object $db): ?string
        {
            return $this->storedNamed($db, $db->options);
        }

        private function storedNamed(object $db, string $table): ?string
        {
            $value = $db->pdo->query("SELECT option_value FROM {$table} WHERE option_name = 'bastion_security_wp_known_vulnerabilities_lock'")->fetchColumn();

            return $value === false ? null : (string) $value;
        }
    }
}
