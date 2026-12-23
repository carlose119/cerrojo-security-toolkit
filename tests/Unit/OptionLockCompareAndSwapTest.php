<?php

declare(strict_types=1);

namespace {
    if (! function_exists('wp_cache_delete')) {
        function wp_cache_delete(string $key, string $group = ''): bool
        {
            $GLOBALS['cas_cache_deletes'][] = [$key, $group];

            return true;
        }
    }
    if (! function_exists('do_action')) {
        function do_action(string $hook, mixed ...$args): void
        {
            $GLOBALS['cas_actions'][] = [$hook, $args];
        }
    }
}

namespace BastionSecurityWP\Tests\Unit {
    use BastionSecurityWP\Security\OptionCompareAndSwap;
    use BastionSecurityWP\Security\OptionLock;
    use PHPUnit\Framework\TestCase;

    final class OptionLockCompareAndSwapTest extends TestCase
    {
        protected function setUp(): void
        {
            class_exists(OptionLock::class);
            $GLOBALS['cas_cache_deletes'] = [];
            $GLOBALS['cas_actions'] = [];
        }

        public function testAbsentRowConditionalUpdateUnchangedBytesAndHooks(): void
        {
            $db = new OptionLockFakeDatabase();
            $cas = new OptionCompareAndSwap('alert_option', $db);

            self::assertTrue($cas->available());
            self::assertNull($cas->readRaw());
            $first = OptionCompareAndSwap::encode(['enabled' => true, 'alerted' => []]);
            self::assertSame('written', $cas->swapRaw(null, $first));
            self::assertSame($first, $db->storedRaw('alert_option'));
            self::assertSame('no', $db->storedAutoload('alert_option'));
            self::assertSame(['add_option_alert_option', ['alert_option', ['enabled' => true, 'alerted' => []]]], $GLOBALS['cas_actions'][0] ?? null);
            self::assertSame(['add_option', ['alert_option', ['enabled' => true, 'alerted' => []]]], $GLOBALS['cas_actions'][1] ?? null);
            self::assertContains(['alert_option', 'options'], $GLOBALS['cas_cache_deletes']);
            self::assertContains(['alloptions', 'options'], $GLOBALS['cas_cache_deletes']);
            self::assertContains(['notoptions', 'options'], $GLOBALS['cas_cache_deletes']);

            $GLOBALS['cas_cache_deletes'] = [];
            $GLOBALS['cas_actions'] = [];
            self::assertSame('unchanged', $cas->swapRaw($first, $first), 'Writing the same serialized bytes is not a conflict.');
            self::assertSame($first, $db->storedRaw('alert_option'));
            self::assertContains(['alert_option', 'options'], $GLOBALS['cas_cache_deletes'], 'Cache is still cleared on an unchanged write.');

            $second = OptionCompareAndSwap::encode(['enabled' => true, 'alerted' => ['plugin:demo|uuid-1']]);
            self::assertSame('conflict', $cas->swapRaw('different-expected-value', $second));
            self::assertSame($first, $db->storedRaw('alert_option'), 'A conflicting conditional write changes nothing.');
            self::assertSame('conflict', $cas->swapRaw('stale-value', 'stale-value'), 'An equal-but-stale expected value is still a conflict.');
            self::assertSame($first, $db->storedRaw('alert_option'));
            self::assertSame('written', $cas->swapRaw($first, $second));
            self::assertSame($second, $db->storedRaw('alert_option'));
            self::assertSame('update_option_alert_option', $GLOBALS['cas_actions'][0][0] ?? null);
            self::assertSame('updated_option', $GLOBALS['cas_actions'][1][0] ?? null);
            self::assertSame('update_option', $GLOBALS['cas_actions'][2][0] ?? null);

            // Serialized values are compared byte for byte, so a case-only difference is a conflict.
            $upper = 's:3:"Foo";';
            $lower = 's:3:"foo";';
            self::assertSame('written', $cas->swapRaw($second, $upper));
            self::assertSame('conflict', $cas->swapRaw($lower, 's:3:"New";'));
            self::assertSame($upper, $db->storedRaw('alert_option'));
        }

        public function testAbsentRowInsertConflictMultisiteTableAndUnavailableDatabase(): void
        {
            $db = new OptionLockFakeDatabase(null, 'wp_7_options');
            $db->pdo->exec('CREATE TABLE wp_options (option_name TEXT PRIMARY KEY, option_value TEXT NOT NULL, autoload TEXT NOT NULL)');
            $cas = new OptionCompareAndSwap('alert_option', $db);
            $db->beforeQuery = static function (string $sql, OptionLockFakeDatabase $database): mixed {
                if (str_starts_with(strtoupper(ltrim($sql)), 'INSERT IGNORE INTO WP_7_OPTIONS')) {
                    $database->pdo->prepare("INSERT OR REPLACE INTO wp_7_options (option_name, option_value, autoload) VALUES ('alert_option', 'other-serialized-value', 'no')")->execute();
                }

                return null;
            };
            self::assertSame('conflict', $cas->swapRaw(null, 'mine-serialized-value'), 'A concurrent insert makes the absent-row write a conflict.');
            self::assertSame('other-serialized-value', $db->storedRaw('alert_option'));
            self::assertFalse($db->pdo->query("SELECT option_value FROM wp_options WHERE option_name = 'alert_option'")->fetchColumn());

            $db->beforeQuery = null;
            $db->removeRaw('alert_option');
            self::assertSame('written', $cas->swapRaw(null, 'mine-serialized-value'));
            self::assertSame('mine-serialized-value', $db->storedRaw('alert_option'));
            self::assertFalse($db->pdo->query("SELECT option_value FROM wp_options WHERE option_name = 'alert_option'")->fetchColumn(), 'Only the multisite table is written.');

            $none = new OptionCompareAndSwap('alert_option', null);
            self::assertFalse($none->available());
            self::assertFalse($none->readRaw());
            self::assertSame('error', $none->swapRaw(null, 'x'));
        }
        public function testTheFakeDatabaseAnswersLikeWordPressForEmptyValues(): void
        {
            $db = new OptionLockFakeDatabase();
            $db->putRaw('alert_option', '');
            self::assertNull($db->get_var("SELECT option_value FROM wp_options WHERE option_name = 'alert_option' LIMIT 1"), 'WordPress get_var returns null for an empty string.');
            self::assertSame(1, $db->num_rows, 'num_rows still reports the existing row.');

            $db->removeRaw('alert_option');
            self::assertNull($db->get_var("SELECT option_value FROM wp_options WHERE option_name = 'alert_option' LIMIT 1"));
            self::assertSame(0, $db->num_rows);
        }

        public function testAnExistingEmptyRowIsDistinctFromAbsentAndCanBeOverwritten(): void
        {
            $db = new OptionLockFakeDatabase();
            $db->putRaw('alert_option', '');
            $cas = new OptionCompareAndSwap('alert_option', $db);
            self::assertSame('', $cas->readRaw(), 'An empty stored value is a present row, not an absent one.');
            self::assertSame('written', $cas->swapRaw('', 'new-value'));
            self::assertSame('new-value', $db->storedRaw('alert_option'));
        }

        public function testByteExactComparisonRejectsACaseOnlyDifferentExpectedValueOnCaseInsensitiveCollation(): void
        {
            $db = new OptionLockFakeDatabase(null, 'wp_options', true);
            $cas = new OptionCompareAndSwap('alert_option', $db);
            $db->putRaw('alert_option', 's:3:"Foo";');
            self::assertSame('conflict', $cas->swapRaw('s:3:"foo";', 's:3:"Changed";'), 'A plain comparison would match under NOCASE; the byte-exact comparison must conflict.');
            self::assertSame('s:3:"Foo";', $db->storedRaw('alert_option'));
        }

        public function testDeadlock1213IsRetriedButLockWaitTimeout1205IsTriedExactlyOnce(): void
        {
            $db = new OptionLockFakeDatabase();
            $attempts = 0;
            $db->beforeQuery = static function (string $sql, OptionLockFakeDatabase $database) use (&$attempts): mixed {
                ++$attempts;
                if ($attempts < 3) {
                    $database->last_error = 'Deadlock found when trying to get lock; try restarting transaction';
                    $database->last_errno = 1213;

                    return false;
                }

                return null;
            };
            $cas = new OptionCompareAndSwap('alert_option', $db);
            self::assertSame('written', $cas->swapRaw(null, 'new-value'));
            self::assertSame(3, $attempts, 'A 1213 deadlock is retried until it succeeds.');

            $db2 = new OptionLockFakeDatabase();
            $timeouts = 0;
            $db2->beforeQuery = static function (string $sql, OptionLockFakeDatabase $database) use (&$timeouts): mixed {
                ++$timeouts;
                $database->last_error = 'Lock wait timeout exceeded; try restarting transaction';
                $database->last_errno = 1205;

                return false;
            };
            $cas2 = new OptionCompareAndSwap('alert_option', $db2);
            self::assertSame('error', $cas2->swapRaw(null, 'new-value'));
            self::assertSame(1, $timeouts, 'A 1205 lock wait timeout is tried exactly once.');
        }
    }
}
