<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use BastionSecurityWP\Security\AlertTestMailSender;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class AlertTestMailSenderTest extends TestCase
{
    public function testAcceptedComposesOnePlainTextMessageWithToolSiteDateAndTheNonDeliveryLimit(): void
    {
        $calls = [];
        $sender = new AlertTestMailSender(
            mail: static function (mixed $to, string $subject, string $message) use (&$calls): bool {
                $calls[] = [$to, $subject, $message];

                return true;
            },
            clock: static fn (): int => 1704448800,
            siteName: static fn (): string => 'Example Site',
        );

        $outcome = $sender->send(['one@example.test', 'two@example.test'], 'Plugin activity email alerts');

        self::assertSame('accepted', $outcome);
        self::assertCount(1, $calls, 'One send() call performs exactly one mail attempt.');
        self::assertSame(['one@example.test', 'two@example.test'], $calls[0][0], 'The recipient shape passes through unchanged.');
        self::assertStringContainsString('Example Site', $calls[0][1]);
        self::assertStringContainsString('Plugin activity email alerts', $calls[0][1]);
        self::assertStringContainsString('Test', $calls[0][1]);
        $message = $calls[0][2];
        self::assertStringContainsString('Tool: Plugin activity email alerts', $message);
        self::assertStringContainsString('Site: Example Site', $message);
        self::assertStringContainsString('Date: ' . gmdate('Y-m-d H:i:s T', 1704448800), $message);
        self::assertStringContainsString("This is a test message sent from the plugin's tools page.", $message);
        self::assertStringContainsString('Acceptance by the mail transport does not prove delivery.', $message);
        self::assertStringNotContainsString('<', $message);
    }

    public function testNotAcceptedReturnsTheTokenAfterOneAttempt(): void
    {
        $calls = 0;
        $sender = new AlertTestMailSender(
            mail: static function (mixed $to, string $subject, string $message) use (&$calls): bool {
                ++$calls;

                return false;
            },
            clock: static fn (): int => 1704448800,
            siteName: static fn (): string => 'Example Site',
        );

        self::assertSame('not_accepted', $sender->send('one@example.test', 'File change tripwire'));
        self::assertSame(1, $calls);
    }

    public function testThrowingMailSeamReturnsErrorWithoutAnUncaughtException(): void
    {
        $calls = 0;
        $sender = new AlertTestMailSender(
            mail: static function (mixed $to, string $subject, string $message) use (&$calls): bool {
                ++$calls;

                throw new RuntimeException('private transport details');
            },
            clock: static fn (): int => 1704448800,
            siteName: static fn (): string => 'Example Site',
        );

        self::assertSame('error', $sender->send('one@example.test', 'URL Change Alerts'));
        self::assertSame(1, $calls);
    }

    public function testEachCallMakesItsOwnSingleAttempt(): void
    {
        $calls = 0;
        $sender = new AlertTestMailSender(
            mail: static function (mixed $to, string $subject, string $message) use (&$calls): bool {
                ++$calls;

                return true;
            },
            clock: static fn (): int => 1704448800,
            siteName: static fn (): string => 'Example Site',
        );

        $sender->send('one@example.test', 'Plugin activity email alerts');
        self::assertSame(1, $calls);
        $sender->send('two@example.test', 'Plugin activity email alerts');
        self::assertSame(2, $calls);
    }

    public function testEveryUserVisibleLiteralInTheHelperGoesThroughThePluginTextDomain(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/Security/AlertTestMailSender.php');

        foreach ([
            '[%1$s] Test email: %2$s',
            'Tool: %s',
            'Site: %s',
            'Date: %s',
            "This is a test message sent from the plugin's tools page. Acceptance by the mail transport does not prove delivery.",
        ] as $literal) {
            $pattern = '/__\(\s*["\']' . preg_quote($literal, '/') . '["\']\s*,\s*[\'"]cerrojo-security-toolkit[\'"]\s*\)/';
            self::assertMatchesRegularExpression($pattern, $source, $literal);
        }
    }
}
