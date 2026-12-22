<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use BastionSecurityWP\Security\WebhookSender;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class WebhookSenderTest extends TestCase
{
    private const SLACK = [
        'type' => 'slack',
        'target' => 'https://hooks.slack.com/services/test-hook/placeholder/not-a-real-webhook',
        'credential' => '',
    ];

    private const DISCORD = [
        'type' => 'discord',
        'target' => 'https://discord.com/api/webhooks/test-hook/placeholder',
        'credential' => '',
    ];

    private const JSON = [
        'type' => 'json',
        'target' => 'https://monitor.example.test/hooks/cerrojo',
        'credential' => '',
    ];

    private const TELEGRAM = [
        'type' => 'telegram',
        'target' => '-1001234567890',
        'credential' => '7:placeholder_token_value_test',
    ];

    public function testSlackPostsOneJsonRequestWithTheExpectedArgs(): void
    {
        $calls = [];
        $sender = $this->sender($calls);

        $result = $sender->send(self::SLACK, 'plugin_activity', "Plugin installed\nSite: Example");

        self::assertSame(['outcome' => WebhookSender::ACCEPTED, 'error' => ''], $result);
        self::assertCount(1, $calls);
        self::assertSame(self::SLACK['target'], $calls[0]['url']);
        self::assertSame('POST', $calls[0]['args']['method']);
        self::assertSame(10, $calls[0]['args']['timeout']);
        self::assertSame(0, $calls[0]['args']['redirection']);
        self::assertTrue($calls[0]['args']['sslverify']);
        self::assertSame('application/json', $calls[0]['args']['headers']['Content-Type']);
        self::assertSame('Cerrojo Security Toolkit/9.9.9', $calls[0]['args']['headers']['User-Agent']);
        self::assertSame(['text' => "Plugin installed\nSite: Example"], json_decode($calls[0]['args']['body'], true, 512, JSON_THROW_ON_ERROR));
    }

    public function testDiscordPostsOneJsonContentRequest(): void
    {
        $calls = [];
        $sender = $this->sender($calls);

        $result = $sender->send(self::DISCORD, 'plugin_activity', 'Alert text');

        self::assertSame(WebhookSender::ACCEPTED, $result['outcome']);
        self::assertSame(self::DISCORD['target'], $calls[0]['url']);
        self::assertSame('application/json', $calls[0]['args']['headers']['Content-Type']);
        self::assertSame(['content' => 'Alert text', 'allowed_mentions' => ['parse' => []]], json_decode($calls[0]['args']['body'], true, 512, JSON_THROW_ON_ERROR));
    }

    public function testGenericJsonPostsTheDocumentedShape(): void
    {
        $calls = [];
        $sender = $this->sender($calls);

        $result = $sender->send(self::JSON, 'file_integrity_tripwire', 'Changed plugins/a.php');

        self::assertSame(WebhookSender::ACCEPTED, $result['outcome']);
        self::assertSame(self::JSON['target'], $calls[0]['url']);
        self::assertSame('application/json', $calls[0]['args']['headers']['Content-Type']);
        $body = json_decode($calls[0]['args']['body'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(
            ['source', 'event', 'text', 'site', 'timestamp'],
            array_keys($body),
        );
        self::assertSame('cerrojo-security-toolkit', $body['source']);
        self::assertSame('file_integrity_tripwire', $body['event']);
        self::assertSame('Changed plugins/a.php', $body['text']);
        self::assertSame('https://example.test/', $body['site']);
        self::assertSame(1738500006, $body['timestamp']);
    }

    public function testTelegramPostsTheDocumentedFormToTheBotSendMessageUrl(): void
    {
        $calls = [];
        $sender = $this->sender($calls);

        $result = $sender->send(self::TELEGRAM, 'administrator_account', 'Role granted');

        self::assertSame(WebhookSender::ACCEPTED, $result['outcome']);
        self::assertSame('https://api.telegram.org/bot' . self::TELEGRAM['credential'] . '/sendMessage', $calls[0]['url']);
        self::assertSame('application/x-www-form-urlencoded', $calls[0]['args']['headers']['Content-Type']);
        parse_str($calls[0]['args']['body'], $form);
        self::assertSame(['chat_id' => '-1001234567890', 'text' => 'Role granted'], $form);
    }

    public function testMessageIsTrimmedAndBoundedToAtMost1800Characters(): void
    {
        $calls = [];
        $sender = $this->sender($calls);

        $sender->send(self::SLACK, 'plugin_activity', "  \n" . str_repeat('a', 2500) . "  \n");

        $body = json_decode($calls[0]['args']['body'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame(1800, strlen($body['text']));
        self::assertSame(str_repeat('a', 1800), $body['text']);
    }

    public function testOnlyTwoHundredSeriesStatusesAreAccepted(): void
    {
        foreach ([200, 204, 299] as $status) {
            $calls = [];
            $sender = $this->sender($calls, ['response' => ['code' => $status]]);

            self::assertSame(WebhookSender::ACCEPTED, $sender->send(self::JSON, 'test', 'hello')['outcome'], (string) $status);
        }

        foreach ([199, 300, 400, 500] as $status) {
            $calls = [];
            $sender = $this->sender($calls, ['response' => ['code' => $status, 'message' => 'not ok']]);

            $result = $sender->send(self::JSON, 'test', 'hello');
            self::assertSame(WebhookSender::FAILED, $result['outcome'], (string) $status);
            self::assertStringContainsString((string) $status, $result['error']);
            self::assertStringNotContainsString(self::JSON['target'], $result['error']);
        }
    }

    public function testTransportErrorAndExceptionFailWithASanitizedBoundedError(): void
    {
        $calls = [];
        $wpError = new class {
            public function get_error_message(): string
            {
                return 'cURL error for https://monitor.example.test/hooks/cerrojo: connection refused ' . str_repeat('x', 400);
            }
        };
        $sender = $this->sender($calls, $wpError);

        $result = $sender->send(self::JSON, 'test', 'hello');
        self::assertSame(WebhookSender::FAILED, $result['outcome']);
        self::assertNotSame('', $result['error']);
        self::assertLessThanOrEqual(WebhookSender::MAX_ERROR_LENGTH, strlen($result['error']));
        self::assertStringNotContainsString(self::JSON['target'], $result['error']);
        self::assertStringNotContainsString('monitor.example.test', $result['error']);

        $calls = [];
        $sender = $this->sender($calls, null, static function (): never {
            throw new RuntimeException('boom https://monitor.example.test/hooks/cerrojo');
        });
        $result = $sender->send(self::JSON, 'test', 'hello');
        self::assertSame(WebhookSender::FAILED, $result['outcome']);
        self::assertStringNotContainsString(self::JSON['target'], $result['error']);
    }

    public function testTelegramErrorNeverContainsTheTokenOrTheChatId(): void
    {
        $calls = [];
        $token = self::TELEGRAM['credential'];
        $chatId = self::TELEGRAM['target'];
        $error = new class ($token, $chatId) {
            public function __construct(private readonly string $token, private readonly string $chatId)
            {
            }

            public function get_error_message(): string
            {
                return 'failed posting to https://api.telegram.org/bot' . $this->token . '/sendMessage for chat ' . $this->chatId;
            }
        };
        $sender = $this->sender($calls, $error);

        $result = $sender->send(self::TELEGRAM, 'test', 'hello');

        self::assertSame(WebhookSender::FAILED, $result['outcome']);
        self::assertStringNotContainsString($token, $result['error']);
        self::assertStringNotContainsString($chatId, $result['error']);
        self::assertLessThanOrEqual(WebhookSender::MAX_ERROR_LENGTH, strlen($result['error']));
    }

    public function testTheTotalTimeBudgetClipsTheTimeoutAndSkipsChannelsBeyondIt(): void
    {
        self::assertSame(15, WebhookSender::MAX_TOTAL_SECONDS);
        self::assertSame(10, WebhookSender::TIMEOUT);

        $calls = [];
        $now = 1000.0;
        $sender = $this->sender($calls, clock: static function () use (&$now): float {
            return $now;
        });

        $first = $sender->send(self::SLACK, 'test', 'hello');
        self::assertSame(WebhookSender::ACCEPTED, $first['outcome']);
        self::assertSame(10, $calls[0]['args']['timeout'], 'An ample budget keeps the per-request timeout.');

        $now += 0.5;
        $second = $sender->send(self::JSON, 'test', 'hello');
        self::assertSame(WebhookSender::ACCEPTED, $second['outcome']);
        self::assertSame(10, $calls[1]['args']['timeout'], 'The timeout is never raised above the per-request timeout.');

        $now = 1012.0;
        $third = $sender->send(self::DISCORD, 'test', 'hello');
        self::assertSame(WebhookSender::ACCEPTED, $third['outcome']);
        self::assertSame(3, $calls[2]['args']['timeout'], 'The remaining budget clips the request timeout.');

        $now = 1015.0;
        $fourth = $sender->send(self::SLACK, 'test', 'hello');
        self::assertSame(WebhookSender::FAILED, $fourth['outcome']);
        self::assertSame('budget_exhausted', $fourth['code'] ?? null);
        self::assertCount(3, $calls, 'A channel beyond the budget makes no request.');
    }

    public function testAChannelWithLessThanOneSecondLeftMakesNoRequest(): void
    {
        $calls = [];
        $now = 1000.0;
        $sender = $this->sender($calls, clock: static function () use (&$now): float {
            return $now;
        });

        self::assertSame(WebhookSender::ACCEPTED, $sender->send(self::SLACK, 'test', 'hello')['outcome']);

        $now = 1014.0;
        $atOneSecond = $sender->send(self::JSON, 'test', 'hello');
        self::assertSame(WebhookSender::ACCEPTED, $atOneSecond['outcome']);
        self::assertSame(1, $calls[1]['args']['timeout'], 'A full second left is still one bounded attempt.');

        $now = 1014.5;
        $tooLate = $sender->send(self::DISCORD, 'test', 'hello');
        self::assertSame(WebhookSender::FAILED, $tooLate['outcome']);
        self::assertSame('budget_exhausted', $tooLate['code'] ?? null);
        self::assertCount(2, $calls, 'Less than one second left makes no request.');
    }

    public function testInvalidChannelsAndNonHttpsTargetsMakeNoRequestAndNeverThrow(): void
    {
        $calls = [];
        $sender = $this->sender($calls);

        foreach ([
            ['type' => 'unknown', 'target' => 'https://example.test', 'credential' => ''],
            ['type' => 'json', 'target' => 'http://example.test/hook', 'credential' => ''],
            ['type' => 'telegram', 'target' => '123', 'credential' => ''],
            ['type' => 'slack', 'target' => 'https://hooks.slack.com/services/x', 'credential' => 'secret'],
        ] as $channel) {
            $result = $sender->send($channel, 'test', 'hello');
            self::assertSame(WebhookSender::FAILED, $result['outcome']);
        }

        self::assertSame([], $calls, 'Malformed channels must make no network request.');
    }

    /** @param list<array{url: string, args: array<string, mixed>}> $calls */
    private function sender(array &$calls, mixed $response = null, ?callable $httpPost = null, ?callable $clock = null): WebhookSender
    {
        $httpPost ??= static function (string $url, array $args) use (&$calls, $response): mixed {
            $calls[] = ['url' => $url, 'args' => $args];

            return $response ?? ['response' => ['code' => 200]];
        };

        return new WebhookSender(
            httpPost: $httpPost,
            siteUrl: static fn (): string => 'https://example.test/',
            timestamp: static fn (): int => 1738500006,
            pluginVersion: static fn (): string => '9.9.9',
            clock: $clock,
        );
    }
}
