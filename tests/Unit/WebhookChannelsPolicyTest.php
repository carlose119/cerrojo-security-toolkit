<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use BastionSecurityWP\Security\WebhookChannelsPolicy;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class WebhookChannelsPolicyTest extends TestCase
{
    private const SLACK_URL = 'https://hooks.slack.com/services/test-hook/placeholder/not-a-real-webhook';
    private const DISCORD_URL = 'https://discord.com/api/webhooks/test-hook/placeholder';
    private const JSON_URL = 'https://monitor.example.test/hooks/cerrojo';
    private const TELEGRAM_CHAT = '-1001234567890';
    private const TELEGRAM_TOKEN = '7:placeholder_token_value_test';

    public function testDefaultsAreDisabledWithNoChannelsAndZeroCounts(): void
    {
        $harness = $this->policy();

        self::assertSame('bastion_security_wp_webhook_channels', WebhookChannelsPolicy::OPTION_NAME);
        self::assertSame(
            ['schema' => 1, 'enabled' => false, 'channels' => []],
            $harness['policy']->state(),
        );
        self::assertFalse($harness['policy']->isEnabled());
        self::assertSame(
            ['slack' => 0, 'discord' => 0, 'telegram' => 0, 'json' => 0],
            $harness['policy']->describe(),
        );
    }

    public function testValidLinesForEveryTypeAreTrimmedNormalizedAndStoredTogether(): void
    {
        $harness = $this->policy();
        $lines = implode("\n", [
            '  slack | ' . self::SLACK_URL . '  ',
            '',
            'discord | ' . self::DISCORD_URL . ' | ',
            'json | ' . self::JSON_URL,
            'telegram | ' . self::TELEGRAM_CHAT . ' | ' . self::TELEGRAM_TOKEN . ' ',
            '   ',
        ]);

        self::assertSame('saved', $harness['policy']->setConfiguration(true, $lines));

        $expected = [
            'schema' => 1,
            'enabled' => true,
            'channels' => [
                ['type' => 'slack', 'target' => self::SLACK_URL, 'credential' => ''],
                ['type' => 'discord', 'target' => self::DISCORD_URL, 'credential' => ''],
                ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
                ['type' => 'telegram', 'target' => self::TELEGRAM_CHAT, 'credential' => self::TELEGRAM_TOKEN],
            ],
        ];
        self::assertSame($expected, $harness['option']);
        self::assertSame($expected, $harness['policy']->state());
        self::assertTrue($harness['policy']->isEnabled());
        self::assertSame(
            ['slack' => 1, 'discord' => 1, 'telegram' => 1, 'json' => 1],
            $harness['policy']->describe(),
        );
        $counts = json_encode($harness['policy']->describe(), JSON_THROW_ON_ERROR);
        foreach ([self::SLACK_URL, self::DISCORD_URL, self::JSON_URL, self::TELEGRAM_CHAT, self::TELEGRAM_TOKEN] as $secret) {
            self::assertStringNotContainsString($secret, $counts);
        }
    }

    public function testEachTypeRejectsInvalidTargetsSchemesCredentialsAndBoundsWithoutWriting(): void
    {
        $invalidLines = [
            'slack | http://hooks.slack.com/services/x',
            'slack | https://hooks.slack.example.test/services/x',
            'slack | https://hooks.slack.com.evil.test/services/x',
            'slack | https://user@hooks.slack.com/services/x',
            'slack | ' . self::SLACK_URL . ' | unexpected',
            'slack | https://hooks.slack.com/' . str_repeat('a', 500),
            'discord | http://discord.com/api/webhooks/1/abc',
            'discord | https://discord.com/channels/1/abc',
            'discord | https://discord.com/api/webhooks',
            'discord | https://evil.test/api/webhooks/1/abc',
            'discord | ' . self::DISCORD_URL . ' | unexpected',
            'json | http://monitor.example.test/hook',
            'json | https://',
            'json | ftp://monitor.example.test/hook',
            'json | ' . self::JSON_URL . ' | unexpected',
            'json | https://monitor.example.test/' . str_repeat('a', 500),
            'telegram | abc | ' . self::TELEGRAM_TOKEN,
            'telegram | @bad-chat! | ' . self::TELEGRAM_TOKEN,
            'telegram | 123456789012345678901 | ' . self::TELEGRAM_TOKEN,
            'telegram | 123 | not-a-token',
            'telegram | 123 | 123456789:short',
            'telegram | 123 |',
            'slack | ' . self::SLACK_URL . ' | extra | field',
            'slack',
            'unknown | ' . self::SLACK_URL,
        ];

        foreach ($invalidLines as $line) {
            $harness = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => [
                ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
            ]]);
            $before = $harness['option'];

            self::assertSame('invalid_channels', $harness['policy']->setConfiguration(true, $line), $line);
            self::assertSame($before, $harness['option'], $line);
            self::assertSame(0, $harness['writes'], $line);
        }
    }

    public function testMalformedEnabledOrLinesArgumentsAreRefusedFailClosed(): void
    {
        foreach ([
            ['1', 'json | ' . self::JSON_URL],
            [true, ['json | ' . self::JSON_URL]],
            [null, 'json | ' . self::JSON_URL],
        ] as [$enabled, $lines]) {
            $harness = $this->policy();

            self::assertSame('invalid_channels', $harness['policy']->setConfiguration($enabled, $lines));
            self::assertSame(0, $harness['writes']);
            self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => []], $harness['option']);
        }
    }

    public function testAtMostEightChannelsAreAccepted(): void
    {
        $eight = implode("\n", array_map(
            static fn (int $index): string => 'json | https://monitor.example.test/hook' . $index,
            range(1, 8),
        ));
        $nine = $eight . "\njson | https://monitor.example.test/hook9";

        $harness = $this->policy();
        self::assertSame('saved', $harness['policy']->setConfiguration(true, $eight));
        self::assertCount(8, $harness['option']['channels']);

        $rejected = $this->policy();
        self::assertSame('invalid_channels', $rejected['policy']->setConfiguration(true, $nine));
        self::assertSame(0, $rejected['writes']);
    }

    public function testSaveReplacesTheWholeListAndIdenticalSavesAreUnchanged(): void
    {
        $harness = $this->policy();

        self::assertSame('saved', $harness['policy']->setConfiguration(true, 'json | ' . self::JSON_URL));
        self::assertSame('unchanged', $harness['policy']->setConfiguration(true, 'json | ' . self::JSON_URL));
        self::assertSame(1, $harness['writes']);

        self::assertSame('saved', $harness['policy']->setConfiguration(true, 'telegram | ' . self::TELEGRAM_CHAT . ' | ' . self::TELEGRAM_TOKEN));
        self::assertSame([
            'schema' => 1,
            'enabled' => true,
            'channels' => [
                ['type' => 'telegram', 'target' => self::TELEGRAM_CHAT, 'credential' => self::TELEGRAM_TOKEN],
            ],
        ], $harness['option']);
        self::assertSame(2, $harness['writes']);

        self::assertSame('saved', $harness['policy']->setConfiguration(false, 'telegram | ' . self::TELEGRAM_CHAT . ' | ' . self::TELEGRAM_TOKEN));
        self::assertFalse($harness['option']['enabled']);
    }

    public function testWriteFailureIsReportedAndLeavesTheStoredOptionUntouched(): void
    {
        $harness = $this->policy(writeSucceeds: false);

        self::assertSame('write_failed', $harness['policy']->setConfiguration(true, 'json | ' . self::JSON_URL));
        self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => []], $harness['option']);
        self::assertSame(1, $harness['writes']);
    }

    public function testSetEnabledChangesOnlyTheEnabledFlagAndKeepsTheStoredChannelsByteForByte(): void
    {
        $channels = [[
            'type' => 'json',
            'target' => 'https://monitor.example.test/hooks/a|b"c\\d',
            'credential' => '',
        ]];
        $harness = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => $channels]);

        self::assertSame('updated', $harness['policy']->setEnabled(false));
        self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => $channels], $harness['option']);
        self::assertSame($channels, $harness['policy']->state()['channels']);
        self::assertSame(1, $harness['writes']);

        self::assertSame('unchanged', $harness['policy']->setEnabled(false));
        self::assertSame(1, $harness['writes']);

        self::assertSame('updated', $harness['policy']->setEnabled(true));
        self::assertTrue($harness['option']['enabled']);
        self::assertSame($channels, $harness['option']['channels']);
        self::assertSame(2, $harness['writes']);
    }

    public function testSetEnabledReportsWriteFailureAndThrowWithoutTouchingTheStoredOption(): void
    {
        $option = [
            'schema' => 1,
            'enabled' => true,
            'channels' => [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']],
        ];
        $failed = $this->policy($option, writeSucceeds: false);
        self::assertSame('write_failed', $failed['policy']->setEnabled(false));
        self::assertSame($option, $failed['option']);
        self::assertSame(1, $failed['writes']);

        $throwing = $this->policy($option, writeThrows: true);
        self::assertSame('write_failed', $throwing['policy']->setEnabled(false));
        self::assertSame($option, $throwing['option']);
        self::assertSame(1, $throwing['writes']);
    }

    public function testSetEnabledOnMalformedStoredConfigurationReadsFailClosedAndNeverThrows(): void
    {
        $malformed = ['schema' => 2, 'enabled' => true, 'channels' => [
            ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
        ]];
        $harness = $this->policy($malformed);
        self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => []], $harness['policy']->state());
        self::assertSame('unchanged', $harness['policy']->setEnabled(false));
        self::assertSame(0, $harness['writes']);
        self::assertSame($malformed, $harness['option']);

        $readsThrow = $this->policy($malformed, readThrows: true);
        self::assertSame('unchanged', $readsThrow['policy']->setEnabled(false));
        self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => []], $readsThrow['policy']->state());
        self::assertSame(0, $readsThrow['writes']);
    }

    public function testMalformedStoredConfigurationReadsAsAbsentAndDisabledWithoutThrowing(): void
    {
        $malformed = [
            null,
            'not an array',
            ['schema' => 2, 'enabled' => true, 'channels' => []],
            ['schema' => 1, 'enabled' => 'yes', 'channels' => []],
            ['schema' => 1, 'enabled' => true, 'channels' => 'none'],
            ['schema' => 1, 'enabled' => true, 'channels' => [['type' => 'json', 'target' => 'http://example.test', 'credential' => '']]],
            ['schema' => 1, 'enabled' => true, 'channels' => [['type' => 'slack', 'target' => self::SLACK_URL, 'credential' => 'unexpected']]],
            ['schema' => 1, 'enabled' => true, 'channels' => array_fill(0, 9, ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''])],
            ['schema' => 1, 'enabled' => true, 'channels' => [['type' => 'json', 'target' => self::JSON_URL]]],
        ];

        foreach ($malformed as $stored) {
            $harness = $this->policy($stored);

            self::assertSame(
                ['schema' => 1, 'enabled' => false, 'channels' => []],
                $harness['policy']->state(),
                var_export($stored, true),
            );
            self::assertFalse($harness['policy']->isEnabled());
            self::assertSame('disabled', $harness['policy']->notify('test', 'hello'));
            self::assertSame([], $harness['requests']);
        }

        $throwing = $this->policy(readThrows: true);
        self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => []], $throwing['policy']->state());
        self::assertSame('disabled', $throwing['policy']->notify('test', 'hello'));
        self::assertSame([], $throwing['requests']);
    }

    public function testNotifyMakesZeroRequestsWhileDisabledOrWithNoChannels(): void
    {
        $channels = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];

        $disabled = $this->policy(['schema' => 1, 'enabled' => false, 'channels' => $channels]);
        self::assertSame('disabled', $disabled['policy']->notify('file_integrity_tripwire', 'findings'));
        self::assertSame([], $disabled['requests']);

        $noChannels = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => []]);
        self::assertSame('no_channels', $noChannels['policy']->notify('file_integrity_tripwire', 'findings'));
        self::assertSame([], $noChannels['requests']);
    }

    public function testNotifyAttemptsEveryChannelOnceAndReportsSent(): void
    {
        $channels = [
            ['type' => 'slack', 'target' => self::SLACK_URL, 'credential' => ''],
            ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
        ];
        $harness = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => $channels]);

        self::assertSame('sent', $harness['policy']->notify('file_integrity_tripwire', "Changed: plugins/a.php\nAdded: 0"));

        self::assertCount(2, $harness['requests']);
        self::assertSame(self::SLACK_URL, $harness['requests'][0]['url']);
        self::assertSame(self::JSON_URL, $harness['requests'][1]['url']);
        $json = json_decode($harness['requests'][1]['args']['body'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('file_integrity_tripwire', $json['event']);
        self::assertSame("Changed: plugins/a.php\nAdded: 0", $json['text']);
        $slack = json_decode($harness['requests'][0]['args']['body'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame("Changed: plugins/a.php\nAdded: 0", $slack['text']);
    }

    public function testNotifyReportsPartialAndFailedFromPerChannelOutcomes(): void
    {
        $channels = [
            ['type' => 'slack', 'target' => self::SLACK_URL, 'credential' => ''],
            ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
        ];
        $responder = static function (string $url): array {
            return str_contains($url, 'hooks.slack.com')
                ? ['response' => ['code' => 200]]
                : ['response' => ['code' => 500]];
        };

        $partial = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => $channels], responder: $responder);
        self::assertSame('partial', $partial['policy']->notify('plugin_activity', 'hello'));
        self::assertCount(2, $partial['requests']);

        $failed = $this->policy(
            ['schema' => 1, 'enabled' => true, 'channels' => $channels],
            responder: static fn (): array => ['response' => ['code' => 500]],
        );
        self::assertSame('failed', $failed['policy']->notify('plugin_activity', 'hello'));
        self::assertCount(2, $failed['requests'], 'Every configured channel is attempted once, even after a failure.');

        $throws = $this->policy(
            ['schema' => 1, 'enabled' => true, 'channels' => $channels],
            responder: static function (): never {
                throw new RuntimeException('private transport detail');
            },
        );
        self::assertSame('failed', $throws['policy']->notify('plugin_activity', 'hello'));
        self::assertCount(2, $throws['requests']);
    }

    public function testSendTestSendsEventTestToEveryConfiguredChannelWithTheSameOutcomeCodes(): void
    {
        $channels = [
            ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
            ['type' => 'slack', 'target' => self::SLACK_URL, 'credential' => ''],
        ];
        $enabled = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => $channels]);

        self::assertSame('sent', $enabled['policy']->sendTest());
        self::assertCount(2, $enabled['requests']);
        $body = json_decode($enabled['requests'][0]['args']['body'], true, 512, JSON_THROW_ON_ERROR);
        self::assertSame('test', $body['event']);
        self::assertStringContainsString('test', strtolower($body['text']));
        self::assertSame('https://example.test/', $body['site']);
        self::assertSame(1738500006, $body['timestamp']);
        self::assertStringNotContainsString(self::JSON_URL, $body['text']);

        $disabled = $this->policy(['schema' => 1, 'enabled' => false, 'channels' => $channels]);
        self::assertSame('disabled', $disabled['policy']->sendTest());
        self::assertSame([], $disabled['requests']);

        $noChannels = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => []]);
        self::assertSame('no_channels', $noChannels['policy']->sendTest());
        self::assertSame([], $noChannels['requests']);

        $failed = $this->policy(
            ['schema' => 1, 'enabled' => true, 'channels' => $channels],
            responder: static fn (): array => ['response' => ['code' => 500]],
        );
        self::assertSame('failed', $failed['policy']->sendTest());
    }

    public function testNotifyRecordsTheLastAutomaticDeliveryOutcomeAndCounts(): void
    {
        $channels = [
            ['type' => 'slack', 'target' => self::SLACK_URL, 'credential' => ''],
            ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
        ];

        $partial = $this->policy(
            ['schema' => 1, 'enabled' => true, 'channels' => $channels],
            responder: static fn (string $url): array => ['response' => ['code' => str_contains($url, 'hooks.slack.com') ? 200 : 500]],
        );

        self::assertSame('partial', $partial['policy']->notify('plugin_activity', 'hello'));
        self::assertSame(
            ['at' => 1738500006, 'outcome' => 'partial', 'sent' => 1, 'failed' => 1],
            $partial['policy']->lastDelivery()
        );
        self::assertSame(
            ['schema', 'enabled', 'channels', 'last'],
            array_keys($partial['option']),
            'The last record lives inside the existing option under last.'
        );
        self::assertSame($partial['option']['last'], $partial['policy']->lastDelivery());
        self::assertSame(
            ['schema', 'enabled', 'channels'],
            array_keys($partial['policy']->state()),
            'The state shape is unchanged by the last record.'
        );

        $sent = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => $channels]);
        self::assertSame('sent', $sent['policy']->notify('plugin_activity', 'hello'));
        self::assertSame(
            ['at' => 1738500006, 'outcome' => 'sent', 'sent' => 2, 'failed' => 0],
            $sent['policy']->lastDelivery()
        );

        $failed = $this->policy(
            ['schema' => 1, 'enabled' => true, 'channels' => $channels],
            responder: static fn (): array => ['response' => ['code' => 500]],
        );
        self::assertSame('failed', $failed['policy']->notify('plugin_activity', 'hello'));
        self::assertSame(
            ['at' => 1738500006, 'outcome' => 'failed', 'sent' => 0, 'failed' => 2],
            $failed['policy']->lastDelivery()
        );
    }

    public function testNotifySharesOneTimeBudgetAcrossChannelsAndCountsTheRestFailed(): void
    {
        $channels = [
            ['type' => 'json', 'target' => 'https://monitor.example.test/hook1', 'credential' => ''],
            ['type' => 'json', 'target' => 'https://monitor.example.test/hook2', 'credential' => ''],
            ['type' => 'json', 'target' => 'https://monitor.example.test/hook3', 'credential' => ''],
        ];
        $now = 1738500006;
        $harness = $this->policy(
            ['schema' => 1, 'enabled' => true, 'channels' => $channels],
            responder: static function (string $url, array $args) use (&$now): array {
                $now += 8;

                return ['response' => ['code' => 200]];
            },
            clock: static function () use (&$now): int {
                return $now;
            },
        );

        self::assertSame('partial', $harness['policy']->notify('plugin_activity', 'hello'));
        self::assertCount(2, $harness['requests'], 'A channel with less than one second left makes no request.');
        self::assertSame(10, $harness['requests'][0]['args']['timeout']);
        self::assertSame(7, $harness['requests'][1]['args']['timeout'], 'The remaining budget clips the per-request timeout.');
        self::assertSame(
            ['at' => 1738500022, 'outcome' => 'partial', 'sent' => 2, 'failed' => 1],
            $harness['policy']->lastDelivery()
        );
    }

    public function testMalformedLastRecordReadsAsNullWithoutBreakingState(): void
    {
        $channels = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];
        $base = ['schema' => 1, 'enabled' => true, 'channels' => $channels];

        self::assertNull($this->policy($base)['policy']->lastDelivery(), 'An absent last record reads as null.');

        $validLast = ['at' => 1738500006, 'outcome' => 'sent', 'sent' => 1, 'failed' => 0];
        $malformed = [
            'not an array' => 'last',
            'an empty array' => [],
            'missing a key' => ['at' => 1738500006, 'outcome' => 'sent', 'sent' => 1],
            'extra key' => $validLast + ['extra' => true],
            'zero at' => ['at' => 0] + $validLast,
            'non-int at' => ['at' => '1738500006'] + $validLast,
            'unknown outcome' => ['outcome' => 'delivered'] + $validLast,
            'negative sent' => ['sent' => -1] + $validLast,
            'non-int failed' => ['failed' => '0'] + $validLast,
        ];

        foreach ($malformed as $label => $last) {
            $harness = $this->policy($base + ['last' => $last]);

            self::assertSame($base, $harness['policy']->state(), $label . ' must not break state().');
            self::assertNull($harness['policy']->lastDelivery(), $label . ' must read as null.');
            self::assertSame('sent', $harness['policy']->notify('plugin_activity', 'hello'), $label . ' must still deliver.');
            self::assertSame(
                ['at' => 1738500006, 'outcome' => 'sent', 'sent' => 1, 'failed' => 0],
                $harness['policy']->lastDelivery(),
                $label . ' must be replaced by the fresh record.'
            );
        }
    }

    public function testSendTestLeavesTheLastAutomaticDeliveryRecordUntouched(): void
    {
        $channels = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];
        $last = ['at' => 1738500001, 'outcome' => 'sent', 'sent' => 1, 'failed' => 0];
        $stored = ['schema' => 1, 'enabled' => true, 'channels' => $channels, 'last' => $last];
        $harness = $this->policy($stored);

        self::assertSame('sent', $harness['policy']->sendTest());
        self::assertSame(0, $harness['writes'], 'Send test writes nothing.');
        self::assertSame($stored, $harness['option']);
        self::assertSame($last, $harness['policy']->lastDelivery());

        $absent = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => $channels]);
        self::assertSame('sent', $absent['policy']->sendTest());
        self::assertSame(0, $absent['writes']);
        self::assertNull($absent['policy']->lastDelivery(), 'Send test never records a last automatic delivery.');
    }

    public function testDisabledAndNoChannelNotificationsRecordNoLastDelivery(): void
    {
        $channels = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];

        $disabled = $this->policy(['schema' => 1, 'enabled' => false, 'channels' => $channels]);
        self::assertSame('disabled', $disabled['policy']->notify('plugin_activity', 'hello'));
        self::assertSame(0, $disabled['writes']);
        self::assertNull($disabled['policy']->lastDelivery());

        $none = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => []]);
        self::assertSame('no_channels', $none['policy']->notify('plugin_activity', 'hello'));
        self::assertSame(0, $none['writes']);
        self::assertNull($none['policy']->lastDelivery());
    }

    public function testAFailingLastRecordWriteNeverChangesTheDeliveryOutcome(): void
    {
        $channels = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];
        $harness = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => $channels], writeSucceeds: false);

        self::assertSame('sent', $harness['policy']->notify('plugin_activity', 'hello'));
        self::assertSame(1, $harness['writes']);
        self::assertNull($harness['policy']->lastDelivery());

        $throwing = $this->policy(['schema' => 1, 'enabled' => true, 'channels' => $channels], writeThrows: true);
        self::assertSame('sent', $throwing['policy']->notify('plugin_activity', 'hello'));
        self::assertSame(1, $throwing['writes']);
    }

    public function testSetEnabledKeepsTheLastRecordWhileListReplacementOrClearingDropsIt(): void
    {
        $channels = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];
        $last = ['at' => 1738500006, 'outcome' => 'sent', 'sent' => 1, 'failed' => 0];
        $seed = ['schema' => 1, 'enabled' => true, 'channels' => $channels, 'last' => $last];

        $toggle = $this->policy($seed);
        self::assertSame('updated', $toggle['policy']->setEnabled(false));
        self::assertSame(
            ['schema' => 1, 'enabled' => false, 'channels' => $channels, 'last' => $last],
            $toggle['option'],
            'Toggling keeps the last record.'
        );
        self::assertSame($last, $toggle['policy']->lastDelivery());
        self::assertSame('updated', $toggle['policy']->setEnabled(true));
        self::assertSame($last, $toggle['policy']->lastDelivery());

        $unchanged = $this->policy($seed);
        self::assertSame('unchanged', $unchanged['policy']->setConfiguration(true, 'json | ' . self::JSON_URL));
        self::assertSame(0, $unchanged['writes']);
        self::assertSame($last, $unchanged['policy']->lastDelivery(), 'An identical save replaces nothing.');

        $replace = $this->policy($seed);
        self::assertSame('saved', $replace['policy']->setConfiguration(true, 'json | https://monitor.example.test/other'));
        self::assertSame(['schema', 'enabled', 'channels'], array_keys($replace['option']), 'Replacing the list drops the last record.');
        self::assertNull($replace['policy']->lastDelivery());

        $clear = $this->policy($seed);
        self::assertSame('saved', $clear['policy']->setConfiguration(false, ''));
        self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => []], $clear['option'], 'Clearing drops the last record.');
        self::assertNull($clear['policy']->lastDelivery());
    }

    public function testAConfigurationSavedDuringDeliveryIsPreservedWithTheLastRecordAttached(): void
    {
        $channels = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];
        $fresh = [
            'schema' => 1,
            'enabled' => true,
            'channels' => [
                ['type' => 'slack', 'target' => self::SLACK_URL, 'credential' => ''],
                ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
            ],
        ];
        $h = $this->racePolicy(
            ['schema' => 1, 'enabled' => true, 'channels' => $channels],
            $fresh,
        );

        self::assertSame('sent', $h['policy']->notify('plugin_activity', 'hello'));
        self::assertSame(
            ['schema', 'enabled', 'channels', 'last'],
            array_keys($h['option']),
            'The write carries the fresh configuration with the last record attached.'
        );
        self::assertSame($fresh['channels'], $h['option']['channels'], 'The channels an administrator saved during the delivery window are preserved.');
        self::assertTrue($h['option']['enabled']);
        self::assertSame(
            ['at' => 1738500006, 'outcome' => 'sent', 'sent' => 1, 'failed' => 0],
            $h['option']['last'],
        );
        self::assertSame(1, $h['writes']);
        self::assertSame($h['option']['last'], $h['policy']->lastDelivery());
    }

    public function testAFreshClearedOrDisabledConfigurationDuringDeliverySkipsTheLastRecordWrite(): void
    {
        $channels = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];
        $freshStates = [
            'disabled during delivery' => ['schema' => 1, 'enabled' => false, 'channels' => $channels],
            'cleared during delivery' => ['schema' => 1, 'enabled' => false, 'channels' => []],
            'channels emptied during delivery' => ['schema' => 1, 'enabled' => true, 'channels' => []],
        ];

        foreach ($freshStates as $label => $fresh) {
            $h = $this->racePolicy(['schema' => 1, 'enabled' => true, 'channels' => $channels], $fresh);

            self::assertSame('sent', $h['policy']->notify('plugin_activity', 'hello'), $label . ' still delivers over the pre-delivery channels.');
            self::assertSame(0, $h['writes'], $label . ': the record write is skipped.');
            self::assertSame($fresh, $h['option'], $label . ': the fresh configuration is left untouched.');
            self::assertNull($h['policy']->lastDelivery(), $label . ': no last record.');
        }
    }

    public function testAFreshMalformedConfigurationDuringDeliverySkipsTheLastRecordWriteWithoutThrowing(): void
    {
        $channels = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];
        foreach ([
            'a string' => 'garbage',
            'wrong schema' => ['schema' => 2, 'enabled' => true, 'channels' => $channels],
            'enabled as string' => ['schema' => 1, 'enabled' => 'yes', 'channels' => $channels],
        ] as $label => $fresh) {
            $h = $this->racePolicy(['schema' => 1, 'enabled' => true, 'channels' => $channels], $fresh);

            self::assertSame('sent', $h['policy']->notify('plugin_activity', 'hello'), $label);
            self::assertSame(0, $h['writes'], $label . ': no write happens over a malformed fresh read.');
            self::assertSame($fresh, $h['option'], $label . ': the malformed value is left untouched.');
            self::assertNull($h['policy']->lastDelivery(), $label . ': reads as absent.');
        }
    }

    /**
     * A harness whose option is mutated by a concurrent administrator save in
     * the middle of the delivery window: the first HTTP request stores the
     * given fresh configuration while the delivery loop is still running.
     *
     * @param array<string, mixed> $option
     * @param array<string, mixed>|string|null $freshOption
     * @return array<string, mixed>
     */
    private function racePolicy(array $option, array|string|null $freshOption): array
    {
        $state = [
            'option' => $option,
            'writes' => 0,
        ];
        $policy = new WebhookChannelsPolicy(
            static function () use (&$state): mixed {
                return $state['option'];
            },
            static function (array $value) use (&$state): bool {
                $state['writes']++;
                $state['option'] = $value;

                return true;
            },
            static function (string $url, array $args) use (&$state, $freshOption): mixed {
                if ($freshOption !== null) {
                    $state['option'] = $freshOption;
                }

                return ['response' => ['code' => 200]];
            },
            static fn (): string => 'https://example.test/',
            static fn (): int => 1738500006,
            static fn (): string => 'Example Site',
        );

        return ['policy' => $policy, 'option' => &$state['option'], 'writes' => &$state['writes']];
    }

    /** @return array<string, mixed> */
    private function &policy(
        mixed $option = ['schema' => 1, 'enabled' => false, 'channels' => []],
        bool $writeSucceeds = true,
        bool $readThrows = false,
        ?callable $responder = null,
        bool $writeThrows = false,
        ?callable $clock = null,
    ): array {
        $state = [
            'option' => $option,
            'writes' => 0,
            'requests' => [],
        ];
        $policy = new WebhookChannelsPolicy(
            static function () use (&$state, $readThrows): mixed {
                if ($readThrows) {
                    throw new RuntimeException('private stored option detail');
                }

                return $state['option'];
            },
            static function (array $value) use (&$state, $writeSucceeds, $writeThrows): bool {
                $state['writes']++;
                if ($writeThrows) {
                    throw new RuntimeException('private write seam detail');
                }
                if (! $writeSucceeds) {
                    return false;
                }
                $state['option'] = $value;

                return true;
            },
            static function (string $url, array $args) use (&$state, $responder): mixed {
                $state['requests'][] = ['url' => $url, 'args' => $args];

                return $responder !== null ? $responder($url, $args) : ['response' => ['code' => 200]];
            },
            static fn (): string => 'https://example.test/',
            $clock ?? static fn (): int => 1738500006,
            static fn (): string => 'Example Site',
        );
        $state['policy'] = $policy;
        $result = [];
        foreach ($state as $key => &$value) {
            $result[$key] =& $value;
        }
        unset($value);

        return $result;
    }
}
