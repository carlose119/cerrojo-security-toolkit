<?php

declare(strict_types=1);

namespace {
    if (! function_exists('__')) {
        function __(string $text, string $domain = 'default'): string { return $text; }
    }
    if (! function_exists('esc_html')) {
        function esc_html(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('esc_html__')) {
        function esc_html__(string $value, string $domain): string { return esc_html($value); }
    }
    if (! function_exists('esc_attr')) {
        function esc_attr(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('esc_url')) {
        function esc_url(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('esc_textarea')) {
        function esc_textarea(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('wp_nonce_field')) {
        function wp_nonce_field(string $action): void { echo '<input type="hidden" name="_wpnonce" value="nonce-for-' . esc_attr($action) . '">'; }
    }
    if (! function_exists('submit_button')) {
        function submit_button(string $label): void { echo '<button type="submit">' . esc_html($label) . '</button>'; }
    }
    if (! function_exists('wp_unslash')) {
        function wp_unslash(string $value): string { return stripslashes($value); }
    }
    if (! function_exists('sanitize_text_field')) {
        function sanitize_text_field(string $value): string { return trim(strip_tags($value)); }
    }
}

namespace BastionSecurityWP\Tests\Unit {
    use BastionSecurityWP\Admin\WebhookChannelsAdmin;
    use BastionSecurityWP\Security\WebhookChannelsPolicy;
    use PHPUnit\Framework\TestCase;

    final class WebhookChannelsAdminTest extends TestCase
    {
        private const SLACK_URL = 'https://hooks.slack.com/services/test-hook/placeholder/not-a-real-webhook';
        private const JSON_URL = 'https://monitor.example.test/hooks/cerrojo';
        private const TELEGRAM_CHAT = '-1001234567890';
        private const TELEGRAM_TOKEN = '7:placeholder_token_value_test';

        protected function tearDown(): void
        {
            unset($_POST);
        }

        public function testConstantsAndNonceActionFollowTheAdminConventions(): void
        {
            self::assertSame('bastion_security_wp_webhook_channels', WebhookChannelsAdmin::POST_ACTION);
            self::assertSame('webhook_channels', WebhookChannelsAdmin::TARGET);
            self::assertSame('bastion_webhook_channels_notice', WebhookChannelsAdmin::NOTICE_QUERY);
            self::assertSame(
                'bastion_security_wp_webhook_channels:webhook_channels:save',
                WebhookChannelsAdmin::nonceAction('save'),
            );
            self::assertSame(
                'bastion_security_wp_webhook_channels:webhook_channels:test',
                WebhookChannelsAdmin::nonceAction('test'),
            );
            self::assertSame(
                'bastion_security_wp_webhook_channels:webhook_channels:clear',
                WebhookChannelsAdmin::nonceAction('clear'),
            );
        }

        public function testCapabilityTargetCommandAndOperationBoundNoncesGateBothCommands(): void
        {
            foreach ([
                ['GET', true, WebhookChannelsAdmin::TARGET, 'save', true, 'invalid_request'],
                ['POST', false, WebhookChannelsAdmin::TARGET, 'save', true, 'forbidden'],
                ['POST', true, 'wrong', 'save', true, 'invalid_command'],
                ['POST', true, WebhookChannelsAdmin::TARGET, 'delete', true, 'invalid_command'],
                ['POST', true, WebhookChannelsAdmin::TARGET, 'save', false, 'invalid_nonce'],
                ['POST', true, WebhookChannelsAdmin::TARGET, 'test', false, 'invalid_nonce'],
            ] as [$method, $authorized, $target, $command, $nonceValid, $notice]) {
                $harness = $this->admin(method: $method, authorized: $authorized, nonceValid: $nonceValid);
                $before = $harness['option'];
                $harness['admin']->handle([
                    'target' => $target,
                    'command' => $command,
                    '_wpnonce' => 'valid',
                    'enabled' => '1',
                    'channels' => 'json | ' . self::JSON_URL,
                ]);

                self::assertSame($before, $harness['option'], $notice);
                self::assertSame([], $harness['requests'], $notice);
                self::assertSame(0, $harness['writes'], $notice);
                self::assertStringContainsString('bastion_webhook_channels_notice=' . $notice, $harness['redirects'][0]);
            }
        }

        public function testSaveCommandStoresValidConfigurationAndRedirectsToTheHardeningTabAnchor(): void
        {
            $harness = $this->admin();

            $harness['admin']->handle([
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'save',
                '_wpnonce' => 'valid',
                'enabled' => '1',
                'channels' => "slack | " . self::SLACK_URL . "\njson | " . self::JSON_URL,
            ]);

            self::assertSame([
                'schema' => 1,
                'enabled' => true,
                'channels' => [
                    ['type' => 'slack', 'target' => self::SLACK_URL, 'credential' => ''],
                    ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
                ],
            ], $harness['option']);
            self::assertSame(
                ['bastion_security_wp_webhook_channels:webhook_channels:save'],
                $harness['nonceActions'],
            );
            self::assertSame(
                'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=hardening&bastion_webhook_channels_notice=saved#bastion-webhook-channels',
                $harness['redirects'][0],
            );
            self::assertSame(1, $harness['terminations']);
        }

        public function testInvalidSaveAndMalformedPayloadsWriteNothingAndRedirectWithBoundedNotices(): void
        {
            $harness = $this->admin();
            foreach ([
                [['enabled' => '1', 'channels' => 'json | http://monitor.example.test/hook'], 'invalid_channels'],
                [['enabled' => '1', 'channels' => ['json | ' . self::JSON_URL]], 'invalid_request'],
                [['enabled' => ['1'], 'channels' => 'json | ' . self::JSON_URL], 'invalid_request'],
                [['enabled' => 'unexpected', 'channels' => 'json | ' . self::JSON_URL], 'invalid_request'],
            ] as [$payload, $notice]) {
                $payload['target'] = WebhookChannelsAdmin::TARGET;
                $payload['command'] = 'save';
                $payload['_wpnonce'] = 'valid';
                $harness['admin']->handle($payload);

                self::assertStringContainsString('bastion_webhook_channels_notice=' . $notice, end($harness['redirects']));
            }
            self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => []], $harness['option']);
            self::assertSame(0, $harness['writes']);
        }

        public function testWriteFailureRedirectsWithWriteFailed(): void
        {
            $harness = $this->admin(writeSucceeds: false);
            $harness['admin']->handle([
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'save',
                '_wpnonce' => 'valid',
                'enabled' => '1',
                'channels' => 'json | ' . self::JSON_URL,
            ]);

            self::assertStringContainsString('bastion_webhook_channels_notice=write_failed', $harness['redirects'][0]);
            self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => []], $harness['option']);
        }

        public function testHandleRequestUnslashesStringChannelsAndStoresQuotesAndBackslashesLiterally(): void
        {
            $harness = $this->admin();
            $_POST = [
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'save',
                '_wpnonce' => 'valid\\<ignored>',
                'enabled' => '1',
                'channels' => 'json | https://monitor.example.test/hooks/quo\\"te\\\\path',
            ];
            $harness['admin']->handleRequest();
            unset($_POST);

            self::assertSame(
                'https://monitor.example.test/hooks/quo"te\\path',
                $harness['option']['channels'][0]['target'] ?? null,
            );
            self::assertSame(
                ['schema' => 1, 'enabled' => true, 'channels' => [[
                    'type' => 'json',
                    'target' => 'https://monitor.example.test/hooks/quo"te\\path',
                    'credential' => '',
                ]]],
                $harness['option'],
            );
            self::assertStringContainsString('bastion_webhook_channels_notice=saved', $harness['redirects'][0]);
        }

        public function testSavingWithEmptyChannelsTextareaKeepsStoredChannelsAndOnlyAppliesEnabledFlag(): void
        {
            $channels = [
                ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
                ['type' => 'telegram', 'target' => self::TELEGRAM_CHAT, 'credential' => self::TELEGRAM_TOKEN],
            ];
            $harness = $this->admin(['schema' => 1, 'enabled' => false, 'channels' => $channels]);

            $harness['admin']->handle([
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'save',
                '_wpnonce' => 'valid',
                'enabled' => '1',
                'channels' => "  \n\t\n",
            ]);

            self::assertSame(['schema' => 1, 'enabled' => true, 'channels' => $channels], $harness['option']);
            self::assertSame(1, $harness['writes']);
            self::assertStringContainsString('bastion_webhook_channels_notice=updated', $harness['redirects'][0]);

            $harness['admin']->handle([
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'save',
                '_wpnonce' => 'valid',
                'channels' => '',
            ]);

            self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => $channels], $harness['option']);
            self::assertSame(2, $harness['writes']);
        }

        public function testNonEmptyChannelsTextareaReplacesTheStoredList(): void
        {
            $stored = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];
            $harness = $this->admin(['schema' => 1, 'enabled' => true, 'channels' => $stored]);

            $harness['admin']->handle([
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'save',
                '_wpnonce' => 'valid',
                'enabled' => '1',
                'channels' => 'slack | ' . self::SLACK_URL,
            ]);

            self::assertSame([
                'schema' => 1,
                'enabled' => true,
                'channels' => [['type' => 'slack', 'target' => self::SLACK_URL, 'credential' => '']],
            ], $harness['option']);
            self::assertSame(1, $harness['writes']);
            self::assertStringContainsString('bastion_webhook_channels_notice=saved', $harness['redirects'][0]);
        }

        public function testClearRequiresAcknowledgementAndClearsStoredChannelsWhileDisablingDelivery(): void
        {
            $channels = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];
            $seed = ['schema' => 1, 'enabled' => true, 'channels' => $channels];

            foreach ([null, '0', ['1']] as $acknowledgement) {
                $harness = $this->admin($seed);
                $payload = [
                    'target' => WebhookChannelsAdmin::TARGET,
                    'command' => 'clear',
                    '_wpnonce' => 'valid',
                ];
                if ($acknowledgement !== null) {
                    $payload['acknowledgement'] = $acknowledgement;
                }
                $harness['admin']->handle($payload);

                self::assertSame($seed, $harness['option']);
                self::assertSame(0, $harness['writes']);
                self::assertSame([], $harness['requests']);
                self::assertSame(['bastion_security_wp_webhook_channels:webhook_channels:clear'], $harness['nonceActions']);
                self::assertStringContainsString('bastion_webhook_channels_notice=acknowledgement_required', $harness['redirects'][0]);
            }

            $harness = $this->admin($seed);
            $harness['admin']->handle([
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'clear',
                '_wpnonce' => 'valid',
                'acknowledgement' => '1',
            ]);

            self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => []], $harness['option']);
            self::assertSame(1, $harness['writes']);
            self::assertSame([], $harness['requests']);
            self::assertStringContainsString('bastion_webhook_channels_notice=cleared', $harness['redirects'][0]);

            $alreadyClear = $this->admin(['schema' => 1, 'enabled' => false, 'channels' => []]);
            $alreadyClear['admin']->handle([
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'clear',
                '_wpnonce' => 'valid',
                'acknowledgement' => '1',
            ]);
            self::assertSame(0, $alreadyClear['writes']);
            self::assertStringContainsString('bastion_webhook_channels_notice=unchanged', $alreadyClear['redirects'][0]);
        }

        public function testEachCommandRequiresItsOwnNonceIncludingClear(): void
        {
            $seed = ['schema' => 1, 'enabled' => true, 'channels' => [
                ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
            ]];

            foreach (['save', 'test', 'clear'] as $command) {
                foreach (['save', 'test', 'clear'] as $nonceAction) {
                    $harness = $this->admin($seed, validNonceActions: [WebhookChannelsAdmin::nonceAction($nonceAction)]);
                    $payload = [
                        'target' => WebhookChannelsAdmin::TARGET,
                        'command' => $command,
                        '_wpnonce' => 'valid',
                    ];
                    if ($command === 'save') {
                        $payload['enabled'] = '0';
                        $payload['channels'] = '';
                    }
                    if ($command === 'clear') {
                        $payload['acknowledgement'] = '1';
                    }

                    $harness['admin']->handle($payload);

                    self::assertSame([WebhookChannelsAdmin::nonceAction($command)], $harness['nonceActions'], $command . '/' . $nonceAction);
                    if ($command === $nonceAction) {
                        self::assertStringNotContainsString('bastion_webhook_channels_notice=invalid_nonce', $harness['redirects'][0], $command . '/' . $nonceAction);
                    } else {
                        self::assertStringContainsString('bastion_webhook_channels_notice=invalid_nonce', $harness['redirects'][0], $command . '/' . $nonceAction);
                        self::assertSame($seed, $harness['option'], $command . '/' . $nonceAction);
                        self::assertSame(0, $harness['writes'], $command . '/' . $nonceAction);
                        self::assertSame([], $harness['requests'], $command . '/' . $nonceAction);
                    }
                }
            }
        }

        public function testTestCommandUsesItsOwnNonceAndRedirectsWithEveryOutcomeCode(): void
        {
            $channels = [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']];
            foreach ([
                'disabled' => [['schema' => 1, 'enabled' => false, 'channels' => $channels], true],
                'no_channels' => [['schema' => 1, 'enabled' => true, 'channels' => []], true],
                'sent' => [['schema' => 1, 'enabled' => true, 'channels' => $channels], true],
                'failed' => [['schema' => 1, 'enabled' => true, 'channels' => $channels], false],
            ] as $notice => [$option, $accepted]) {
                $harness = $this->admin($option, responder: static fn (): array => ['response' => ['code' => $accepted ? 200 : 500]]);
                $harness['admin']->handle([
                    'target' => WebhookChannelsAdmin::TARGET,
                    'command' => 'test',
                    '_wpnonce' => 'valid',
                ]);

                self::assertStringContainsString('bastion_webhook_channels_notice=' . $notice, $harness['redirects'][0], $notice);
                self::assertSame(['bastion_security_wp_webhook_channels:webhook_channels:test'], $harness['nonceActions'], $notice);
                self::assertSame(1, $harness['terminations'], $notice);
                $expectedRequests = in_array($notice, ['sent', 'failed'], true) ? 1 : 0;
                self::assertCount($expectedRequests, $harness['requests'], $notice);
            }

            $partialChannels = [
                ['type' => 'slack', 'target' => self::SLACK_URL, 'credential' => ''],
                ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
            ];
            $partial = $this->admin(
                ['schema' => 1, 'enabled' => true, 'channels' => $partialChannels],
                responder: static fn (string $url): array => ['response' => ['code' => str_contains($url, 'hooks.slack.com') ? 200 : 500]],
            );
            $partial['admin']->handle([
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'test',
                '_wpnonce' => 'valid',
            ]);
            self::assertStringContainsString('bastion_webhook_channels_notice=partial', $partial['redirects'][0]);
            self::assertCount(2, $partial['requests']);
        }

        public function testHandleRequestRejectsNonStringNonceWithoutMutation(): void
        {
            $harness = $this->admin();
            $_POST = [
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'save',
                '_wpnonce' => ['valid'],
                'enabled' => '1',
                'channels' => 'json | ' . self::JSON_URL,
            ];
            $harness['admin']->handleRequest();

            self::assertSame(['schema' => 1, 'enabled' => false, 'channels' => []], $harness['option']);
            self::assertSame([], $harness['nonceActions']);
            self::assertStringContainsString('invalid_nonce', $harness['redirects'][0]);
        }

        public function testPanelRendersDesignSystemControlsCountsLimitsAndNeverEchoesStoredTargetsOrTokens(): void
        {
            $harness = $this->admin([
                'schema' => 1,
                'enabled' => true,
                'channels' => [
                    ['type' => 'slack', 'target' => self::SLACK_URL, 'credential' => ''],
                    ['type' => 'json', 'target' => self::JSON_URL, 'credential' => ''],
                    ['type' => 'telegram', 'target' => self::TELEGRAM_CHAT, 'credential' => self::TELEGRAM_TOKEN],
                ],
            ]);

            ob_start();
            $harness['admin']->renderToolSection('saved');
            $html = (string) ob_get_clean();

            self::assertStringContainsString('<section id="bastion-webhook-channels"', $html);
            self::assertStringContainsString('bastion-card bastion-card--tool', $html);
            self::assertStringContainsString('bastion-card bastion-form-card', $html);
            self::assertStringContainsString('bastion-icon-chip', $html);
            self::assertStringContainsString('<h2>Webhook channels</h2>', $html);
            self::assertStringContainsString('class="bastion-pill bastion-pill--good">Enabled</span>', $html);
            self::assertStringContainsString('name="enabled" value="1" checked', $html);
            self::assertStringContainsString('name="channels"', $html);
            self::assertStringContainsString('class="bastion-form-row"', $html);
            self::assertStringContainsString('class="bastion-checkbox"', $html);
            self::assertStringContainsString('Save webhook channel settings', $html);
            self::assertStringContainsString('Send test', $html);
            self::assertStringContainsString('Clear stored webhook channels', $html);
            self::assertStringContainsString('name="command" value="save"', $html);
            self::assertStringContainsString('name="command" value="test"', $html);
            self::assertStringContainsString('name="command" value="clear"', $html);
            self::assertStringContainsString('nonce-for-bastion_security_wp_webhook_channels:webhook_channels:save', $html);
            self::assertStringContainsString('nonce-for-bastion_security_wp_webhook_channels:webhook_channels:test', $html);
            self::assertStringContainsString('nonce-for-bastion_security_wp_webhook_channels:webhook_channels:clear', $html);
            self::assertStringContainsString('name="acknowledgement" value="1"', $html);
            self::assertStringContainsString('leaving it empty keeps the stored channels', $html);
            self::assertStringContainsString('I understand that clearing removes every stored webhook channel and disables webhook delivery', $html);
            self::assertStringContainsString('notice notice-success bastion-notice', $html);
            self::assertStringContainsString('Slack: 1', $html);
            self::assertStringContainsString('Discord: 0', $html);
            self::assertStringContainsString('Telegram: 1', $html);
            self::assertStringContainsString('JSON: 1', $html);
            foreach ([
                'one POST attempt per channel',
                '10 s timeout',
                'no retries',
                '2xx answer means the endpoint accepted the request, not that a person read it',
                'event summary',
                'may include file paths',
                'never displayed',
                'Nothing is sent while disabled',
            ] as $copy) {
                self::assertStringContainsString($copy, $html, $copy);
            }
            self::assertStringNotContainsString(self::SLACK_URL, $html);
            self::assertStringNotContainsString(self::JSON_URL, $html);
            self::assertStringNotContainsString(self::TELEGRAM_CHAT, $html);
            self::assertStringNotContainsString(self::TELEGRAM_TOKEN, $html);
            self::assertStringNotContainsString('monitor.example.test', $html);
            self::assertStringNotContainsString('<script', $html);
        }

        public function testDisabledPanelShowsNeutralPillAndNoStoredCountsEcho(): void
        {
            $harness = $this->admin();

            ob_start();
            $harness['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('class="bastion-pill bastion-pill--neutral">Disabled</span>', $html);
            self::assertStringNotContainsString('checked', $html);
            self::assertStringContainsString('Slack: 0', $html);
            self::assertSame([], $harness['requests']);
        }

        public function testNoticesAreAllowlistedWithAccurateSeveritiesAndUnknownNoticeIsNotEchoed(): void
        {
            $harness = $this->admin();
            foreach ([
                'saved' => 'success',
                'updated' => 'success',
                'cleared' => 'success',
                'sent' => 'success',
                'unchanged' => 'info',
                'disabled' => 'info',
                'acknowledgement_required' => 'warning',
                'partial' => 'warning',
                'no_channels' => 'warning',
                'invalid_channels' => 'warning',
                'failed' => 'error',
                'write_failed' => 'error',
                'invalid_request' => 'error',
                'invalid_nonce' => 'error',
                'invalid_command' => 'error',
                'forbidden' => 'error',
            ] as $notice => $severity) {
                ob_start();
                $harness['admin']->renderToolSection($notice);
                self::assertStringContainsString('notice notice-' . $severity . ' bastion-notice', (string) ob_get_clean(), $notice);
            }

            ob_start();
            $harness['admin']->renderToolSection('private-error-details');
            self::assertStringNotContainsString('private-error-details', (string) ob_get_clean());
        }

        public function testRenderingNeverWritesOrSendsAnything(): void
        {
            $harness = $this->admin([
                'schema' => 1,
                'enabled' => true,
                'channels' => [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']],
            ]);

            ob_start();
            $harness['admin']->renderToolSection('sent');
            (string) ob_get_clean();

            self::assertSame(0, $harness['writes']);
            self::assertSame([], $harness['requests']);
            self::assertSame([
                'schema' => 1,
                'enabled' => true,
                'channels' => [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']],
            ], $harness['option']);
        }

        public function testAdminWithoutCapabilityRendersNothingAndMutatesNothing(): void
        {
            $harness = $this->admin(authorized: false);

            ob_start();
            $harness['admin']->renderToolSection();
            self::assertSame('', (string) ob_get_clean());

            $harness['admin']->handle([
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'test',
                '_wpnonce' => 'valid',
            ]);
            self::assertSame([], $harness['requests']);
            self::assertStringContainsString('bastion_webhook_channels_notice=forbidden', $harness['redirects'][0]);
        }

        public function testThePanelRendersTheLastAutomaticDeliveryRecordEscaped(): void
        {
            $last = ['at' => 1738500006, 'outcome' => 'partial', 'sent' => 1, 'failed' => 1];
            $option = [
                'schema' => 1,
                'enabled' => true,
                'channels' => [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']],
                'last' => $last,
            ];
            $harness = $this->admin($option, formatDate: static fn (int $timestamp): string => 'DATE-' . (string) $timestamp);

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString(
                'Last automatic webhook delivery: DATE-1738500006 — outcome partial, sent 1, failed 1.',
                $decoded,
                'The panel states the recorded date, outcome and counts.'
            );
            self::assertStringContainsString('The recorded outcome is what this server observed at that time; nothing is retried; a 2xx answer is acceptance, not reading.', $decoded);
            self::assertStringContainsString('nothing is retried', $decoded);
            self::assertStringContainsString('2xx answer is acceptance, not reading', $decoded);
            self::assertSame(0, $harness['writes']);
            self::assertSame([], $harness['requests']);

            $escaped = $this->admin($option, formatDate: static fn (int $timestamp): string => '<script>alert("d")</script>');

            ob_start();
            $escaped['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringNotContainsString('<script>alert', $html, 'The recorded date is escaped.');
            self::assertStringContainsString('&lt;script&gt;alert(&quot;d&quot;)&lt;/script&gt;', $html);
        }

        public function testThePanelStatesWhenNoAutomaticDeliveryWasRecorded(): void
        {
            $harness = $this->admin();

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('No automatic webhook delivery has been recorded yet.', $decoded);
            self::assertStringContainsString('The recorded outcome is what this server observed at that time; nothing is retried; a 2xx answer is acceptance, not reading.', $decoded);
        }

        public function testSendTestLeavesTheStoredLastDeliveryRecordUntouched(): void
        {
            $last = ['at' => 1738500001, 'outcome' => 'sent', 'sent' => 1, 'failed' => 0];
            $option = [
                'schema' => 1,
                'enabled' => true,
                'channels' => [['type' => 'json', 'target' => self::JSON_URL, 'credential' => '']],
                'last' => $last,
            ];
            $harness = $this->admin($option);

            $harness['admin']->handle([
                'target' => WebhookChannelsAdmin::TARGET,
                'command' => 'test',
                '_wpnonce' => 'valid',
            ]);

            self::assertSame($option, $harness['option'], 'Send test leaves the stored last record untouched.');
            self::assertSame(0, $harness['writes']);
            self::assertStringContainsString('bastion_webhook_channels_notice=sent', $harness['redirects'][0]);
        }

        /** @return array<string, mixed> */
        private function &admin(
            ?array $option = null,
            string $method = 'POST',
            bool $authorized = true,
            bool $nonceValid = true,
            bool $writeSucceeds = true,
            ?callable $responder = null,
            ?array $validNonceActions = null,
            ?callable $formatDate = null,
        ): array {
            $state = [
                'option' => $option ?? ['schema' => 1, 'enabled' => false, 'channels' => []],
                'writes' => 0,
                'requests' => [],
                'redirects' => [],
                'nonceActions' => [],
                'terminations' => 0,
            ];
            $policy = new WebhookChannelsPolicy(
                static function () use (&$state): mixed { return $state['option']; },
                static function (array $value) use (&$state, $writeSucceeds): bool {
                    $state['writes']++;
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
                static fn (): int => 1738500006,
                static fn (): string => 'Example Site',
            );
            $admin = new WebhookChannelsAdmin(
                $policy,
                static fn (string $capability): bool => $authorized && $capability === 'manage_options',
                static function (string $nonce, string $action) use (&$state, $nonceValid, $validNonceActions): bool {
                    $state['nonceActions'][] = $action;

                    return $nonceValid && $nonce === 'valid'
                        && ($validNonceActions === null || in_array($action, $validNonceActions, true));
                },
                static fn (string $action): string => '<input type="hidden" name="_wpnonce" value="nonce-for-' . esc_attr($action) . '">',
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static fn (): string => $method,
                static function (string $url) use (&$state): bool {
                    $state['redirects'][] = $url;

                    return true;
                },
                static function () use (&$state): void {
                    $state['terminations']++;
                },
                $formatDate,
            );
            $state['policy'] = $policy;
            $state['admin'] = $admin;
            $result = [];
            foreach ($state as $key => &$value) {
                $result[$key] =& $value;
            }
            unset($value);

            return $result;
        }
    }
}
