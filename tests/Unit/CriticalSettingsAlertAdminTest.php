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
    if (! function_exists('esc_textarea')) {
        function esc_textarea(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('esc_url')) {
        function esc_url(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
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
    if (! function_exists('date_i18n')) {
        function date_i18n(string $format, ?int $timestamp = null): string { return (new DateTimeImmutable('@' . ($timestamp ?? 0)))->setTimezone(new DateTimeZone('UTC'))->format($format); }
    }
}

namespace BastionSecurityWP\Tests\Unit {
    use BastionSecurityWP\Admin\CriticalSettingsAlertAdmin;
    use BastionSecurityWP\Security\CriticalSettingsAlertPolicy;
    use PHPUnit\Framework\TestCase;

    final class CriticalSettingsAlertAdminTest extends TestCase
    {
        public function testMutationRequiresPostCapabilityExactTargetCommandAndOperationBoundNonce(): void
        {
            foreach ([
                ['GET', true, 'critical_settings_alerts', 'save', true, 'invalid_request'],
                ['POST', false, 'critical_settings_alerts', 'save', true, 'forbidden'],
                ['POST', true, 'wrong', 'save', true, 'invalid_command'],
                ['POST', true, 'critical_settings_alerts', 'toggle', true, 'invalid_command'],
                ['POST', true, 'critical_settings_alerts', 'save', false, 'invalid_nonce'],
            ] as [$method, $authorized, $target, $command, $nonceValid, $notice]) {
                $harness = $this->admin(method: $method, authorized: $authorized, nonceValid: $nonceValid);
                $harness['admin']->handle([
                    'target' => $target,
                    'command' => $command,
                    '_wpnonce' => 'valid',
                    'enabled' => '1',
                    'recipients' => 'alerts@example.test',
                ]);

                self::assertSame(['enabled' => false, 'recipients' => []], $harness['option']);
                self::assertStringContainsString('bastion_critical_settings_alert_notice=' . $notice, $harness['redirects'][0]);
            }
        }

        public function testRequestBoundaryNormalizesStringNoncesAndRejectsMalformedNonceTypesWithoutMutation(): void
    {
        $harness = $this->admin();
        $_POST = ['target' => 'critical_settings_alerts', 'command' => 'save', '_wpnonce' => 'valid\\<ignored>', 'enabled' => '1', 'recipients' => 'alerts@example.test'];
        $harness['admin']->handleRequest();
        self::assertTrue($harness['option']['enabled']);

        $harness = $this->admin();
        $_POST = ['target' => 'critical_settings_alerts', 'command' => 'save', '_wpnonce' => ['valid'], 'enabled' => '1', 'recipients' => 'alerts@example.test'];
        $harness['admin']->handleRequest();
        self::assertSame(['enabled' => false, 'recipients' => []], $harness['option']);
        self::assertSame([], $harness['nonceActions']);
        self::assertStringContainsString('invalid_nonce', $harness['redirects'][0]);
        unset($_POST);
    }

    public function testSaveUsesPolicyOutcomesAndDisablingPreservesRecipients(): void
        {
            $harness = $this->admin();
            $harness['admin']->handle([
                'target' => 'critical_settings_alerts',
                'command' => 'save',
                '_wpnonce' => 'valid',
                'enabled' => '1',
                'recipients' => "First@Example.test\nsecond@example.test",
            ]);
            self::assertSame(['schema_version' => 1, 'enabled' => true, 'recipients' => ['First@Example.test', 'second@example.test']], $harness['option']);
            self::assertStringContainsString('bastion_critical_settings_alert_notice=updated', $harness['redirects'][0]);

            $harness['admin']->handle([
                'target' => 'critical_settings_alerts',
                'command' => 'save',
                '_wpnonce' => 'valid',
                'recipients' => 'replacement@example.test',
            ]);
            self::assertSame(['schema_version' => 1, 'enabled' => false, 'recipients' => ['First@Example.test', 'second@example.test']], $harness['option']);
            self::assertStringContainsString('bastion_critical_settings_alert_notice=updated', $harness['redirects'][1]);
        }

        public function testMalformedPayloadsAndInvalidRecipientsAreRejectedWithoutWrites(): void
        {
            $harness = $this->admin();
            foreach ([
                ['enabled' => ['1'], 'recipients' => 'alerts@example.test', 'notice' => 'invalid_request'],
                ['enabled' => '1', 'recipients' => ['alerts@example.test'], 'notice' => 'invalid_request'],
                ['enabled' => 'unexpected', 'recipients' => 'alerts@example.test', 'notice' => 'invalid_request'],
                ['enabled' => '1', 'recipients' => 'invalid-address', 'notice' => 'invalid_recipients'],
                ['enabled' => '1', 'recipients' => '', 'notice' => 'recipient_required'],
            ] as $case) {
                $harness['admin']->handle([
                    'target' => 'critical_settings_alerts',
                    'command' => 'save',
                    '_wpnonce' => 'valid',
                    'enabled' => $case['enabled'],
                    'recipients' => $case['recipients'],
                ]);
                self::assertStringContainsString('bastion_critical_settings_alert_notice=' . $case['notice'], end($harness['redirects']));
            }
            self::assertSame(['enabled' => false, 'recipients' => []], $harness['option']);
        }

        public function testUiUsesUrlChangeAlertsTitleAndExplainsScopePrivacyAndDeliveryLimits(): void
        {
            $harness = $this->admin(['schema_version' => 1, 'enabled' => true, 'recipients' => ['one@example.test', 'two@example.test']]);
            ob_start();
            $harness['admin']->renderToolSection('updated');
            $html = (string) ob_get_clean();

            foreach ([
                'URL Change Alerts', 'home', 'siteurl', 'successful local updates', 'Old and new URL values',
                'redacted and bounded', 'two settings', 'two notices', 'one plain-text email per recipient',
                'does not prove delivery', 'current site context', 'no cross-site or network fan-out',
                'Disabled by default', 'does not fall back', '50 recipients', 'Disabling preserves',
            ] as $expected) {
                self::assertStringContainsString($expected, $html, $expected);
            }
            self::assertStringContainsString('name="enabled" value="1" checked', $html);
            self::assertStringContainsString("one@example.test\ntwo@example.test", html_entity_decode($html));
            self::assertStringContainsString('name="action" value="bastion_security_wp_critical_settings_alerts"', $html);
            self::assertStringContainsString('name="target" value="critical_settings_alerts"', $html);
            self::assertStringContainsString('nonce-for-bastion_security_wp_critical_settings_alerts_save', $html);
            self::assertStringContainsString('Send test email', $html);
            self::assertStringContainsString('name="command" value="test"', $html);
            self::assertStringContainsString('nonce-for-bastion_security_wp_critical_settings_alerts_test', $html);
            self::assertStringContainsString('notice notice-success', $html);
            self::assertStringNotContainsString('<script', $html);
            self::assertStringContainsString('<div class="bastion-card bastion-card--tool">', $html);
            self::assertStringContainsString('<div class="bastion-card-header">', $html);
            self::assertStringContainsString('<span class="bastion-icon-chip"', $html);
            self::assertStringContainsString('<h2>URL Change Alerts</h2>', $html);
            self::assertStringContainsString('class="bastion-pill bastion-pill--good">Enabled</span>', $html);
            self::assertStringNotContainsString('Status:', $html, 'The status sentence is collapsed into the header pill.');
            self::assertStringContainsString('class="bastion-card-subtitle"', $html);
            self::assertStringContainsString('class="bastion-card bastion-form-card"', $html);
            self::assertStringContainsString('class="bastion-form-row"', $html);
            self::assertStringContainsString('class="bastion-checkbox"', $html);
        }

        public function testRedirectAndNoticesAreDedicatedAllowlistedAndAccuratelyClassified(): void
        {
            $harness = $this->admin();
            $harness['admin']->handle([
                'target' => 'critical_settings_alerts',
                'command' => 'save',
                '_wpnonce' => 'valid',
                'recipients' => '',
            ]);
            self::assertSame(
                'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=hardening&bastion_critical_settings_alert_notice=unchanged#bastion-critical-settings-alerts',
                $harness['redirects'][0],
            );
            self::assertSame(['bastion_security_wp_critical_settings_alerts_save'], $harness['nonceActions']);
            self::assertSame(1, $harness['terminations']);

            foreach ([
                'updated' => 'success', 'unchanged' => 'info', 'accepted' => 'success',
                'invalid_recipients' => 'warning', 'recipient_required' => 'warning',
                'not_accepted' => 'warning', 'no_recipients' => 'warning',
                'invalid_request' => 'error', 'invalid_nonce' => 'error',
                'invalid_command' => 'error', 'forbidden' => 'error', 'write_failed' => 'error',
                'error' => 'error',
            ] as $notice => $severity) {
                ob_start();
                $harness['admin']->renderToolSection($notice);
                self::assertStringContainsString('notice notice-' . $severity, (string) ob_get_clean(), $notice);
            }

            ob_start();
            $harness['admin']->renderToolSection('private-error-details');
            self::assertStringNotContainsString('private-error-details', (string) ob_get_clean());
        }

        public function testLastSendOutcomeLineRendersEachResultClassWithItsRecordedDate(): void
        {
            $at = 1704448800; // 2024-01-05 10:00:00 UTC
            $date = '2024-01-05 10:00:00 UTC';
            $cases = [
                [
                    ['schema_version' => 1, 'result' => 'accepted', 'at' => $at, 'accepted' => 1, 'refused' => 0, 'errored' => 0],
                    ['one@example.test'],
                    "Most recent alert attempt: the mail transport accepted the message (recorded $date). This is not proof that the message reached its destination.",
                ],
                [
                    ['schema_version' => 1, 'result' => 'refused', 'at' => $at, 'accepted' => 0, 'refused' => 1, 'errored' => 0],
                    ['one@example.test'],
                    "Most recent alert attempt: the mail transport did not accept the message (recorded $date). Check the site's mail configuration.",
                ],
                [
                    ['schema_version' => 1, 'result' => 'errored', 'at' => $at, 'accepted' => 0, 'refused' => 0, 'errored' => 1],
                    ['one@example.test'],
                    "Most recent alert attempt: the mail transport raised an error (recorded $date).",
                ],
                [
                    ['schema_version' => 1, 'result' => 'mixed', 'at' => $at, 'accepted' => 1, 'refused' => 1, 'errored' => 0],
                    ['one@example.test', 'two@example.test'],
                    "Most recent alert attempt: the cycle had mixed outcomes (recorded $date): 1 accepted, 1 refused, 0 errored.",
                ],
            ];
            foreach ($cases as [$record, $recipients, $expected]) {
                $harness = $this->admin(['schema_version' => 1, 'enabled' => true, 'recipients' => $recipients], result: $record);
                ob_start();
                $harness['admin']->renderToolSection();
                $html = (string) ob_get_clean();

                self::assertStringContainsString($expected, html_entity_decode($html), $expected);
                self::assertStringContainsString($date, $html);
            }
        }

        public function testNothingStoredOutcomeRecordRendersTheNoAttemptLineWithoutInjectableMarkup(): void
        {
            $harness = $this->admin(['schema_version' => 1, 'enabled' => true, 'recipients' => ['one@example.test']], result: null);
            ob_start();
            $harness['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('Most recent alert attempt: none has been observed yet.', $html);
        }

        public function testStoredButUnvalidatableOutcomeRecordRendersTheUnvalidatedLineWithoutInjectableMarkup(): void
        {
            $unvalidatableRecords = [
                [],
                ['schema_version' => 1, 'result' => '<script>alert(1)</script>', 'at' => 1704448800, 'accepted' => 1, 'refused' => 0, 'errored' => 0],
                ['schema_version' => 1, 'result' => 'accepted', 'at' => '<img src=x onerror=alert(1)>', 'accepted' => 1, 'refused' => 0, 'errored' => 0],
                ['schema_version' => 1, 'result' => 'accepted', 'at' => 1704448800, 'accepted' => 5, 'refused' => 0, 'errored' => 0],
            ];
            foreach ($unvalidatableRecords as $result) {
                $harness = $this->admin(['schema_version' => 1, 'enabled' => true, 'recipients' => ['one@example.test']], result: $result);
                ob_start();
                $harness['admin']->renderToolSection();
                $html = (string) ob_get_clean();

                self::assertStringContainsString('Most recent alert attempt: a stored result exists, but it is not shown because it could not be validated against the current configuration.', $html, var_export($result, true));
                self::assertStringNotContainsString('none has been observed yet', $html, var_export($result, true));
                self::assertStringNotContainsString('<script', $html);
                self::assertStringNotContainsString('<img', $html);
            }
        }

        public function testRenderingTheOutcomeLinePerformsNoWriteNoOptionUpdateAndNoMessageDispatch(): void
        {
            $record = ['schema_version' => 1, 'result' => 'accepted', 'at' => 1704448800, 'accepted' => 1, 'refused' => 0, 'errored' => 0];
            $harness = $this->admin(['schema_version' => 1, 'enabled' => true, 'recipients' => ['one@example.test']], result: $record);
            ob_start();
            $harness['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('the mail transport accepted the message', $html);
            self::assertSame([], $harness['mailCalls']);
            self::assertSame([], $harness['resultWrites']);
            self::assertSame(['schema_version' => 1, 'enabled' => true, 'recipients' => ['one@example.test']], $harness['option']);
            self::assertSame($record, $harness['resultOption']);
        }

        public function testTestCommandRequiresPostCapabilityTargetAllowlistAndItsOwnNonceWithoutMail(): void
        {
            foreach ([
                ['GET', true, 'critical_settings_alerts', true, 'invalid_request'],
                ['POST', false, 'critical_settings_alerts', true, 'forbidden'],
                ['POST', true, 'wrong', true, 'invalid_command'],
                ['POST', true, 'critical_settings_alerts', false, 'invalid_nonce'],
            ] as [$method, $authorized, $target, $nonceValid, $notice]) {
                $harness = $this->admin(
                    ['schema_version' => 1, 'enabled' => true, 'recipients' => ['alerts@example.test']],
                    method: $method,
                    authorized: $authorized,
                    nonceValid: $nonceValid,
                );
                $harness['admin']->handle([
                    'target' => $target,
                    'command' => 'test',
                    '_wpnonce' => 'valid',
                ]);

                self::assertSame(['schema_version' => 1, 'enabled' => true, 'recipients' => ['alerts@example.test']], $harness['option']);
                self::assertSame([], $harness['mailCalls']);
                self::assertStringContainsString('bastion_critical_settings_alert_notice=' . $notice, $harness['redirects'][0]);
                if ($notice === 'invalid_nonce') {
                    self::assertSame(['bastion_security_wp_critical_settings_alerts_test'], $harness['nonceActions']);
                }
            }
        }

        public function testTestCommandRedirectsWithHonestOutcomeNoticesAndLeavesStoredOutcomeUntouched(): void
        {
            $record = ['schema_version' => 1, 'result' => 'accepted', 'at' => 1704448800, 'accepted' => 1, 'refused' => 0, 'errored' => 0];
            foreach ([
                'no_recipients' => [['schema_version' => 1, 'enabled' => false, 'recipients' => []], true],
                'accepted' => [['schema_version' => 1, 'enabled' => true, 'recipients' => ['one@example.test']], true],
                'not_accepted' => [['schema_version' => 1, 'enabled' => true, 'recipients' => ['one@example.test']], false],
                'error' => [['schema_version' => 1, 'enabled' => true, 'recipients' => ['one@example.test']], 'throw'],
            ] as $notice => [$option, $mailOutcome]) {
                $harness = $this->admin($option, result: $record, mailOutcome: $mailOutcome);
                $harness['admin']->handle([
                    'target' => 'critical_settings_alerts',
                    'command' => 'test',
                    '_wpnonce' => 'valid',
                ]);

                self::assertStringContainsString('bastion_critical_settings_alert_notice=' . $notice, $harness['redirects'][0], $notice);
                self::assertSame(['bastion_security_wp_critical_settings_alerts_test'], $harness['nonceActions'], $notice);
                self::assertSame(1, $harness['terminations'], $notice);
                self::assertSame($notice === 'no_recipients' ? [] : ['one@example.test'], $harness['mailCalls'], $notice);
                self::assertSame($record, $harness['resultOption'], $notice);
                self::assertSame([], $harness['resultWrites'], $notice);
            }
        }

        public function testTestNoticesStateTheDeliveryLimitAndNoRecipientRefusal(): void
        {
            $harness = $this->admin();
            foreach ([
                'accepted' => 'Acceptance is not proof that the message reached its destination',
                'not_accepted' => 'did not accept the message',
                'error' => 'raised an error',
                'no_recipients' => 'Add and save at least one valid recipient first',
            ] as $notice => $fragment) {
                ob_start();
                $harness['admin']->renderToolSection($notice);
                $html = (string) ob_get_clean();

                self::assertStringContainsString($fragment, html_entity_decode($html), $notice);
            }
        }

        /** @return array<string, mixed> */
        private function &admin(
            ?array $option = null,
            string $method = 'POST',
            bool $authorized = true,
            bool $nonceValid = true,
            ?array $result = null,
            mixed $mailOutcome = true,
        ): array {
            $state = [
                'option' => $option ?? ['enabled' => false, 'recipients' => []],
                'redirects' => [],
                'nonceActions' => [],
                'terminations' => 0,
                'resultOption' => $result,
                'mailCalls' => [],
                'resultWrites' => [],
            ];
            $policy = new CriticalSettingsAlertPolicy(
                static function () use (&$state): mixed { return $state['option']; },
                static function (array $value) use (&$state): bool { $state['option'] = $value; return true; },
                static fn (string $email): bool => filter_var($email, FILTER_VALIDATE_EMAIL) !== false,
                static function (string $to, string $subject, string $message, array $headers = []) use (&$state, $mailOutcome): bool {
                    $state['mailCalls'][] = $to;
                    if ($mailOutcome === 'throw') {
                        throw new \RuntimeException('transport details');
                    }
                    return $mailOutcome === true;
                },
                static fn (): string => 'Example Site',
                null,
                null,
                null,
                static function () use (&$state): mixed { return $state['resultOption']; },
                static function (array $record) use (&$state): bool { $state['resultWrites'][] = $record; return true; },
            );
            $admin = new CriticalSettingsAlertAdmin(
                $policy,
                static fn (string $capability): bool => $authorized && $capability === 'manage_options',
                static function (string $nonce, string $action) use (&$state, $nonceValid): bool {
                    $state['nonceActions'][] = $action;
                    return $nonceValid && $nonce === 'valid';
                },
                static function (string $url) use (&$state): bool { $state['redirects'][] = $url; return true; },
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static function () use (&$state): void { $state['terminations']++; },
                static fn (): string => $method,
            );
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
