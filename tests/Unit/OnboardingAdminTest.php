<?php

declare(strict_types=1);

namespace {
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
    if (! function_exists('submit_button')) {
        function submit_button(string $label, string $type = 'primary'): void { echo '<button type="submit" class="button button-' . esc_attr($type) . '">' . esc_html($label) . '</button>'; }
    }
    if (! function_exists('wp_unslash')) {
        function wp_unslash(string $value): string { return stripslashes($value); }
    }
    if (! function_exists('sanitize_text_field')) {
        function sanitize_text_field(string $value): string { return trim(strip_tags($value)); }
    }
}

namespace BastionSecurityWP\Tests\Unit {
    use BastionSecurityWP\Admin\OnboardingAdmin;
    use BastionSecurityWP\FileIntegrityBaseline;
    use BastionSecurityWP\FileIntegrityScanner;
    use BastionSecurityWP\Security\AdministratorAccountAlertPolicy;
    use BastionSecurityWP\Security\CriticalSettingsAlertPolicy;
    use BastionSecurityWP\Security\FileEditorPolicy;
    use BastionSecurityWP\Security\FileIntegrityAlertPolicy;
    use BastionSecurityWP\Security\KnownVulnerabilityAlertPolicy;
    use BastionSecurityWP\Security\LoginProtectionPolicy;
    use BastionSecurityWP\Security\OnboardingPolicy;
    use BastionSecurityWP\Security\PluginActivityAlertPolicy;
    use BastionSecurityWP\Security\RestRouteControlsPolicy;
    use BastionSecurityWP\Security\SecurityHeadersPolicy;
    use BastionSecurityWP\Security\WebhookChannelsPolicy;
    use BastionSecurityWP\Security\XmlRpcPingbackPolicy;
    use Closure;
    use PHPUnit\Framework\TestCase;
    use RuntimeException;

    /**
     * The onboarding quick setup panel: two commands behind capability, exact
     * target, command allowlist and operation-bound nonces; rollback also needs
     * the acknowledgement checkbox; the redirect carries the honest counts in a
     * read-only PRG token; rendering reads state, never writes it, and the copy
     * states what the suggested set does and what rollback keeps.
     */
    final class OnboardingAdminTest extends TestCase
    {
        /** @var array<string, mixed> */
        private array $store = [];

        /** @var array<string, int> */
        private array $writes = [];

        /** @var array<string, int> */
        private array $factoryCalls = [];

        /** @var array<string, mixed> */
        private array $flags = [];

        /** @var list<string> */
        private array $cronCleared = [];

        /** @var list<string> */
        private array $redirects = [];

        /** @var list<string> */
        private array $nonceActions = [];

        private int $terminations = 0;

        public function testConstantsAndNonceActionAreOperationBound(): void
        {
            self::assertSame('bastion_security_wp_onboarding', OnboardingAdmin::POST_ACTION);
            self::assertSame('onboarding', OnboardingAdmin::TARGET);
            self::assertSame('manage_options', OnboardingAdmin::CAPABILITY);
            self::assertSame('bastion_onboarding_notice', OnboardingAdmin::NOTICE_QUERY);
            self::assertSame('bastion_security_wp_onboarding:onboarding:apply', OnboardingAdmin::nonceAction('apply'));
            self::assertSame('bastion_security_wp_onboarding:onboarding:rollback', OnboardingAdmin::nonceAction('rollback'));
        }

        public function testCommandMatrixRefusesWithoutRunningThePolicy(): void
        {
            $seed = $this->enabledSeed();
            $cases = [
                ['GET', true, true, 'onboarding', 'apply', '1', 'invalid_request'],
                ['POST', false, true, 'onboarding', 'apply', '1', 'forbidden'],
                ['POST', true, true, 'other', 'apply', '1', 'invalid_command'],
                ['POST', true, true, 'onboarding', 'save', '1', 'invalid_command'],
                ['POST', true, false, 'onboarding', 'apply', '1', 'invalid_nonce'],
                ['POST', true, false, 'onboarding', 'rollback', '1', 'invalid_nonce'],
            ];

            foreach ($cases as [$method, $authorized, $nonceValid, $target, $command, $acknowledgement, $notice]) {
                $admin = $this->admin(
                    $seed,
                    ['forbid_factories' => ['file_editor', 'login_protection', 'xmlrpc_pingback', 'security_headers', 'rest', 'admin_alert', 'critical_alert', 'plugin_alert', 'tripwire', 'webhooks']],
                    method: $method,
                    authorized: $authorized,
                    nonceValid: $nonceValid,
                );

                $admin->handle([
                    'target' => $target,
                    'command' => $command,
                    '_wpnonce' => 'valid',
                    'acknowledgement' => $acknowledgement,
                ]);

                self::assertSame([self::expectedUrl($notice)], $this->redirects, $notice);
                self::assertSame(1, $this->terminations, $notice);
                self::assertSame($seed, $this->store, $notice . ': a refused request changes nothing.');
                self::assertSame([], $this->factoryCalls, $notice . ': a refused request never reaches a policy.');
                self::assertSame([], $this->writes, $notice . ': a refused request writes nothing.');
            }
        }

        public function testRollbackRequiresTheAcknowledgementAndRefusesWithoutIt(): void
        {
            $seed = $this->enabledSeed();
            $admin = $this->admin($seed);

            $admin->handle([
                'target' => 'onboarding',
                'command' => 'rollback',
                '_wpnonce' => 'valid',
            ]);

            self::assertSame([self::expectedUrl('acknowledgement_required')], $this->redirects);
            self::assertSame(['bastion_security_wp_onboarding:onboarding:rollback'], $this->nonceActions);
            self::assertSame($seed, $this->store, 'A rollback without acknowledgement changes nothing.');
            self::assertSame([], $this->writes);
            self::assertSame(1, $this->terminations);

            $admin = $this->admin($seed);
            $admin->handle([
                'target' => 'onboarding',
                'command' => 'rollback',
                '_wpnonce' => 'valid',
                'acknowledgement' => '0',
            ]);
            self::assertSame([self::expectedUrl('acknowledgement_required')], $this->redirects);
            self::assertSame($seed, $this->store, 'A non-affirmative acknowledgement changes nothing.');
        }

        public function testApplyCommandAppliesOnlyTheSuggestedSetAndRedirectsWithTheExactCounts(): void
        {
            $seed = $this->enabledSeed();
            $seed[FileEditorPolicy::OPTION_NAME] = true;
            $seed[SecurityHeadersPolicy::OPTION_NAME] = true;
            $seed[LoginProtectionPolicy::CONFIG_OPTION] = ['enabled' => false, 'generation' => 1];
            $seed[XmlRpcPingbackPolicy::OPTION_NAME] = false;
            $seed[RestRouteControlsPolicy::OPTION_NAME] = false;
            $seed[AdministratorAccountAlertPolicy::OPTION_NAME] = null;
            $seed[CriticalSettingsAlertPolicy::OPTION_NAME] = null;
            $seed[PluginActivityAlertPolicy::OPTION_NAME] = null;
            $seed[FileIntegrityAlertPolicy::OPTION_NAME] = null;
            $seed[WebhookChannelsPolicy::OPTION_NAME] = null;

            $admin = $this->admin($seed, [
                'forbid_factories' => ['rest', 'admin_alert', 'critical_alert', 'plugin_alert', 'tripwire', 'webhooks'],
            ]);

            $admin->handle([
                'target' => 'onboarding',
                'command' => 'apply',
                '_wpnonce' => 'valid',
            ]);

            self::assertSame([self::expectedUrl('apply_2_2_0')], $this->redirects);
            self::assertSame(['bastion_security_wp_onboarding:onboarding:apply'], $this->nonceActions);
            self::assertSame(1, $this->terminations);
            self::assertTrue($this->store[LoginProtectionPolicy::CONFIG_OPTION]['enabled']);
            self::assertTrue($this->store[XmlRpcPingbackPolicy::OPTION_NAME]);
            self::assertSame(0, $this->writes[FileEditorPolicy::OPTION_NAME] ?? 0, 'An already enabled control is never written again.');
            self::assertSame(0, $this->writes[SecurityHeadersPolicy::OPTION_NAME] ?? 0);
            foreach (['rest', 'admin_alert', 'critical_alert', 'plugin_alert', 'tripwire', 'webhooks'] as $key) {
                self::assertSame(0, $this->factoryCalls[$key] ?? 0, 'Apply never builds ' . $key);
            }
        }

        public function testApplyCommandReportsFailuresInTheRedirectAndRendersAWarning(): void
        {
            $admin = $this->admin([], ['fail_write' => [FileEditorPolicy::OPTION_NAME, SecurityHeadersPolicy::OPTION_NAME]]);

            $admin->handle([
                'target' => 'onboarding',
                'command' => 'apply',
                '_wpnonce' => 'valid',
            ]);

            $token = 'apply_2_0_2_file_editor_lock-security_headers_baseline';
            self::assertSame([self::expectedUrl($token)], $this->redirects);
            self::assertMatchesRegularExpression('/^[a-z0-9_\-]+$/D', $token, 'The redirect token stays sanitize_key-safe.');

            ob_start();
            $admin->renderToolSection($token);
            $html = (string) ob_get_clean();

            self::assertStringContainsString('notice notice-warning bastion-notice', $html);
            self::assertStringContainsString('2 of 4 controls applied', $html);
            self::assertStringContainsString('0 unchanged', $html);
            self::assertStringContainsString('2 failed', $html);
            self::assertStringContainsString('Nothing outside the suggested set was changed', $html);
            self::assertStringContainsString('Failed controls: WordPress file editor lock, HTTP security header baseline.', $html);
        }

        public function testRollbackCommandDisablesEverythingAndRedirectsWithTheExactCounts(): void
        {
            $seed = $this->enabledSeed();
            $admin = $this->admin($seed);
            $keysBefore = array_keys($this->store);

            $admin->handle([
                'target' => 'onboarding',
                'command' => 'rollback',
                '_wpnonce' => 'valid',
                'acknowledgement' => '1',
            ]);

            self::assertSame([self::expectedUrl('rollback_12_0_0')], $this->redirects);
            self::assertSame(['bastion_security_wp_onboarding:onboarding:rollback'], $this->nonceActions);
            self::assertSame(1, $this->terminations);

            self::assertFalse($this->store[FileEditorPolicy::OPTION_NAME]);
            self::assertFalse($this->store[LoginProtectionPolicy::CONFIG_OPTION]['enabled']);
            self::assertFalse($this->store[XmlRpcPingbackPolicy::OPTION_NAME]);
            self::assertFalse($this->store[SecurityHeadersPolicy::OPTION_NAME]);
            self::assertSame([], $this->store[SecurityHeadersPolicy::GROUPS_OPTION_NAME]);
            self::assertSame(['schema_version' => 1, 'rules' => []], $this->store[RestRouteControlsPolicy::OPTION_NAME]);
            self::assertSame(['enabled' => false, 'recipients' => ['admin@example.com']], $this->store[AdministratorAccountAlertPolicy::OPTION_NAME]);
            self::assertSame(['schema_version' => 1, 'enabled' => false, 'recipients' => ['alerts@example.com']], $this->store[CriticalSettingsAlertPolicy::OPTION_NAME]);
            self::assertSame(['enabled' => false, 'recipients' => ['plugins@example.com']], $this->store[PluginActivityAlertPolicy::OPTION_NAME]);
            self::assertSame(
                ['schema' => 1, 'enabled' => false, 'recipients' => ['tripwire@example.com'], 'known' => []],
                $this->store[FileIntegrityAlertPolicy::OPTION_NAME],
            );
            self::assertSame(['plugins', 'themes'], $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME]);
            self::assertSame(
                ['schema' => 1, 'enabled' => false, 'recipients' => ['vulns@example.com'], 'alerted' => ['plugin:demo|uuid-demo'], 'overflow' => 0],
                $this->store[KnownVulnerabilityAlertPolicy::OPTION_NAME],
            );
            self::assertContains(KnownVulnerabilityAlertPolicy::CRON_HOOK, $this->cronCleared);
            self::assertFalse($this->store[WebhookChannelsPolicy::OPTION_NAME]['enabled']);
            self::assertCount(2, $this->store[WebhookChannelsPolicy::OPTION_NAME]['channels']);
            self::assertSame($keysBefore, array_keys($this->store), 'Rollback deletes no option.');

            ob_start();
            $admin->renderToolSection('rollback_12_0_0');
            $html = (string) ob_get_clean();

            self::assertStringContainsString('notice notice-success bastion-notice', $html);
            self::assertStringContainsString('Rollback: 12 changed, 0 unchanged, 0 failed', $html);
            self::assertStringContainsString('Recipients, watched surfaces, baselines, stored results and every stored option were kept', $html);
        }

        public function testRollbackCommandReportsUnchangedAndFailedCounts(): void
        {
            $admin = $this->admin();

            $admin->handle([
                'target' => 'onboarding',
                'command' => 'rollback',
                '_wpnonce' => 'valid',
                'acknowledgement' => '1',
            ]);

            self::assertSame([self::expectedUrl('rollback_0_12_0')], $this->redirects);
            ob_start();
            $admin->renderToolSection('rollback_0_12_0');
            $unchangedHtml = (string) ob_get_clean();
            self::assertStringContainsString('notice notice-success bastion-notice', $unchangedHtml);
            self::assertStringContainsString('Rollback: 0 changed, 12 unchanged, 0 failed', $unchangedHtml);

            $admin = $this->admin($this->enabledSeed(), [
                'fail_write' => [FileEditorPolicy::OPTION_NAME, RestRouteControlsPolicy::OPTION_NAME],
                'throw_write' => [LoginProtectionPolicy::CONFIG_OPTION],
                'throw_factories' => ['webhooks'],
            ]);
            $admin->handle([
                'target' => 'onboarding',
                'command' => 'rollback',
                '_wpnonce' => 'valid',
                'acknowledgement' => '1',
            ]);
            $token = 'rollback_8_0_4_file_editor_lock-login_protection-rest_route_controls-webhook_channels';
            self::assertSame([self::expectedUrl($token)], $this->redirects);
            self::assertMatchesRegularExpression('/^[a-z0-9_\-]+$/D', $token, 'The rollback token stays sanitize_key-safe.');
            ob_start();
            $admin->renderToolSection($token);
            $failedHtml = (string) ob_get_clean();
            self::assertStringContainsString('notice notice-warning bastion-notice', $failedHtml);
            self::assertStringContainsString('Rollback: 8 changed, 0 unchanged, 4 failed', $failedHtml);
            self::assertStringContainsString('Failed controls: WordPress file editor lock, Login Protection, REST Route Controls, Webhook channels.', $failedHtml);
        }

        public function testRenderWithoutCapabilityOutputsNothing(): void
        {
            $admin = $this->admin([], [], authorized: false);

            ob_start();
            $admin->renderToolSection('apply_4_0_0');
            $html = (string) ob_get_clean();

            self::assertSame('', $html);
            self::assertSame([], $this->factoryCalls, 'A refused render reads no policy.');
            self::assertSame([], $this->writes);
        }

        public function testRenderingShowsPillsBothFormsNonceFieldsAndWritesNoState(): void
        {
            $seed = $this->enabledSeed();
            $seed[LoginProtectionPolicy::CONFIG_OPTION] = ['enabled' => false, 'generation' => 3];
            $admin = $this->admin($seed);

            ob_start();
            $admin->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertSame([], $this->writes, 'Rendering writes no option.');
            self::assertSame($seed, $this->store, 'Rendering leaves the stored state untouched.');
            self::assertStringNotContainsString('<script', $html);

            self::assertStringContainsString('<section id="bastion-onboarding" class="bastion-tools bastion-onboarding">', $html);
            self::assertStringContainsString('</section>', $html);
            self::assertStringContainsString('class="bastion-card bastion-card--tool"', $html);
            self::assertStringContainsString('<div class="bastion-card-header">', $html);
            self::assertStringContainsString('<span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-admin-generic"></span></span>', $html);
            self::assertStringContainsString('<h2>Quick setup</h2>', $html);
            self::assertStringContainsString('Diagnostics come first', $html);
            self::assertStringContainsString('review the Cerrojo diagnostics below before changing anything', $html);
            self::assertStringContainsString('only turns on reversible controls', $html);
            self::assertStringContainsString('WordPress file editor lock, Login Protection, XML-RPC Pingback Protection and the HTTP security header baseline', $html);
            self::assertStringContainsString('Alert delivery tools, webhook channels, REST route blocking, the file change tripwire and the known-vulnerability daily check are left to the administrator', $html);

            self::assertStringContainsString('data-control="file_editor_lock"', $html);
            self::assertStringContainsString('data-control="login_protection"', $html);
            self::assertStringContainsString('data-control="xmlrpc_pingback"', $html);
            self::assertStringContainsString('data-control="security_headers_baseline"', $html);
            self::assertStringContainsString('<span class="bastion-pill bastion-pill--good">Enabled</span>', $html);
            self::assertStringContainsString('<span class="bastion-pill bastion-pill--neutral">Disabled</span>', $html);
            self::assertSame(3, substr_count($html, 'bastion-pill--good'), 'Three controls are enabled in this seed.');
            self::assertSame(1, substr_count($html, 'bastion-pill--neutral'), 'One control is disabled in this seed.');

            self::assertStringContainsString('action="https://example.test/wp-admin/admin-post.php"', $html);
            self::assertStringContainsString('name="action" value="bastion_security_wp_onboarding"', $html);
            self::assertStringContainsString('name="target" value="onboarding"', $html);
            self::assertStringContainsString('name="command" value="apply"', $html);
            self::assertStringContainsString('name="command" value="rollback"', $html);
            self::assertSame(2, substr_count($html, '<form '), 'Apply and rollback are two separate forms.');
            self::assertStringContainsString('nonce-for-bastion_security_wp_onboarding:onboarding:apply', $html);
            self::assertStringContainsString('nonce-for-bastion_security_wp_onboarding:onboarding:rollback', $html);
            self::assertSame(2, substr_count($html, 'type="submit"'), 'One submit button per form, no extra submit control.');
            self::assertStringContainsString('>Apply suggested safe configuration</button>', $html);
            self::assertStringContainsString('>Roll back all Cerrojo controls</button>', $html);

            self::assertStringContainsString('class="bastion-checkbox"', $html);
            self::assertStringContainsString('name="acknowledgement" value="1"', $html);
            self::assertStringContainsString('I understand that rolling back disables every Cerrojo control on this site', $html);
            self::assertStringContainsString('while recipients, baselines and stored results are kept', $html);
            self::assertStringContainsString('Recipients, watched surfaces, baselines, stored results and metrics are kept, and no option is deleted', $html);
            self::assertStringContainsString('It never touches WordPress core, other files or other plugins', $html);
            self::assertStringContainsString('class="bastion-card bastion-form-card', $html);
            self::assertStringContainsString('class="bastion-form-row"', $html);
            self::assertSame(substr_count($html, '<div'), substr_count($html, '</div>'), 'The card wrappers are balanced.');
        }

        public function testRenderingEscapesTheFormActionAndRejectsUnknownNotices(): void
        {
            $admin = $this->admin(
                [],
                [],
                adminUrl: static fn (string $path): string => 'https://example.test/wp-admin/' . $path
                    . (str_contains($path, 'admin-post.php') ? '?a=1&b=2' : ''),
            );

            ob_start();
            $admin->renderToolSection('<script>alert(1)</script>');
            $html = (string) ob_get_clean();

            self::assertStringNotContainsString('<script>alert', $html, 'An unknown notice token is never echoed.');
            self::assertStringNotContainsString('notice notice-', $html, 'An unknown notice renders no notice.');
            self::assertStringContainsString('action="https://example.test/wp-admin/admin-post.php?a=1&amp;b=2"', $html, 'The form action goes through esc_url.');
            self::assertStringContainsString('&amp;', $html);
            self::assertSame([], $this->writes);
        }

        public function testNoticeMatrixMessagesAndSeverities(): void
        {
            $cases = [
                'apply_4_0_0' => ['success', ['4 of 4 controls applied', '0 unchanged', '0 failed']],
                'apply_2_2_0' => ['success', ['2 of 4 controls applied', '2 unchanged', '0 failed']],
                'apply_2_1_1' => ['warning', ['2 of 4 controls applied', '1 unchanged', '1 failed']],
                'apply_2_1_1_file_editor_lock' => ['warning', ['2 of 4 controls applied', '1 unchanged', '1 failed', 'Failed controls: WordPress file editor lock.']],
                'apply_0_0_4_login_protection-xmlrpc_pingback-security_headers_baseline-file_editor_lock' => ['warning', ['Failed controls: Login Protection, XML-RPC Pingback Protection, HTTP security header baseline, WordPress file editor lock.']],
                'rollback_11_0_0' => ['success', ['Rollback: 11 changed, 0 unchanged, 0 failed']],
                'rollback_0_11_0' => ['success', ['Rollback: 0 changed, 11 unchanged, 0 failed']],
                'rollback_5_4_2' => ['warning', ['Rollback: 5 changed, 4 unchanged, 2 failed']],
                'rollback_5_4_2_rest_route_controls-webhook_channels' => ['warning', ['Rollback: 5 changed, 4 unchanged, 2 failed', 'Failed controls: REST Route Controls, Webhook channels.']],
                'acknowledgement_required' => ['warning', ['Confirm the acknowledgement before rolling back', 'No change was made']],
                'invalid_request' => ['error', ['malformed or did not use POST', 'No change was made']],
                'invalid_nonce' => ['error', ['could not be verified', 'No change was made']],
                'invalid_command' => ['error', ['onboarding command is not supported', 'No change was made']],
                'forbidden' => ['error', ['You are not allowed to perform this action', 'No change was made']],
            ];

            foreach ($cases as $notice => [$severity, $fragments]) {
                $admin = $this->admin();
                ob_start();
                $admin->renderToolSection($notice);
                $html = (string) ob_get_clean();

                self::assertStringContainsString('notice notice-' . $severity . ' bastion-notice', $html, $notice);
                foreach ($fragments as $fragment) {
                    self::assertStringContainsString($fragment, $html, $notice . ' -> ' . $fragment);
                }
            }

            foreach (['apply_4_0_0', 'apply_2_2_0', 'rollback_11_0_0', 'rollback_0_11_0'] as $zeroFailureToken) {
                $admin = $this->admin();
                ob_start();
                $admin->renderToolSection($zeroFailureToken);
                $zeroHtml = (string) ob_get_clean();
                self::assertStringNotContainsString('Failed controls', $zeroHtml, $zeroFailureToken);
            }

            foreach ([
                'bogus_token',
                'apply_2_1_1_unknown_control',
                'apply_2_1_1_file_editor_lock-unknown_control',
                'apply_4_0_0_file_editor_lock',
                'apply_2_1_1_webhook_channels',
                'rollback_5_4_2_not_a_control',
            ] as $invalidToken) {
                $admin = $this->admin();
                ob_start();
                $admin->renderToolSection($invalidToken);
                $html = (string) ob_get_clean();
                self::assertStringNotContainsString('bastion-notice', $html, $invalidToken);
            }
        }

        public function testFailedKeysValidatePerCommandAndClassifyThroughTheSharedSuccessMap(): void
        {
            $method = new \ReflectionMethod(OnboardingAdmin::class, 'failedKeys');
            $method->setAccessible(true);

            $results = [
                'file_editor_lock' => 'write_failed',
                'login_protection' => 'enabled',
                'webhook_channels' => 'write_failed',
                'rest_route_controls' => 'cleared',
            ];

            self::assertSame(
                ['file_editor_lock'],
                $method->invoke(null, ['results' => $results], 'apply'),
                'An apply token can only name failures of the suggested set; webhook_channels never reaches it.'
            );
            self::assertSame(
                ['file_editor_lock', 'webhook_channels'],
                $method->invoke(null, ['results' => $results], 'rollback'),
                'A rollback token names every failed control the plugin owns.'
            );

            $mixed = [
                'file_editor_lock' => 'reset',
                'login_protection' => 'unavailable',
                'xmlrpc_pingback' => 'code-no-policy-returns-today',
                'security_headers_baseline' => 'saved',
            ];
            self::assertSame(
                ['login_protection', 'xmlrpc_pingback'],
                $method->invoke(null, ['results' => $mixed], 'apply'),
                'The shared closed map classifies codes: known successes are never failures, anything else is.'
            );
        }

        public function testApplyCommandAcceptsSanitizedStringNoncesAndRejectsMalformedTypes(): void
        {
            $admin = $this->admin();
            $_POST = [
                'target' => 'onboarding',
                'command' => 'apply',
                '_wpnonce' => 'valid\\<ignored>',
            ];
            $admin->handleRequest();
            self::assertTrue($this->store[LoginProtectionPolicy::CONFIG_OPTION]['enabled'] ?? false);
            self::assertSame([self::expectedUrl('apply_4_0_0')], $this->redirects);
            unset($_POST);

            $admin = $this->admin($this->enabledSeed(), [
                'forbid_factories' => ['file_editor', 'login_protection', 'xmlrpc_pingback', 'security_headers', 'rest', 'admin_alert', 'critical_alert', 'plugin_alert', 'tripwire', 'webhooks'],
            ]);
            $before = $this->store;
            $_POST = [
                'target' => 'onboarding',
                'command' => 'apply',
                '_wpnonce' => ['valid'],
            ];
            $admin->handleRequest();
            self::assertSame([], $this->nonceActions, 'A malformed nonce type never reaches nonce verification.');
            self::assertSame([], $this->factoryCalls);
            self::assertSame($before, $this->store);
            self::assertSame([self::expectedUrl('invalid_nonce')], $this->redirects);
            unset($_POST);
        }

        private static function expectedUrl(string $notice): string
        {
            return 'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=overview&bastion_onboarding_notice=' . rawurlencode($notice) . '#bastion-onboarding';
        }

        /**
         * @param array<string, mixed> $seed
         * @param array<string, mixed> $flags
         */
        private function admin(
            array $seed = [],
            array $flags = [],
            string $method = 'POST',
            bool $authorized = true,
            bool $nonceValid = true,
            ?callable $adminUrl = null,
        ): OnboardingAdmin {
            $this->store = $seed + [
                FileEditorPolicy::OPTION_NAME => false,
                LoginProtectionPolicy::CONFIG_OPTION => ['enabled' => false, 'generation' => 1],
                XmlRpcPingbackPolicy::OPTION_NAME => false,
                SecurityHeadersPolicy::OPTION_NAME => false,
                SecurityHeadersPolicy::GROUPS_OPTION_NAME => [],
                RestRouteControlsPolicy::OPTION_NAME => false,
                AdministratorAccountAlertPolicy::OPTION_NAME => null,
                CriticalSettingsAlertPolicy::OPTION_NAME => null,
                PluginActivityAlertPolicy::OPTION_NAME => null,
                FileIntegrityAlertPolicy::OPTION_NAME => null,
                FileIntegrityScanner::SURFACES_OPTION_NAME => ['plugins'],
                WebhookChannelsPolicy::OPTION_NAME => null,
                KnownVulnerabilityAlertPolicy::OPTION_NAME => null,
            ];
            $this->writes = [];
            $this->factoryCalls = [];
            $this->flags = $flags;
            $this->redirects = [];
            $this->nonceActions = [];
            $this->terminations = 0;
            $this->cronCleared = [];

            $guard = function (string $key, Closure $factory) use ($flags): Closure {
                return function () use ($key, $factory, $flags): mixed {
                    $this->factoryCalls[$key] = ($this->factoryCalls[$key] ?? 0) + 1;
                    if (in_array($key, $flags['forbid_factories'] ?? [], true)) {
                        throw new RuntimeException('factory forbidden: ' . $key);
                    }
                    if (in_array($key, $flags['throw_factories'] ?? [], true)) {
                        throw new RuntimeException('factory exploded: ' . $key);
                    }

                    return $factory();
                };
            };

            $policy = new OnboardingPolicy(
                fileEditor: $guard('file_editor', fn (): FileEditorPolicy => new FileEditorPolicy(
                    readOption: fn (): bool => (bool) $this->recordRead(FileEditorPolicy::OPTION_NAME),
                    writeOption: fn (bool $value): bool => $this->recordWrite(FileEditorPolicy::OPTION_NAME, $value),
                    isMultisite: static fn (): bool => false,
                    constantState: static fn (): array => ['defined' => false, 'value' => null],
                    defineConstant: static fn (bool $value): bool => true,
                )),
                loginProtection: $guard('login_protection', fn (): LoginProtectionPolicy => new LoginProtectionPolicy(
                    readConfig: fn (): mixed => $this->recordRead(LoginProtectionPolicy::CONFIG_OPTION),
                    writeConfig: fn (array $value): bool => $this->recordWrite(LoginProtectionPolicy::CONFIG_OPTION, $value),
                )),
                xmlrpcPingback: $guard('xmlrpc_pingback', fn (): XmlRpcPingbackPolicy => new XmlRpcPingbackPolicy(
                    readOption: fn (): mixed => $this->recordRead(XmlRpcPingbackPolicy::OPTION_NAME),
                    writeOption: fn (bool $value): bool => $this->recordWrite(XmlRpcPingbackPolicy::OPTION_NAME, $value),
                )),
                securityHeaders: $guard('security_headers', fn (): SecurityHeadersPolicy => new SecurityHeadersPolicy(
                    readOption: fn (): bool => (bool) $this->recordRead(SecurityHeadersPolicy::OPTION_NAME),
                    writeOption: fn (bool $value): bool => $this->recordWrite(SecurityHeadersPolicy::OPTION_NAME, $value),
                    readGroupsOption: fn (): mixed => $this->recordRead(SecurityHeadersPolicy::GROUPS_OPTION_NAME),
                    writeGroupsOption: fn (array $value): bool => $this->recordWrite(SecurityHeadersPolicy::GROUPS_OPTION_NAME, $value),
                )),
                restRouteControls: $guard('rest', fn (): RestRouteControlsPolicy => new RestRouteControlsPolicy(
                    readOption: fn (): mixed => $this->recordRead(RestRouteControlsPolicy::OPTION_NAME),
                    writeOption: fn (array $value): bool => $this->recordWrite(RestRouteControlsPolicy::OPTION_NAME, $value),
                )),
                administratorAccountAlerts: $guard('admin_alert', fn (): AdministratorAccountAlertPolicy => new AdministratorAccountAlertPolicy(
                    readOption: fn (): mixed => $this->recordRead(AdministratorAccountAlertPolicy::OPTION_NAME),
                    writeOption: fn (array $value): bool => $this->recordWrite(AdministratorAccountAlertPolicy::OPTION_NAME, $value),
                    validateEmail: static fn (string $email): bool => filter_var($email, FILTER_VALIDATE_EMAIL) !== false,
                )),
                criticalSettingsAlerts: $guard('critical_alert', fn (): CriticalSettingsAlertPolicy => new CriticalSettingsAlertPolicy(
                    readOption: fn (): mixed => $this->recordRead(CriticalSettingsAlertPolicy::OPTION_NAME),
                    writeOption: fn (array $value): bool => $this->recordWrite(CriticalSettingsAlertPolicy::OPTION_NAME, $value),
                    validateEmail: static fn (string $email): bool => filter_var($email, FILTER_VALIDATE_EMAIL) !== false,
                )),
                pluginActivityAlerts: $guard('plugin_alert', fn (): PluginActivityAlertPolicy => new PluginActivityAlertPolicy(
                    readOption: fn (): mixed => $this->recordRead(PluginActivityAlertPolicy::OPTION_NAME),
                    writeOption: fn (array $value): bool => $this->recordWrite(PluginActivityAlertPolicy::OPTION_NAME, $value),
                    validateEmail: static fn (string $email): bool => filter_var($email, FILTER_VALIDATE_EMAIL) !== false,
                )),
                fileIntegrityAlerts: $guard('tripwire', fn (): FileIntegrityAlertPolicy => new FileIntegrityAlertPolicy(
                    baseline: new FileIntegrityBaseline(),
                    readOption: fn (string $name): mixed => $this->recordRead($name),
                    writeOption: fn (string $name, array $value): bool => $this->recordWrite($name, $value),
                )),
                webhookChannels: $guard('webhooks', fn (): WebhookChannelsPolicy => new WebhookChannelsPolicy(
                    readOption: fn (): mixed => $this->recordRead(WebhookChannelsPolicy::OPTION_NAME),
                    writeOption: fn (array $value): bool => $this->recordWrite(WebhookChannelsPolicy::OPTION_NAME, $value),
                )),
                knownVulnerabilityAlerts: $guard('known', fn (): KnownVulnerabilityAlertPolicy => new KnownVulnerabilityAlertPolicy(
                    readOption: fn (): mixed => $this->recordRead(KnownVulnerabilityAlertPolicy::OPTION_NAME),
                    writeOption: fn (array $value): bool => $this->recordWrite(KnownVulnerabilityAlertPolicy::OPTION_NAME, $value),
                    validateEmail: static fn (string $email): bool => str_contains($email, '@'),
                )),
                cronClear: function (string $hook): bool {
                    $this->cronCleared[] = $hook;

                    return true;
                },
            );

            return new OnboardingAdmin(
                $policy,
                currentUserCan: static fn (string $capability): bool => $authorized && $capability === 'manage_options',
                verifyNonce: function (string $nonce, string $action) use ($nonceValid): bool {
                    $this->nonceActions[] = $action;

                    return $nonceValid && $nonce === 'valid';
                },
                nonceField: static fn (string $action): string => '<input type="hidden" name="_wpnonce" value="nonce-for-' . esc_attr($action) . '">',
                adminUrl: $adminUrl ?? static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                requestMethod: static fn (): string => $method,
                safeRedirect: function (string $url): bool {
                    $this->redirects[] = $url;

                    return true;
                },
                terminate: function (): void {
                    ++$this->terminations;
                },
            );
        }

        /** @return array<string, mixed> */
        private function enabledSeed(): array
        {
            return [
                FileEditorPolicy::OPTION_NAME => true,
                LoginProtectionPolicy::CONFIG_OPTION => ['enabled' => true, 'generation' => 4],
                XmlRpcPingbackPolicy::OPTION_NAME => true,
                SecurityHeadersPolicy::OPTION_NAME => true,
                SecurityHeadersPolicy::GROUPS_OPTION_NAME => ['framing', 'hsts_trial'],
                RestRouteControlsPolicy::OPTION_NAME => [
                    'schema_version' => 1,
                    'rules' => [['method' => 'GET', 'route_pattern' => '/wp/v2/users']],
                ],
                AdministratorAccountAlertPolicy::OPTION_NAME => ['enabled' => true, 'recipients' => ['admin@example.com']],
                CriticalSettingsAlertPolicy::OPTION_NAME => ['schema_version' => 1, 'enabled' => true, 'recipients' => ['alerts@example.com']],
                PluginActivityAlertPolicy::OPTION_NAME => ['enabled' => true, 'recipients' => ['plugins@example.com']],
                FileIntegrityAlertPolicy::OPTION_NAME => ['schema' => 1, 'enabled' => true, 'recipients' => ['tripwire@example.com'], 'known' => []],
                FileIntegrityScanner::SURFACES_OPTION_NAME => ['plugins', 'themes'],
                KnownVulnerabilityAlertPolicy::OPTION_NAME => ['schema' => 1, 'enabled' => true, 'recipients' => ['vulns@example.com'], 'alerted' => ['plugin:demo|uuid-demo'], 'overflow' => 0],
                WebhookChannelsPolicy::OPTION_NAME => [
                    'schema' => 1,
                    'enabled' => true,
                    'channels' => [
                        ['type' => 'slack', 'target' => 'https://hooks.slack.com/services/T/B/X', 'credential' => ''],
                        ['type' => 'telegram', 'target' => '123456789', 'credential' => '12345:AAbbCCddEEffGGhhIIjjKK'],
                    ],
                ],
            ];
        }

        private function recordRead(string $name): mixed
        {
            return $this->store[$name] ?? null;
        }

        private function recordWrite(string $name, mixed $value): bool
        {
            $this->writes[$name] = ($this->writes[$name] ?? 0) + 1;

            if (in_array($name, $this->flags['throw_write'] ?? [], true)) {
                throw new RuntimeException('write exploded for ' . $name);
            }
            if (in_array($name, $this->flags['fail_write'] ?? [], true)) {
                return false;
            }

            $this->store[$name] = $value;

            return true;
        }
    }
}
