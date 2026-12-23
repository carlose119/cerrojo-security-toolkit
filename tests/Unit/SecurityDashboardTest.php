<?php

declare(strict_types=1);

namespace {
    if (! function_exists('esc_html')) {
        function esc_html(string $value): string
        {
            return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
        }
    }

    if (! function_exists('esc_html__')) {
        function esc_html__(string $value, string $domain): string
        {
            return esc_html($value);
        }
    }

    if (! function_exists('esc_attr')) {
        function esc_attr(string $value): string
        {
            return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
        }
    }

    if (! function_exists('esc_textarea')) {
        function esc_textarea(string $value): string
        {
            return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
        }
    }

    if (! function_exists('esc_url')) {
        function esc_url(string $value): string
        {
            return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
        }
    }

    if (! function_exists('wp_nonce_field')) {
        function wp_nonce_field(string $action): void
        {
            echo '<input type="hidden" name="_wpnonce" value="nonce-for-' . esc_attr($action) . '">';
        }
    }

    if (! function_exists('wp_unslash')) {
        function wp_unslash(string $value): string
        {
            return stripslashes($value);
        }
    }

    if (! function_exists('sanitize_text_field')) {
        function sanitize_text_field(string $value): string
        {
            return trim(strip_tags($value));
        }
    }

    if (! function_exists('admin_url')) {
        function admin_url(string $path = ''): string
        {
            return 'https://example.test/wp-admin/' . $path;
        }
    }

    if (! function_exists('add_management_page')) {
        function add_management_page(string $pageTitle, string $menuTitle, string $capability, string $menuSlug, callable $callback): string
        {
            $GLOBALS['bastion_management_page_calls'][] = compact('pageTitle', 'menuTitle', 'capability', 'menuSlug', 'callback');
            $GLOBALS['bastion_admin_page_callbacks'][] = $callback;

            return 'tools_page_' . $menuSlug;
        }
    }

    if (! function_exists('add_menu_page')) {
        function add_menu_page(string $pageTitle, string $menuTitle, string $capability, string $menuSlug, ?callable $callback = null, string $iconUrl = '', ?int $position = null): string
        {
            $GLOBALS['bastion_menu_page_calls'][] = compact('pageTitle', 'menuTitle', 'capability', 'menuSlug', 'callback', 'iconUrl', 'position');
            $GLOBALS['bastion_admin_page_callbacks'][] = $callback;

            return 'toplevel_page_' . $menuSlug;
        }
    }

    if (! function_exists('add_action')) {
        function add_action(string $hook, callable $callback): bool
        {
            $GLOBALS['bastion_admin_hooks'][$hook][] = $callback;

            return true;
        }
    }

    if (! function_exists('plugins_url')) {
        function plugins_url(string $path = '', string $plugin = ''): string
        {
            return 'https://example.test/wp-content/plugins/cerrojo-security-toolkit/' . ltrim($path, '/');
        }
    }

    if (! function_exists('wp_enqueue_style')) {
        function wp_enqueue_style(string $handle, string $src = '', array $deps = [], string|bool|null $ver = false): bool
        {
            $GLOBALS['bastion_enqueued_styles'][] = compact('handle', 'src', 'deps', 'ver');

            return true;
        }
    }

    if (! function_exists('wp_enqueue_script')) {
        function wp_enqueue_script(string $handle, string $src = '', array $deps = [], string|bool|null $ver = false, bool $footer = false): bool
        {
            $GLOBALS['bastion_enqueued_scripts'][] = compact('handle', 'src', 'deps', 'ver', 'footer');

            return true;
        }
    }

    if (! function_exists('wp_localize_script')) {
        function wp_localize_script(string $handle, string $name, array $data): bool
        {
            $GLOBALS['bastion_localized_scripts'][] = compact('handle', 'name', 'data');

            return true;
        }
    }

    if (! function_exists('wp_create_nonce')) {
        function wp_create_nonce(string $action = '-1'): string
        {
            return 'nonce-for-' . $action;
        }
    }

    if (! function_exists('get_file_data')) {
        function get_file_data(string $file, array $headers): array
        {
            return ['Version' => '0.9.4'];
        }
    }

    if (! function_exists('sanitize_key')) {
        function sanitize_key(string $value): string
        {
            return preg_replace('/[^a-z0-9_\-]/', '', strtolower($value)) ?? '';
        }
    }

    if (! function_exists('wp_kses_post')) {
        function wp_kses_post(string $html): string
        {
            return strip_tags($html, '<p><strong><a>');
        }
    }

    if (! function_exists('submit_button')) {
        function submit_button(string $label): void
        {
            echo '<button type="submit">' . esc_html($label) . '</button>';
        }
    }

    if (! function_exists('wp_die')) {
        function wp_die(string $message): never
        {
            throw new \RuntimeException($message);
        }
    }
}

namespace BastionSecurityWP\Tests\Unit {
    use BastionSecurityWP\Admin\AdministratorAccountAlertAdmin;
    use BastionSecurityWP\Admin\CriticalSettingsAlertAdmin;
    use BastionSecurityWP\Admin\ExposedFileAdmin;
    use BastionSecurityWP\Admin\FileIntegrityAdmin;
    use BastionSecurityWP\Admin\RestRouteControlsAdmin;
    use BastionSecurityWP\Admin\RestExposurePanel;
    use BastionSecurityWP\Admin\FileEditorAdmin;
    use BastionSecurityWP\Admin\LoginProtectionAdmin;
    use BastionSecurityWP\Admin\CoreIntegrityAdmin;
    use BastionSecurityWP\Admin\OnboardingAdmin;
    use BastionSecurityWP\Security\CoreChecksumVerifier;
    use BastionSecurityWP\Admin\PluginActivityAlertAdmin;
    use BastionSecurityWP\Admin\SecurityDashboard;
    use BastionSecurityWP\Admin\SecurityHeadersAdmin;
    use BastionSecurityWP\Admin\XmlRpcPingbackAdmin;
    use BastionSecurityWP\Security\AdministratorAccountAlertPolicy;
    use BastionSecurityWP\Security\CriticalSettingsAlertPolicy;
    use BastionSecurityWP\Security\ExposedFileReport;
    use BastionSecurityWP\Security\RestRouteControlsPolicy;
    use BastionSecurityWP\Security\FileEditorPolicy;
    use BastionSecurityWP\Security\LoginProtectionPolicy;
    use BastionSecurityWP\Security\PluginActivityAlertPolicy;
    use BastionSecurityWP\Security\SecurityHeadersPolicy;
    use BastionSecurityWP\Security\XmlRpcPingbackPolicy;
    use BastionSecurityWP\Security\OnboardingPolicy;
    use BastionSecurityWP\Security\WebhookChannelsPolicy;
    use BastionSecurityWP\RestRouteCatalog;
    use BastionSecurityWP\RestSurfaceSnapshot;
    use BastionSecurityWP\SiteHealthDiagnostics;
    use BastionSecurityWP\FileIntegrityBaseline;
    use BastionSecurityWP\Security\FileIntegrityAlertPolicy;
    use PHPUnit\Framework\TestCase;

    final class SecurityDashboardTest extends TestCase
    {
        protected function tearDown(): void
        {
            unset($_GET['tab'], $_GET['bastion_notice'], $_GET['bastion_login_notice'], $_GET['bastion_xmlrpc_pingback_notice'], $_GET['bastion_rest_route_controls_notice'], $_GET['bastion_plugin_alert_notice'], $_GET['bastion_administrator_alert_notice'], $_GET[CriticalSettingsAlertAdmin::NOTICE_QUERY], $_GET[FileIntegrityAdmin::NOTICE_QUERY], $_GET[OnboardingAdmin::NOTICE_QUERY], $_GET[CoreIntegrityAdmin::NOTICE_QUERY]);
            unset($GLOBALS['bastion_admin_page_callbacks'], $GLOBALS['bastion_menu_page_calls'], $GLOBALS['bastion_management_page_calls'], $GLOBALS['bastion_admin_hooks'], $GLOBALS['bastion_enqueued_styles'], $GLOBALS['bastion_enqueued_scripts'], $GLOBALS['bastion_localized_scripts']);
        }

        public function testRegisterPageAddsATopLevelMenuEntryInsteadOfAToolsSubmenu(): void
        {
            $GLOBALS['bastion_menu_page_calls'] = [];
            $GLOBALS['bastion_management_page_calls'] = [];
            $this->dashboard()->registerPage();

            self::assertSame([], $GLOBALS['bastion_management_page_calls'], 'The plugin page must not be registered under Herramientas/Tools.');
            self::assertCount(1, $GLOBALS['bastion_menu_page_calls']);
            $call = $GLOBALS['bastion_menu_page_calls'][0];
            self::assertSame('Cerrojo Security Toolkit', $call['pageTitle']);
            self::assertSame('Cerrojo Security Toolkit', $call['menuTitle']);
            self::assertSame('manage_options', $call['capability']);
            self::assertSame(FileEditorAdmin::PAGE_SLUG, $call['menuSlug']);
            self::assertSame('dashicons-shield-alt', $call['iconUrl']);
            self::assertSame(26, $call['position']);
            self::assertIsCallable($call['callback']);

            ob_start();
            $call['callback']();
            $html = (string) ob_get_clean();
            self::assertStringContainsString('class="wrap bastion-security-dashboard"', $html, 'The menu callback must render the dashboard.');
        }

        public function testAdminStylesAreEnqueuedOnlyForThePluginManagementPage(): void
        {
            $GLOBALS['bastion_admin_hooks'] = [];
            $GLOBALS['bastion_enqueued_styles'] = [];
            $this->dashboard()->registerPage();

            self::assertArrayHasKey('admin_enqueue_scripts', $GLOBALS['bastion_admin_hooks']);
            $enqueue = $GLOBALS['bastion_admin_hooks']['admin_enqueue_scripts'][0];
            $enqueue('toplevel_page_other-plugin');
            self::assertSame([], $GLOBALS['bastion_enqueued_styles']);

            $enqueue('toplevel_page_bastion-security-wp');
            self::assertSame('bastion-security-wp-admin', $GLOBALS['bastion_enqueued_styles'][0]['handle']);
            self::assertSame('https://example.test/wp-content/plugins/cerrojo-security-toolkit/assets/css/admin.css', $GLOBALS['bastion_enqueued_styles'][0]['src']);
            self::assertSame(['dashicons'], array_column(array_slice($GLOBALS['bastion_enqueued_styles'], 1), 'handle'), 'The dashicons stylesheet is enqueued alongside the plugin style for the tab and card icons.');
        }

        public function testTheCoreIntegrityScriptIsVersionedAndEnqueuedOnlyOnTheIntegrityTab(): void
        {
            $GLOBALS['bastion_admin_hooks'] = [];
            $GLOBALS['bastion_enqueued_styles'] = [];
            $GLOBALS['bastion_enqueued_scripts'] = [];
            $GLOBALS['bastion_localized_scripts'] = [];
            $coreIntegrityAdmin = new CoreIntegrityAdmin(
                new CoreChecksumVerifier(readOption: static fn (): mixed => null),
                currentUserCan: static fn (string $capability): bool => $capability === 'manage_options',
                adminUrl: static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                createNonce: static fn (string $action): string => 'nonce-for-' . $action,
            );
            $this->dashboard(coreIntegrityAdmin: $coreIntegrityAdmin)->registerPage();
            $enqueue = $GLOBALS['bastion_admin_hooks']['admin_enqueue_scripts'][0];

            foreach (['overview', 'hardening', 'headers', 'rest-api'] as $tab) {
                $_GET['tab'] = $tab;
                $GLOBALS['bastion_enqueued_scripts'] = [];
                $GLOBALS['bastion_localized_scripts'] = [];
                $enqueue('toplevel_page_bastion-security-wp');
                self::assertSame([], $GLOBALS['bastion_enqueued_scripts'], 'The core integrity script is not enqueued on the ' . $tab . ' tab.');
                self::assertSame([], $GLOBALS['bastion_localized_scripts']);
            }

            $_GET['tab'] = 'integrity';
            $GLOBALS['bastion_enqueued_scripts'] = [];
            $GLOBALS['bastion_localized_scripts'] = [];
            $enqueue('toplevel_page_other-plugin');
            self::assertSame([], $GLOBALS['bastion_enqueued_scripts'], 'Another admin page never loads the script.');

            $enqueue('toplevel_page_bastion-security-wp');
            self::assertCount(1, $GLOBALS['bastion_enqueued_scripts']);
            $script = $GLOBALS['bastion_enqueued_scripts'][0];
            self::assertSame('bastion-security-wp-core-integrity', $script['handle']);
            self::assertSame('https://example.test/wp-content/plugins/cerrojo-security-toolkit/assets/js/core-integrity.js', $script['src']);
            self::assertSame([], $script['deps'], 'The script has no dependencies.');
            self::assertSame('0.9.4', $script['ver'], 'The script is enqueued with the real plugin version so updates bust the browser cache.');
            self::assertNotSame('1.0.0', $script['ver']);
            self::assertTrue($script['footer']);
            self::assertCount(1, $GLOBALS['bastion_localized_scripts']);
            $localized = $GLOBALS['bastion_localized_scripts'][0];
            self::assertSame('bastionCoreIntegrity', $localized['name']);
            self::assertSame(CoreIntegrityAdmin::AJAX_ACTION, $localized['data']['action']);
            self::assertSame('nonce-for-' . CoreIntegrityAdmin::ajaxNonceAction(), $localized['data']['nonce']);
            self::assertArrayHasKey('strings', $localized['data']);
            self::assertArrayHasKey('initial', $localized['data']);
        }

        public function testTabsUseNativeMarkupAndOnlyRenderTheActivePanel(): void
        {
            $overview = $this->renderTab('overview');
            self::assertSame(5, substr_count($overview, '<a class="nav-tab'));
            self::assertStringContainsString('class="nav-tab-wrapper bastion-tabs" aria-label="Cerrojo Security Toolkit sections"', $overview);
            self::assertStringContainsString('tab=overview', $overview);
            self::assertStringContainsString('tab=hardening', $overview);
            self::assertStringContainsString('tab=headers', $overview);
            self::assertStringContainsString('tab=rest-api', $overview);
            self::assertStringContainsString('tab=integrity', $overview);
            self::assertMatchesRegularExpression('/<a class="nav-tab nav-tab-active"[^>]+aria-current="page">/', $overview);
            foreach (['dashicons-dashboard', 'dashicons-shield', 'dashicons-lock', 'dashicons-admin-site-alt3', 'dashicons-media-code'] as $icon) {
                self::assertStringContainsString('<span class="dashicons ' . $icon . ' bastion-tab-icon" aria-hidden="true"></span>', $overview, 'Every tab carries its decorative dashicon.');
            }
            self::assertSame(15, substr_count($overview, '<details class="bastion-diagnostic">'));
            self::assertStringNotContainsString('WordPress file editor lock', $overview);
            self::assertStringNotContainsString('URL Change Alerts', $overview);
            self::assertStringNotContainsString('HTTP security header preset', $overview);
            self::assertStringNotContainsString('File change tripwire', $overview);

            $hardening = $this->renderTab('hardening');
            self::assertStringContainsString('WordPress file editor lock', $hardening);
            self::assertStringContainsString('Login Protection', $hardening);
            self::assertStringContainsString('XML-RPC Pingback Protection', $hardening);
            self::assertStringNotContainsString('REST Route Controls', $hardening);
            self::assertStringContainsString('Plugin activity email alerts', $hardening);
            self::assertStringContainsString('Administrator account alerts', $hardening);
            self::assertStringContainsString('URL Change Alerts', $hardening);
            self::assertTrue(strpos($hardening, 'WordPress file editor lock') < strpos($hardening, 'Login Protection'));
            self::assertTrue(strpos($hardening, 'Login Protection') < strpos($hardening, 'XML-RPC Pingback Protection'));
            self::assertTrue(strpos($hardening, 'XML-RPC Pingback Protection') < strpos($hardening, 'Plugin activity email alerts'));
            self::assertTrue(strpos($hardening, 'Plugin activity email alerts') < strpos($hardening, 'Administrator account alerts'));
            self::assertStringNotContainsString('<summary class="bastion-diagnostic-summary">', $hardening);
            self::assertStringNotContainsString('HTTP security header preset', $hardening);
            self::assertStringNotContainsString('File change tripwire', $hardening);

            $headers = $this->renderTab('headers');
            self::assertStringContainsString('HTTP security header policies', $headers);
            self::assertStringNotContainsString('<summary class="bastion-diagnostic-summary">', $headers);
            self::assertStringNotContainsString('WordPress file editor lock', $headers);
            self::assertStringNotContainsString('URL Change Alerts', $headers);
            self::assertStringNotContainsString('File change tripwire', $headers);

            $restApi = $this->renderTab('rest-api');
            self::assertStringContainsString('REST Route Controls', $restApi);
            self::assertStringContainsString('name="rules[]"', $restApi);
            self::assertStringNotContainsString('WordPress file editor lock', $restApi);
            self::assertStringNotContainsString('URL Change Alerts', $restApi);
            self::assertStringNotContainsString('HTTP security header policies', $restApi);
            self::assertStringNotContainsString('File change tripwire', $restApi);
        }

        public function testIntegrityTabRendersTheTripwireAfterTheIntroductionAndOnlyThere(): void
        {
            $store = [
                'scans' => 0,
                FileIntegrityAlertPolicy::OPTION_NAME => [
                    'schema' => 1,
                    'enabled' => true,
                    'recipients' => ['one@example.test'],
                    'known' => [],
                ],
            ];
            $policy = new FileIntegrityAlertPolicy(
                new FileIntegrityBaseline(
                    readOption: static fn (): mixed => $store[FileIntegrityBaseline::OPTION_NAME] ?? null,
                    writeOption: static function (array $value) use (&$store): bool { $store[FileIntegrityBaseline::OPTION_NAME] = $value; return true; },
                ),
                static function () use (&$store): array { $store['scans'] = ($store['scans'] ?? 0) + 1; return []; },
                readOption: static fn (string $name): mixed => $store[$name] ?? null,
                writeOption: static function (string $name, array $value) use (&$store): bool {
                    $store['writes'] = ($store['writes'] ?? 0) + 1;
                    $store[$name] = $value;

                    return true;
                },
            );
            $admin = new FileIntegrityAdmin(
                $policy,
                new FileIntegrityBaseline(
                    readOption: static fn (): mixed => $store[FileIntegrityBaseline::OPTION_NAME] ?? null,
                ),
                static function () use (&$store): array { $store['scans'] = ($store['scans'] ?? 0) + 1; return []; },
                static fn (string $capability): bool => $capability === 'manage_options',
                static fn (): bool => true,
                static fn (string $action): string => '<input type="hidden" name="_wpnonce" value="nonce">',
            );

            $integrity = $this->renderTab('integrity', integrityAdmin: $admin);
            self::assertStringContainsString('File change tripwire', $integrity);
            self::assertStringContainsString('name="command" value="check"', $integrity);
            self::assertTrue(
                strpos($integrity, 'bastion-tab-introduction') < strpos($integrity, 'File change tripwire'),
                'The tripwire section must render after the tab introduction.',
            );
            self::assertSame(0, $store['writes'] ?? 0, 'Rendering the tab must not write.');
            self::assertSame(0, $store['scans'], 'Rendering the tab must never scan.');

            foreach (['overview', 'hardening', 'headers', 'rest-api'] as $tab) {
                self::assertStringNotContainsString('File change tripwire', $this->renderTab($tab, integrityAdmin: $admin));
            }
        }

        public function testOverviewRendersTheExposedFilesPanelAndOtherTabsDoNot(): void
        {
            $report = new ExposedFileReport(
                httpGet: static function (): mixed { throw new \RuntimeException('Rendering must not probe.'); },
                homeUrl: static fn (string $path = ''): string => 'https://example.test' . $path,
                contentUrl: static fn (string $path = ''): string => 'https://example.test/wp-content/' . ltrim($path, '/'),
                restUrl: static fn (string $path = ''): string => 'https://example.test/wp-json/' . ltrim($path, '/'),
                uploadsUrl: static fn (): string => 'https://example.test/wp-content/uploads',
                readOption: static fn (): mixed => null,
                writeOption: static fn (array $value): bool => false,
                pluginVersion: static fn (): string => '0.9.4',
                lockAcquire: static fn (string $name, string $token): bool => true,
                lockRead: static fn (string $name): mixed => false,
                lockRelease: static fn (string $name, string $token): bool => false,
            );
            $admin = new ExposedFileAdmin(
                $report,
                currentUserCan: static fn (string $capability): bool => $capability === 'manage_options',
                verifyNonce: static fn (string $nonce, string $action): bool => true,
                nonceField: static fn (string $action): string => '<input type="hidden" name="_wpnonce" value="nonce">',
                adminUrl: static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                requestMethod: static fn (): string => 'GET',
                safeRedirect: static fn (string $url): bool => true,
                terminate: static function (): void {},
                formatDate: static fn (int $timestamp): string => 'DATE-' . (string) $timestamp,
            );

            $overview = $this->renderTab('overview', exposedFilesAdmin: $admin);
            self::assertStringContainsString('Exposed sensitive files', $overview);
            self::assertStringContainsString('Check exposed files', $overview);
            self::assertStringContainsString('id="bastion-exposed-files"', $overview);

            foreach (['hardening', 'headers', 'rest-api', 'integrity'] as $tab) {
                self::assertStringNotContainsString('Exposed sensitive files', $this->renderTab($tab, exposedFilesAdmin: $admin));
            }
        }

        public function testOverviewRendersTheWiredOnboardingQuickSetupWithoutMutatingAnything(): void
        {
            $store = [
                FileEditorPolicy::OPTION_NAME => false,
                LoginProtectionPolicy::CONFIG_OPTION => ['enabled' => false, 'generation' => 1],
                XmlRpcPingbackPolicy::OPTION_NAME => false,
                SecurityHeadersPolicy::OPTION_NAME => false,
                SecurityHeadersPolicy::GROUPS_OPTION_NAME => [],
            ];
            $before = $store;
            $onboardingAdmin = new OnboardingAdmin(
                new OnboardingPolicy(
                    fileEditor: static fn (): ?FileEditorPolicy => new FileEditorPolicy(
                        readOption: static fn (): bool => (bool) ($store[FileEditorPolicy::OPTION_NAME] ?? false),
                        writeOption: static function (bool $value) use (&$store): bool { $store[FileEditorPolicy::OPTION_NAME] = $value; return true; },
                        isMultisite: static fn (): bool => false,
                        constantState: static fn (): array => ['defined' => false, 'value' => null],
                        defineConstant: static fn (bool $value): bool => true,
                    ),
                    loginProtection: static fn (): ?LoginProtectionPolicy => new LoginProtectionPolicy(
                        readConfig: static fn (): mixed => $store[LoginProtectionPolicy::CONFIG_OPTION] ?? null,
                        writeConfig: static function (array $value) use (&$store): bool { $store[LoginProtectionPolicy::CONFIG_OPTION] = $value; return true; },
                    ),
                    xmlrpcPingback: static fn (): ?XmlRpcPingbackPolicy => new XmlRpcPingbackPolicy(
                        readOption: static fn (): mixed => $store[XmlRpcPingbackPolicy::OPTION_NAME] ?? null,
                        writeOption: static function (bool $value) use (&$store): bool { $store[XmlRpcPingbackPolicy::OPTION_NAME] = $value; return true; },
                    ),
                    securityHeaders: static fn (): ?SecurityHeadersPolicy => new SecurityHeadersPolicy(
                        readOption: static fn (): bool => (bool) ($store[SecurityHeadersPolicy::OPTION_NAME] ?? false),
                        writeOption: static function (bool $value) use (&$store): bool { $store[SecurityHeadersPolicy::OPTION_NAME] = $value; return true; },
                        readGroupsOption: static fn (): mixed => $store[SecurityHeadersPolicy::GROUPS_OPTION_NAME] ?? null,
                        writeGroupsOption: static function (array $value) use (&$store): bool { $store[SecurityHeadersPolicy::GROUPS_OPTION_NAME] = $value; return true; },
                    ),
                    restRouteControls: static fn (): ?RestRouteControlsPolicy => null,
                    administratorAccountAlerts: static fn (): ?AdministratorAccountAlertPolicy => null,
                    criticalSettingsAlerts: static fn (): ?CriticalSettingsAlertPolicy => null,
                    pluginActivityAlerts: static fn (): ?PluginActivityAlertPolicy => null,
                    fileIntegrityAlerts: static fn (): ?FileIntegrityAlertPolicy => null,
                    webhookChannels: static fn (): ?WebhookChannelsPolicy => null,
                ),
                currentUserCan: static fn (string $capability): bool => $capability === 'manage_options',
            );

            $overview = $this->renderTab('overview', onboardingAdmin: $onboardingAdmin);

            self::assertStringContainsString('<section id="bastion-onboarding" class="bastion-tools bastion-onboarding">', $overview, 'The overview renders the wired onboarding section.');
            self::assertTrue(
                strpos($overview, 'bastion-onboarding') < strpos($overview, '<details class="bastion-diagnostic">'),
                'The Quick setup section renders before the diagnostics list.',
            );
            self::assertStringContainsString('name="command" value="apply"', $overview, 'The apply command is wired through its form.');
            self::assertStringContainsString('>Apply suggested safe configuration</button>', $overview, 'The apply button is rendered.');
            self::assertSame($before, $store, 'Rendering the overview mutates nothing.');
        }

        public function testOnlyRestApiTabLoadsTheActiveCatalog(): void
        {
            $observations = ['catalog_loads' => 0];
            foreach (['overview', 'hardening', 'headers'] as $tab) {
                $_GET['tab'] = $tab;
                ob_start();
                $this->dashboard(observations: $observations)->render();
                ob_end_clean();
            }
            self::assertSame(0, $observations['catalog_loads']);

            $_GET['tab'] = 'rest-api';
            ob_start();
            $this->dashboard(observations: $observations)->render();
            ob_end_clean();
            self::assertSame(1, $observations['catalog_loads']);
        }

        public function testUnknownAndMalformedTabsFallBackToOverview(): void
        {
            self::assertSame(15, substr_count($this->renderTab('unknown'), '<details class="bastion-diagnostic">'));
            $_GET['tab'] = ['headers'];
            ob_start();
            $this->dashboard()->render();
            $html = (string) ob_get_clean();
            self::assertSame(15, substr_count($html, '<details class="bastion-diagnostic">'));
            self::assertStringNotContainsString('HTTP security header preset', $html);
        }

        public function testOverviewRendersSummaryCardsAndNativeSiteHealthLink(): void
        {
            $html = $this->renderTab('overview');

            self::assertStringContainsString('Total diagnostics', $html);
            self::assertStringContainsString('Good', $html);
            self::assertStringContainsString('Needs attention', $html);
            self::assertStringContainsString('<span>Total diagnostics</span><strong>15</strong>', $html);
            self::assertStringContainsString('<span>Good</span><strong>4</strong>', $html);
            self::assertStringContainsString('<span>Needs attention</span><strong>11</strong>', $html);
            self::assertStringContainsString('<div class="bastion-summary-cards bastion-stats">', $html);
            self::assertStringContainsString('<span class="dashicons dashicons-chart-bar bastion-stat-icon" aria-hidden="true"></span>', $html);
            self::assertStringContainsString('<span class="dashicons dashicons-yes-alt bastion-stat-icon" aria-hidden="true"></span>', $html);
            self::assertStringContainsString('<span class="dashicons dashicons-warning bastion-stat-icon" aria-hidden="true"></span>', $html);
            self::assertStringContainsString('site-health.php', $html);
            self::assertStringNotContainsString('Not assessed count', $html);
        }

        public function testNoticesRenderOnlyOnTheirRelevantTabsWithNativeSeverity(): void
        {
            $_GET['bastion_notice'] = 'updated';
            self::assertStringNotContainsString('notice notice-success', $this->renderTab('overview'));
            self::assertStringContainsString('notice notice-success', $this->renderTab('hardening'));
            self::assertStringContainsString('notice notice-success', $this->renderTab('headers'));

            $_GET['bastion_notice'] = 'partial_failure';
            self::assertStringContainsString('notice notice-warning', $this->renderTab('headers'));
            self::assertStringNotContainsString('partial', $this->renderTab('hardening'));

            unset($_GET['bastion_notice']);
            $_GET['bastion_login_notice'] = 'enabled';
            $hardening = $this->renderTab('hardening');
            self::assertStringContainsString('Login Protection was enabled', $hardening);
            self::assertStringNotContainsString('file-editor preference was updated', $hardening);

            $_GET[CriticalSettingsAlertAdmin::NOTICE_QUERY] = 'updated';
            self::assertStringContainsString('URL Change Alert settings were updated.', $this->renderTab('hardening'));
            self::assertStringNotContainsString('URL Change Alert settings were updated.', $this->renderTab('overview'));
            self::assertStringNotContainsString('URL Change Alert settings were updated.', $this->renderTab('headers'));
        }

            public function testDashboardRendersThirteenBastionResultsAndNativeSiteHealthLink(): void
        {
            $dashboard = $this->dashboard();

            ob_start();
            $dashboard->render();
            $html = (string) ob_get_clean();

            self::assertSame(15, substr_count($html, '<details class="bastion-diagnostic">'));
            self::assertSame(15, substr_count($html, '<summary class="bastion-diagnostic-summary">'));
            self::assertStringContainsString('Debug display configuration', $html);
            self::assertStringContainsString('HTTPS and admin transport posture', $html);
            self::assertStringContainsString('File editor posture', $html);
            self::assertStringContainsString('Login Protection', $html);
            self::assertStringContainsString('XML-RPC Pingback Protection', $html);
            self::assertStringContainsString('REST Route Controls', $html);
            self::assertStringContainsString('Plugin activity email alerts', $html);
            self::assertStringContainsString('Administrator account alerts', $html);
            self::assertStringContainsString('Security header preset', $html);
            self::assertStringContainsString('File modification posture', $html);
            self::assertStringContainsString('Runtime compatibility notice', $html);
            self::assertStringContainsString('Plugin update compatibility', $html);
            self::assertStringContainsString('REST surface inventory', $html);
            self::assertTrue(
                strpos($html, 'HTTPS and admin transport posture')
                < strpos($html, 'File editor posture')
                && strpos($html, 'File editor posture') < strpos($html, 'Login Protection')
                && strpos($html, 'Login Protection') < strpos($html, 'XML-RPC Pingback Protection')
                && strpos($html, 'XML-RPC Pingback Protection') < strpos($html, 'REST Route Controls')
                && strpos($html, 'REST Route Controls') < strpos($html, 'Plugin activity email alerts')
                && strpos($html, 'Plugin activity email alerts') < strpos($html, 'Administrator account alerts')
                && strpos($html, 'Administrator account alerts') < strpos($html, 'Security header preset')
                && strpos($html, 'Security header preset') < strpos($html, 'File modification posture')
                && strpos($html, 'File modification posture') < strpos($html, 'Runtime compatibility notice')
                && strpos($html, 'Runtime compatibility notice') < strpos($html, 'Plugin update compatibility')
                && strpos($html, 'Plugin update compatibility') < strpos($html, 'REST surface inventory')
                && strpos($html, 'REST surface inventory') < strpos($html, 'Debug display configuration'),
            );
            self::assertStringContainsString('site-health.php', $html);
            self::assertStringContainsString('WordPress Site Health', $html);
            self::assertStringNotContainsString('WordPress file editor lock', $html);
            self::assertStringNotContainsString('HTTP security header policies', $html);
            self::assertStringNotContainsString('wordpress_core', $html);
        }

        public function testDiagnosticsRenderAsCollapsedAccessibleStatusRowsWithoutJavaScript(): void
        {
            ob_start();
            $this->dashboard()->render();
            $html = (string) ob_get_clean();

            self::assertSame(15, substr_count($html, '<details class="bastion-diagnostic">'));
            self::assertSame(15, substr_count($html, '<summary class="bastion-diagnostic-summary">'));
            self::assertStringNotContainsString('<details class="bastion-diagnostic" open', $html);
            self::assertDoesNotMatchRegularExpression('/<details\b[^>]*\bopen\b/i', $html);
            self::assertStringContainsString('class="bastion-diagnostic-badge bastion-diagnostic-badge--good">Good</span>', $html);
            self::assertStringContainsString('class="bastion-diagnostic-badge bastion-diagnostic-badge--recommended">Recommended</span>', $html);
            self::assertStringContainsString('<span class="bastion-diagnostic-status-label">Status:</span>', $html);
            self::assertStringContainsString('<strong>Recommended action</strong>', $html);
            self::assertStringContainsString('class="wrap bastion-security-dashboard"', $html);
            self::assertStringNotContainsString('<style', $html);
            self::assertStringNotContainsString('<script', $html);
            $styles = (string) file_get_contents(__DIR__ . '/../../assets/css/admin.css');
            self::assertStringContainsString('.bastion-security-dashboard .bastion-diagnostics', $styles);
            self::assertStringContainsString('@media (max-width: 782px)', $styles);
        }

        public function testDiagnosticStatusClassUsesAnAllowlist(): void
        {
            $method = new \ReflectionMethod(SecurityDashboard::class, 'renderDiagnostic');
            $method->setAccessible(true);

            ob_start();
            $method->invoke($this->dashboard(), [
                'label' => 'Unexpected status',
                'status' => 'good\" onmouseover=\"alert(1)',
                'description' => '<p>Description</p>',
                'actions' => '<p>Action</p>',
            ]);
            $html = (string) ob_get_clean();

            self::assertStringContainsString('bastion-diagnostic-badge--recommended', $html);
            self::assertStringNotContainsString('onmouseover', $html);
            self::assertStringNotContainsString('alert(1)', $html);
        }

        public function testManagedToolRendersDisableCommandWhenPreferenceIsEnabled(): void
        {
            $_GET['tab'] = 'hardening';
            ob_start();
            $this->dashboard(optionEnabled: true)->render();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('name="command" value="disable"', $html);
            self::assertStringContainsString('Disable Cerrojo lock', $html);
        }

        public function testExternalOwnershipRemainsConservativeAndMultisiteUsesTheSameControl(): void
        {
            $_GET['tab'] = 'hardening';
            ob_start();
            $this->dashboard(externalDefined: true)->render();
            $externalHtml = (string) ob_get_clean();

            self::assertStringContainsString('defined outside Cerrojo', $externalHtml);
            self::assertStringNotContainsString('Clear Cerrojo preference', $externalHtml);

            ob_start();
            $this->dashboard(optionEnabled: true, externalDefined: true)->render();
            $stalePreferenceHtml = (string) ob_get_clean();

            self::assertStringContainsString('Clear Cerrojo preference', $stalePreferenceHtml);
            self::assertStringContainsString('name="command" value="disable"', $stalePreferenceHtml);

            ob_start();
            $this->dashboard(multisite: true)->render();
            $multisiteHtml = (string) ob_get_clean();

            self::assertStringNotContainsString('unavailable on multisite', $multisiteHtml);
            self::assertStringContainsString('Enable Cerrojo lock', $multisiteHtml);
            self::assertStringContainsString('applies to requests of the site where the Cerrojo preference is enabled', $multisiteHtml);
            self::assertStringNotContainsString('global to the whole installation', $multisiteHtml);
        }

        public function testDashboardRequiresManageOptionsCapability(): void
        {
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('not allowed');

            $this->dashboard(authorized: false)->render();
        }

        public function testDashboardSanitizesDiagnosticHtmlAndShowsUnassessedRestInventory(): void
        {
            $sanitizedFragments = [];
            $dashboard = $this->dashboard(
                static fn (string $value): string => '<script>' . $value . '</script>',
                static function (string $html) use (&$sanitizedFragments): string {
                    $sanitizedFragments[] = $html;

                    return strip_tags($html, '<p>');
                },
            );

            ob_start();
            $dashboard->render();
            $html = (string) ob_get_clean();

            self::assertCount(30, $sanitizedFragments);
            self::assertStringNotContainsString('<script>', $html);
            self::assertStringContainsString('Not assessed', $html);
            self::assertStringContainsString('site-health.php', $html);
        }

        public function testRestApiTabRendersTheExposurePanelAfterTheCatalogAndOnlyThere(): void
        {
            $store = ['value' => null, 'writes' => 0, 'deletes' => 0];
            $endpoints = ['/wp/v2/posts' => [['methods' => ['GET' => true], 'permission_callback' => '__return_true']]];
            $panel = new RestExposurePanel(
                snapshot: new RestSurfaceSnapshot(
                    readOption: static fn (): mixed => $store['value'],
                    writeOption: static function (array $value) use (&$store): bool { ++$store['writes']; $store['value'] = $value; return true; },
                    deleteOption: static function () use (&$store): bool { ++$store['deletes']; $store['value'] = null; return true; },
                    clock: static fn (): int => 1_700_000_000,
                    wordpressVersion: static fn (): mixed => '6.8.2',
                ),
                registry: static fn (): ?array => $endpoints,
                currentUserCan: static fn (string $capability): bool => $capability === 'manage_options',
                verifyNonce: static fn (): bool => true,
                nonceField: static fn (string $action): string => '<input type="hidden" name="_wpnonce" value="nonce">',
                adminUrl: static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                requestMethod: static fn (): string => 'GET',
                postField: static fn (): ?string => null,
                escapeHtml: static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
                escapeAttr: static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
                escapeUrl: static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
                clock: static fn (): int => 1_700_000_000,
                formatDate: static fn (int $timestamp): string => 'DATE-' . (string) $timestamp,
                formatNumber: static fn (int $count): string => (string) $count,
            );

            $restApi = $this->renderTab('rest-api', panel: $panel);
            self::assertStringContainsString('REST Exposure Findings', $restApi);
            self::assertTrue(
                strpos($restApi, 'REST Route Controls') < strpos($restApi, 'REST Exposure Findings'),
                'The exposure section must render after the route catalog.',
            );
            self::assertSame(0, $store['writes'], 'Rendering the tab must not write.');
            self::assertSame(0, $store['deletes'], 'Rendering the tab must not delete.');

            foreach (['overview', 'hardening', 'headers'] as $tab) {
                self::assertStringNotContainsString('REST Exposure Findings', $this->renderTab($tab, panel: $panel));
            }
        }

        public function testReportedRequestAndTranslationBoundariesRemainCompliant(): void
        {
            $root = dirname(__DIR__, 2);
            $adminFiles = [
                'AdministratorAccountAlertAdmin.php',
                'CriticalSettingsAlertAdmin.php',
                'ExposedFileAdmin.php',
                'FileEditorAdmin.php',
                'LoginProtectionAdmin.php',
                'PluginActivityAlertAdmin.php',
                'RestRouteControlsAdmin.php',
                'SecurityHeadersAdmin.php',
                'XmlRpcPingbackAdmin.php',
            ];

            foreach ($adminFiles as $file) {
                $source = (string) file_get_contents($root . '/src/Admin/' . $file);
                self::assertDoesNotMatchRegularExpression(
                    '/\\\\(?:__|_e|esc_html__|esc_attr__|esc_html_e|esc_attr_e)\s*\(\s*[^\'\"]/',
                    $source,
                    $file . ' must use literal translation source strings.',
                );
                self::assertStringContainsString("\\sanitize_text_field(\\wp_unslash(\$post['_wpnonce']))", $source, $file);
                self::assertStringNotContainsString("notice-' . \$severity", $source, $file);
            }

            foreach (['AdministratorAccountAlertAdmin.php', 'ExposedFileAdmin.php', 'LoginProtectionAdmin.php', 'PluginActivityAlertAdmin.php', 'RestRouteControlsAdmin.php', 'XmlRpcPingbackAdmin.php'] as $file) {
                $source = (string) file_get_contents($root . '/src/Admin/' . $file);
                self::assertStringContainsString("\\sanitize_text_field(\\wp_unslash(\$_SERVER['REQUEST_METHOD']))", $source, $file);
            }

            $dashboard = (string) file_get_contents($root . '/src/Admin/SecurityDashboard.php');
            self::assertStringContainsString('is_string($_GET[$key]) ? \\sanitize_key(\\wp_unslash($_GET[$key]))', $dashboard);
            self::assertStringContainsString('Read-only PRG notice and tab selectors cannot mutate state', $dashboard);
            self::assertStringNotContainsString('<style>', $dashboard);
        }

        private function renderTab(string $tab, ?RestExposurePanel $panel = null, ?FileIntegrityAdmin $integrityAdmin = null, ?OnboardingAdmin $onboardingAdmin = null, ?ExposedFileAdmin $exposedFilesAdmin = null): string
        {
            $_GET['tab'] = $tab;
            ob_start();
            $this->dashboard(restExposurePanel: $panel, fileIntegrityAdmin: $integrityAdmin, onboardingAdmin: $onboardingAdmin, exposedFilesAdmin: $exposedFilesAdmin)->render();

            return (string) ob_get_clean();
        }

        private function dashboard(
            ?callable $escape = null,
            ?callable $sanitize = null,
            bool $optionEnabled = false,
            bool $externalDefined = false,
            bool $multisite = false,
            bool $authorized = true,
            ?array &$observations = null,
            ?RestExposurePanel $restExposurePanel = null,
            ?FileIntegrityAdmin $fileIntegrityAdmin = null,
            ?OnboardingAdmin $onboardingAdmin = null,
            ?CoreIntegrityAdmin $coreIntegrityAdmin = null,
            ?ExposedFileAdmin $exposedFilesAdmin = null,
        ): SecurityDashboard {
            $values = [
                'wp_debug' => false,
                'is_ssl' => true,
                'force_ssl_admin' => true,
                'disallow_file_edit' => false,
                'disallow_file_mods' => false,
                'wordpress_version' => '6.8.2',
                'php_version' => '8.4.1',
            ];
            $policy = new FileEditorPolicy(
                static fn (): bool => $optionEnabled,
                static fn (bool $enabled): bool => true,
                static fn (): bool => $multisite,
                static fn (): array => ['defined' => $externalDefined, 'value' => $externalDefined ? true : null],
                static fn (): bool => true,
            );
            $fileEditor = new FileEditorAdmin(
                $policy,
                static fn (string $capability): bool => $capability === 'manage_options',
                static fn (): bool => true,
                static fn (): bool => true,
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static function (): void {},
            );
            $loginConfig = ['enabled' => false, 'generation' => 1];
            $loginMetrics = [];
            $loginPolicy = new LoginProtectionPolicy(
                static fn (): int => 1000,
                static function () use (&$loginConfig): array { return $loginConfig; },
                static function (array $value) use (&$loginConfig): bool { $loginConfig = $value; return true; },
                static function () use (&$loginMetrics): array { return $loginMetrics; },
                static function (array $value) use (&$loginMetrics): bool { $loginMetrics = $value; return true; },
                static fn (string $key): bool => false,
                static fn (string $key, array $value, int $expiration): bool => true,
                static fn (string $key): bool => true,
                static fn (): string => '192.0.2.10',
                static fn (): string => 'test-secret',
                static fn (string $code, string $message): object => (object) ['code' => $code, 'message' => $message],
                static fn (string $identity): string => trim($identity),
                static fn (mixed $value): bool => false,
            );
            $loginAdmin = new LoginProtectionAdmin(
                $loginPolicy,
                static fn (string $capability): bool => $capability === 'manage_options',
                static fn (string $nonce, string $action): bool => true,
                static fn (string $url): bool => true,
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static function (): void {},
                static fn (): string => 'POST',
                static fn (int $timestamp): string => (string) $timestamp,
            );
            $xmlRpcPingbackPolicy = new XmlRpcPingbackPolicy(static fn (): bool => false);
            $xmlRpcPingbackAdmin = new XmlRpcPingbackAdmin(
                $xmlRpcPingbackPolicy,
                static fn (string $capability): bool => $capability === 'manage_options',
                static fn (string $nonce, string $action): bool => true,
                static fn (string $url): bool => true,
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static function (): void {},
                static fn (): string => 'POST',
            );
            $restRouteControlsPolicy = new RestRouteControlsPolicy(static fn (): bool => false);
            $restRouteCatalog = new RestRouteCatalog(static function () use (&$observations): object {
                $observations['catalog_loads'] = ($observations['catalog_loads'] ?? 0) + 1;
                return new class {
                public function get_routes(): array { return ['/wp/v2/posts/(?P<id>[\\d]+)' => [['methods' => ['GET' => true]]]]; }
                    public function get_route_options(string $route): array { return ['namespace' => 'wp/v2']; }
                };
            });
            $restRouteControlsAdmin = new RestRouteControlsAdmin(
                $restRouteControlsPolicy,
                $restRouteCatalog,
                static fn (string $capability): bool => $capability === 'manage_options',
                static fn (string $nonce, string $action): bool => true,
                static fn (string $url): bool => true,
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static function (): void {},
                static fn (): string => 'POST',
            );
            $pluginActivityAlertPolicy = new PluginActivityAlertPolicy(
                static fn (): array => ['enabled' => false, 'recipients' => []],
                validateEmail: static fn (string $email): bool => true,
            );
            $pluginActivityAlertAdmin = new PluginActivityAlertAdmin(
                $pluginActivityAlertPolicy,
                static fn (string $capability): bool => $capability === 'manage_options',
                static fn (string $nonce, string $action): bool => true,
                static fn (string $url): bool => true,
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static function (): void {},
                static fn (): string => 'POST',
            );
            $administratorAccountAlertPolicy = new AdministratorAccountAlertPolicy(
                static fn (): array => ['enabled' => false, 'recipients' => []],
                validateEmail: static fn (string $email): bool => true,
            );
            $administratorAccountAlertAdmin = new AdministratorAccountAlertAdmin(
                $administratorAccountAlertPolicy,
                static fn (string $capability): bool => $capability === 'manage_options',
                static fn (string $nonce, string $action): bool => true,
                static fn (string $url): bool => true,
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static function (): void {},
                static fn (): string => 'POST',
            );
            $criticalSettingsAlertPolicy = new CriticalSettingsAlertPolicy(
                static fn (): array => ['schema_version' => 1, 'enabled' => false, 'recipients' => []],
                validateEmail: static fn (string $email): bool => true,
            );
            $criticalSettingsAlertAdmin = new CriticalSettingsAlertAdmin(
                $criticalSettingsAlertPolicy,
                static fn (string $capability): bool => $capability === 'manage_options',
                static fn (string $nonce, string $action): bool => true,
                static fn (string $url): bool => true,
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static function (): void {},
                static fn (): string => 'POST',
            );
            $securityHeadersPolicy = new SecurityHeadersPolicy(
                static fn (): bool => false,
                static fn (): bool => true,
            );
            $securityHeaders = new SecurityHeadersAdmin(
                $securityHeadersPolicy,
                static fn (string $capability): bool => $capability === 'manage_options',
                static fn (): bool => true,
                static fn (): bool => true,
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static function (): void {},
            );

            $diagnostics = new SiteHealthDiagnostics(
                static fn (string $key): mixed => $values[$key],
                $escape ?? static fn (string $value): string => esc_html($value),
                fileEditorPolicy: $policy,
                securityHeadersPolicy: $securityHeadersPolicy,
                loginProtectionPolicy: $loginPolicy,
                pluginActivityAlertPolicy: $pluginActivityAlertPolicy,
                administratorAccountAlertPolicy: $administratorAccountAlertPolicy,
                xmlRpcPingbackPolicy: $xmlRpcPingbackPolicy,
                restRouteControlsPolicy: $restRouteControlsPolicy,
            );

            return new SecurityDashboard(
                $diagnostics,
                $fileEditor,
                $securityHeaders,
                $loginAdmin,
                $xmlRpcPingbackAdmin,
                $restRouteControlsAdmin,
                $pluginActivityAlertAdmin,
                $administratorAccountAlertAdmin,
                static fn (string $capability): bool => $authorized && $capability === 'manage_options',
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                $sanitize ?? static fn (string $html): string => strip_tags($html, '<p><strong><a>'),
                criticalSettingsAlertAdmin: $criticalSettingsAlertAdmin,
                restExposurePanel: $restExposurePanel,
                fileIntegrityAdmin: $fileIntegrityAdmin,
                onboardingAdmin: $onboardingAdmin,
                coreIntegrityAdmin: $coreIntegrityAdmin,
                exposedFilesAdmin: $exposedFilesAdmin,
            );
        }
    }
}
