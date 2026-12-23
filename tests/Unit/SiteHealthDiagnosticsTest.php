<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use BastionSecurityWP\Admin\AdministratorAccountAlertAdmin;
    use BastionSecurityWP\Admin\RestRouteControlsAdmin;
use BastionSecurityWP\Admin\PluginActivityAlertAdmin;
use BastionSecurityWP\Admin\XmlRpcPingbackAdmin;
use BastionSecurityWP\Bootstrap;
use BastionSecurityWP\Security\AdministratorAccountAlertPolicy;
    use BastionSecurityWP\Security\RestRouteControlsPolicy;
use BastionSecurityWP\Security\ExposedFileReport;
use BastionSecurityWP\Security\FileEditorPolicy;
use BastionSecurityWP\Security\KnownVulnerabilityReport;
use BastionSecurityWP\Security\LoginProtectionPolicy;
use BastionSecurityWP\Security\PluginActivityAlertPolicy;
use BastionSecurityWP\Security\SecurityHeadersPolicy;
use BastionSecurityWP\Security\XmlRpcPingbackPolicy;
use BastionSecurityWP\SiteHealthDiagnostics;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class SiteHealthDiagnosticsTest extends TestCase
{
    /** @var array<string, mixed> */
    private array $values;

    protected function setUp(): void
    {
        $this->values = [
            'wp_debug' => false,
            'wp_debug_display' => true,
            'is_ssl' => true,
            'force_ssl_admin' => true,
            'disallow_file_edit' => true,
            'disallow_file_mods' => false,
            'wordpress_version' => '6.8.2',
            'php_version' => '8.4.1',
        ];
    }

    public function testBootDoesNotRequireWordPressHookFunctions(): void
    {
        self::assertFalse(function_exists('add_filter'));

        Bootstrap::boot();

        self::assertTrue(true);
    }

    public function testRegistrationPreservesCoreTestsAndHasStableUniqueOrder(): void
    {
        $tests = $this->diagnostics()->register([
            'direct' => ['wordpress_core' => ['test' => 'core_callback']],
            'async' => ['plugin_async' => ['test' => 'plugin_callback']],
        ]);

        self::assertSame([
            'wordpress_core',
            'bastion_security_wp_transport',
            'bastion_security_wp_file_editor',
            'bastion_security_wp_login_protection',
            'bastion_security_wp_xmlrpc_pingback_protection',
            'bastion_security_wp_rest_route_controls',
            'bastion_security_wp_plugin_activity_alerts',
            'bastion_security_wp_administrator_account_alerts',
            'bastion_security_wp_security_headers',
            'bastion_security_wp_file_modifications',
            'bastion_security_wp_runtime',
            'bastion_security_wp_plugin_update_compatibility',
            'bastion_security_wp_rest_surface_inventory',
            'bastion_security_wp_debug_display',
            'bastion_security_wp_known_vulnerabilities',
            'bastion_security_wp_exposed_files',
        ], array_keys($tests['direct']));
        self::assertSame('plugin_callback', $tests['async']['plugin_async']['test']);
        self::assertCount(16, array_unique(array_keys($tests['direct'])));
    }

    public function testSharedReportListContainsExactlyFifteenBastionDiagnosticsInStableOrder(): void
    {
        $results = $this->diagnostics()->reports();

        self::assertCount(15, $results);
        self::assertSame([
            'bastion_security_wp_transport',
            'bastion_security_wp_file_editor',
            'bastion_security_wp_login_protection',
            'bastion_security_wp_xmlrpc_pingback_protection',
            'bastion_security_wp_rest_route_controls',
            'bastion_security_wp_plugin_activity_alerts',
            'bastion_security_wp_administrator_account_alerts',
            'bastion_security_wp_security_headers',
            'bastion_security_wp_file_modifications',
            'bastion_security_wp_runtime',
            'bastion_security_wp_plugin_update_compatibility',
            'bastion_security_wp_rest_surface_inventory',
            'bastion_security_wp_debug_display',
            'bastion_security_wp_known_vulnerabilities',
            'bastion_security_wp_exposed_files',
        ], array_column($results, 'test'));
    }

    public function testResultsAreDeterministicAndUseSiteHealthShape(): void
    {
        $tests = $this->diagnostics()->register([])['direct'];
        $results = array_values(array_map(static fn (array $test): array => ($test['test'])(), $tests));

        self::assertSame([
            'bastion_security_wp_transport',
            'bastion_security_wp_file_editor',
            'bastion_security_wp_login_protection',
            'bastion_security_wp_xmlrpc_pingback_protection',
            'bastion_security_wp_rest_route_controls',
            'bastion_security_wp_plugin_activity_alerts',
            'bastion_security_wp_administrator_account_alerts',
            'bastion_security_wp_security_headers',
            'bastion_security_wp_file_modifications',
            'bastion_security_wp_runtime',
            'bastion_security_wp_plugin_update_compatibility',
            'bastion_security_wp_rest_surface_inventory',
            'bastion_security_wp_debug_display',
            'bastion_security_wp_known_vulnerabilities',
            'bastion_security_wp_exposed_files',
        ], array_column($results, 'test'));
        self::assertSame(['good', 'good', 'recommended', 'recommended', 'recommended', 'recommended', 'recommended', 'recommended', 'good', 'good', 'recommended', 'recommended', 'good', 'recommended', 'recommended'], array_column($results, 'status'));
        self::assertSame(['label', 'status', 'badge', 'description', 'actions', 'test'], array_keys($results[0]));
        self::assertSame(['label' => 'Cerrojo Security Toolkit', 'color' => 'blue'], $results[0]['badge']);
        self::assertStringContainsString('Ownership:', $results[0]['description']);
        self::assertStringContainsString('Remediation:', $results[0]['actions']);
    }

    #[DataProvider('debugDisplayValues')]
    public function testDebugDisplayReportsConfigurationOnly(mixed $debug, mixed $display, string $status, bool $assessed): void
    {
        $keys = [];
        $diagnostics = new SiteHealthDiagnostics(
            static function (string $key) use ($debug, $display, &$keys): mixed {
                $keys[] = $key;
                return match ($key) {
                    'wp_debug' => $debug,
                    'wp_debug_display' => $display,
                };
            },
        );

        $result = $diagnostics->debugDisplay();

        self::assertSame($status, $result['status']);
        self::assertSame('bastion_security_wp_debug_display', $result['test']);
        self::assertSame(! $assessed, str_contains($result['description'], 'Not assessed'));
        if ($assessed) {
            self::assertStringContainsString('configuration posture only', $result['description']);
            self::assertStringContainsString('not runtime proof', $result['description']);
        }
        self::assertSame($debug === false || $debug === 0 || $debug === '0' ? ['wp_debug'] : ['wp_debug', 'wp_debug_display'], $keys);
    }

    /** @return iterable<string, array{mixed, mixed, string, bool}> */
    public static function debugDisplayValues(): iterable
    {
        yield 'disabled' => [false, true, 'good', true];
        yield 'visible' => [true, true, 'recommended', true];
        yield 'suppressed' => [true, false, 'good', true];
        yield 'zero debug' => [0, true, 'good', true];
        yield 'string zero debug' => ['0', true, 'good', true];
        yield 'string false is truthy' => ['false', 'false', 'recommended', true];
        yield 'string zero display' => [true, '0', 'good', true];
        yield 'empty display' => [true, '', 'good', true];
        yield 'null defers to PHP' => [true, null, 'recommended', false];
        yield 'unknown display' => [true, new \stdClass(), 'recommended', false];
    }

    public function testDebugObservationFailureDoesNotLeakOrCertifyGood(): void
    {
        $diagnostics = new SiteHealthDiagnostics(static function (string $key): never {
            throw new RuntimeException('private-observation');
        });
        $result = $diagnostics->debugDisplay();
        self::assertSame('recommended', $result['status']);
        self::assertStringContainsString('Not assessed', $result['description']);
        self::assertStringNotContainsString('private-observation', serialize($result));
    }

    public function testUndefinedDisplayConstantUsesWordPressTrueDefault(): void
    {
        self::assertFalse(defined('WP_DEBUG_DISPLAY'));
        $observe = new \ReflectionMethod(SiteHealthDiagnostics::class, 'observe');
        $observe->setAccessible(true);
        self::assertTrue($observe->invoke(null, 'wp_debug_display'));
    }

    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[DataProvider('nativeDebugConstants')]
    public function testNativeObserverPreservesConstantDefaultsAndCoercion(mixed $debug, bool $defineDisplay, mixed $display, string $status): void
    {
        define('WP_DEBUG', $debug);
        if ($defineDisplay) {
            define('WP_DEBUG_DISPLAY', $display);
        }
        $result = (new SiteHealthDiagnostics())->debugDisplay();
        self::assertSame($status, $result['status']);
        self::assertSame($defineDisplay && $display === null && (bool) $debug, str_contains($result['description'], 'Not assessed'));
    }

    /** @return iterable<string, array{mixed, bool, mixed, string}> */
    public static function nativeDebugConstants(): iterable
    {
        yield 'undefined display defaults on' => [true, false, null, 'recommended'];
        yield 'defined null display stays unknown' => [true, true, null, 'recommended'];
        yield 'defined false display' => [true, true, false, 'good'];
        yield 'defined null debug coerces off' => [null, false, null, 'good'];
        yield 'defined string false debug coerces on' => ['false', false, null, 'recommended'];
    }

    #[\PHPUnit\Framework\Attributes\RunInSeparateProcess]
    #[DataProvider('wordpressEnvironmentDefaults')]
    public function testUndefinedDebugUsesWordPressEnvironmentDefault(string $environment, string $status, ?string $developmentMode = null): void
    {
        self::assertFalse(defined('WP_DEBUG'));
        self::assertFalse(defined('WP_DEBUG_DISPLAY'));
        self::assertFalse(function_exists('wp_get_environment_type'));
        self::assertFalse(function_exists('wp_get_development_mode'));
        if ($developmentMode !== null) {
            $GLOBALS['bastion_test_development_mode'] = $developmentMode;
            eval('function wp_get_development_mode(): string { return $GLOBALS["bastion_test_development_mode"]; }');
        }
        $GLOBALS['bastion_test_environment_type'] = $environment;
        // A fixed global function fixture, confined to this isolated PHP process.
        eval('function wp_get_environment_type(): string { return $GLOBALS["bastion_test_environment_type"]; }');

        $result = (new SiteHealthDiagnostics())->debugDisplay();

        self::assertSame($status, $result['status']);
        self::assertStringNotContainsString('Not assessed', $result['description']);
    }

    /** @return iterable<string, array{string, string, ?string}> */
    public static function wordpressEnvironmentDefaults(): iterable
    {
        yield 'older WordPress development' => ['development', 'recommended', null];
        yield 'older WordPress production' => ['production', 'good', null];
        yield 'older WordPress staging' => ['staging', 'good', null];
        yield 'empty mode production' => ['production', 'good', ''];
        yield 'empty mode development' => ['development', 'recommended', ''];
        yield 'plugin mode production' => ['production', 'recommended', 'plugin'];
        yield 'theme mode production' => ['production', 'recommended', 'theme'];
        yield 'core mode production' => ['production', 'recommended', 'core'];
        yield 'all mode production' => ['production', 'recommended', 'all'];
    }

    public function testUndefinedDebugWithoutWordPressEnvironmentIsNotAssessed(): void
    {
        self::assertFalse(defined('WP_DEBUG'));
        self::assertFalse(function_exists('wp_get_environment_type'));
        $result = (new SiteHealthDiagnostics())->debugDisplay();
        self::assertSame('recommended', $result['status']);
        self::assertStringContainsString('Not assessed', $result['description']);
    }

    public function testFileEditorAndFileModificationSemanticsRemainSeparate(): void
    {
        $this->values['disallow_file_edit'] = false;
        $this->values['disallow_file_mods'] = true;
        $diagnostics = $this->diagnostics();

        self::assertSame('recommended', $diagnostics->fileEditor()['status']);
        self::assertStringContainsString('editor is available', $diagnostics->fileEditor()['description']);
        self::assertSame('recommended', $diagnostics->fileModifications()['status']);
        self::assertStringContainsString('prevent security updates', $diagnostics->fileModifications()['description']);
    }

    public function testFileEditorDiagnosticStatesMultisiteSupportAndPerSitePreferenceScope(): void
    {
        $defined = false;
        $value = null;
        $enabledPolicy = new FileEditorPolicy(
            static fn (): bool => true,
            static fn (): bool => true,
            static fn (): bool => true,
            static function () use (&$defined, &$value): array {
                return ['defined' => $defined, 'value' => $value];
            },
            static function (bool $newValue) use (&$defined, &$value): bool {
                $defined = true;
                $value = $newValue;

                return true;
            },
        );
        $enabledPolicy->enforce();
        $enabled = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            fileEditorPolicy: $enabledPolicy,
        );

        $result = $enabled->fileEditor();

        self::assertSame('good', $result['status']);
        self::assertStringContainsString('disabled by the Cerrojo-managed lock', $result['description']);
        self::assertStringContainsString('Cerrojo supports multisite', $result['description']);
        self::assertStringContainsString('applies only to requests of the site where the Cerrojo preference is enabled', $result['description']);
        self::assertStringNotContainsString('global to the installation', $result['description']);
        self::assertStringNotContainsString('unavailable on multisite', $result['description']);
        self::assertStringContainsString('Open Cerrojo Security Toolkit', $result['actions']);
        self::assertStringNotContainsString('network administrator should manage', $result['actions']);

        $disabledPolicy = new FileEditorPolicy(
            static fn (): bool => false,
            static fn (): bool => true,
            static fn (): bool => true,
            static fn (): array => ['defined' => false, 'value' => null],
            static fn (): bool => true,
        );
        $disabled = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            fileEditorPolicy: $disabledPolicy,
        );
        $recommended = $disabled->fileEditor();

        self::assertSame('recommended', $recommended['status']);
        self::assertStringContainsString('Cerrojo supports multisite', $recommended['description']);
        self::assertStringContainsString('enable the plugin-managed lock', $recommended['actions']);
        self::assertStringNotContainsString('network administrator should manage', $recommended['actions']);
    }

    public function testFileEditorReportsExternalFalseConflictWithoutClaimingProtection(): void
    {
        $policy = new FileEditorPolicy(
            static fn (): bool => true,
            static fn (): bool => true,
            static fn (): bool => false,
            static fn (): array => ['defined' => true, 'value' => false],
            static fn (): bool => true,
        );
        $diagnostics = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            fileEditorPolicy: $policy,
        );

        $result = $diagnostics->fileEditor();

        self::assertSame('recommended', $result['status']);
        self::assertStringContainsString('editor is available', $result['description']);
        self::assertStringContainsString('defined outside Cerrojo', $result['description']);
        self::assertStringContainsString('will not override or remove', $result['actions']);
    }

    public function testLoginProtectionDiagnosticIsRecommendedWhenDisabledAndGoodWhenEnabledWithoutOverclaiming(): void
    {
        $disabled = $this->diagnostics()->loginProtection();
        self::assertSame('recommended', $disabled['status']);
        self::assertStringContainsString('disabled', $disabled['description']);
        self::assertStringContainsString('wp-login', $disabled['description']);
        self::assertStringContainsString('wp_authenticate()', $disabled['description']);
        self::assertStringContainsString('XML-RPC', $disabled['description']);
        self::assertStringContainsString('REST Application Passwords are not covered', $disabled['description']);
        self::assertStringContainsString('REMOTE_ADDR', $disabled['description']);
        self::assertStringContainsString('shared proxy', strtolower($disabled['description']));
        self::assertStringContainsString('transient', strtolower($disabled['description']));
        self::assertStringContainsString('race', strtolower($disabled['description']));
        self::assertStringContainsString('not WAF or DDoS protection', $disabled['description']);

        $enabledPolicy = new LoginProtectionPolicy(
            static fn (): int => 1000,
            static fn (): array => ['enabled' => true, 'generation' => 1],
        );
        $enabled = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            loginProtectionPolicy: $enabledPolicy,
        );
        self::assertSame('good', $enabled->loginProtection()['status']);
        self::assertStringContainsString('setting is enabled', $enabled->loginProtection()['description']);
        self::assertStringContainsString('does not guarantee', $enabled->loginProtection()['description']);
    }

    public function testXmlRpcPingbackDiagnosticUsesReadableSettingOnlyAndDoesNotOverclaimEnforcement(): void
    {
        $disabled = $this->diagnostics()->xmlRpcPingbackProtection();
        self::assertSame('recommended', $disabled['status']);
        self::assertStringContainsString('setting is disabled', $disabled['description']);

        $enabled = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            xmlRpcPingbackPolicy: new XmlRpcPingbackPolicy(static fn (): bool => true),
        );
        $result = $enabled->xmlRpcPingbackProtection();
        self::assertSame('good', $result['status']);
        self::assertStringContainsString('readable per-site', $result['description']);
        self::assertStringContainsString('pingback.ping', $result['description']);
        self::assertStringContainsString('pingback.extensions.getPingbacks', $result['description']);
        self::assertStringContainsString('later same-priority filters', $result['description']);
        self::assertStringContainsString('server, proxy, or CDN headers', $result['description']);
        self::assertStringContainsString('authenticated XML-RPC methods remain available', $result['description']);

        $unassessed = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            xmlRpcPingbackPolicy: new XmlRpcPingbackPolicy(static fn (): string => 'malformed'),
        );
        self::assertSame('recommended', $unassessed->xmlRpcPingbackProtection()['status']);
        self::assertStringContainsString('Not assessed', $unassessed->xmlRpcPingbackProtection()['description']);
    }

    public function testRestRouteControlsDiagnosticReportsOnlyReadableRuleCount(): void
    {
        $disabled = $this->diagnostics()->restRouteControls();
        self::assertSame('recommended', $disabled['status']);
        self::assertStringContainsString('0 selected REST route template rules', $disabled['description']);

        $enabled = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            restRouteControlsPolicy: new RestRouteControlsPolicy(static fn (): array => [
                'schema_version' => 1,
                    'rules' => [
                        ['method' => 'GET', 'route_pattern' => '/private-a'],
                        ['method' => 'POST', 'route_pattern' => '/private-b'],
                    ],
            ]),
        );
        $result = $enabled->restRouteControls();
        self::assertSame('good', $result['status']);
        self::assertStringContainsString('2 selected REST route template rules', $result['description']);
        self::assertStringNotContainsString('/private-a', $result['description']);
        self::assertStringNotContainsString('/private-b', $result['description']);
        self::assertStringContainsString('does not load the active catalog', $result['description']);

        $unassessed = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            restRouteControlsPolicy: new RestRouteControlsPolicy(static fn (): array => ['unexpected' => true]),
        );
        self::assertSame('recommended', $unassessed->restRouteControls()['status']);
        self::assertStringContainsString('Not assessed', $unassessed->restRouteControls()['description']);
    }

    public function testPluginActivityAlertDiagnosticReportsConfigurationWithoutClaimingDelivery(): void
    {
        $disabled = $this->diagnostics()->pluginActivityAlerts();
        self::assertSame('recommended', $disabled['status']);
        self::assertStringContainsString('disabled with 0 configured recipients', $disabled['description']);

        $policy = new PluginActivityAlertPolicy(
            static fn (): array => ['enabled' => true, 'recipients' => ['one@example.test', 'two@example.test']],
            validateEmail: static fn (string $email): bool => true,
        );
        $diagnostics = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            pluginActivityAlertPolicy: $policy,
        );
        $result = $diagnostics->pluginActivityAlerts();

        self::assertSame('good', $result['status']);
        self::assertStringContainsString('enabled with 2 configured recipients', $result['description']);
        self::assertStringContainsString('attempt sends', $result['description']);
        self::assertStringContainsString('does not prove delivery', $result['description']);
        self::assertStringContainsString('Cerrojo Security Toolkit > Hardening', $result['actions']);
    }

    public function testAdministratorAccountAlertDiagnosticRequiresReadableEnabledConfigurationWithRecipients(): void
    {
        $unassessed = $this->diagnostics()->administratorAccountAlerts();
        self::assertSame('recommended', $unassessed['status']);
        self::assertStringContainsString('Not assessed', $unassessed['description']);
        self::assertStringContainsString('complete administrator-event capture', $unassessed['description']);

        $disabledPolicy = new AdministratorAccountAlertPolicy(
            static fn (): array => ['enabled' => false, 'recipients' => ['one@example.test']],
            validateEmail: static fn (string $email): bool => true,
        );
        $disabled = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            administratorAccountAlertPolicy: $disabledPolicy,
        );
        self::assertSame('recommended', $disabled->administratorAccountAlerts()['status']);
        self::assertStringContainsString('disabled with 1 configured recipient', $disabled->administratorAccountAlerts()['description']);

        $enabledPolicy = new AdministratorAccountAlertPolicy(
            static fn (): array => ['enabled' => true, 'recipients' => ['one@example.test', 'two@example.test']],
            validateEmail: static fn (string $email): bool => true,
        );
        $enabled = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            administratorAccountAlertPolicy: $enabledPolicy,
        );
        $result = $enabled->administratorAccountAlerts();
        self::assertSame('good', $result['status']);
        self::assertStringContainsString('readable per-site', $result['description']);
        self::assertStringContainsString('enabled with 2 configured recipients', $result['description']);
        self::assertStringContainsString('does not prove wp_mail delivery', $result['description']);
        self::assertStringContainsString('complete event capture', $result['description']);
    }

    public function testSecurityHeaderDiagnosticReportsBaselineAndActiveGroupsWithoutClaimingDelivery(): void
    {
        $disabled = $this->diagnostics()->securityHeaders();
        self::assertSame('recommended', $disabled['status']);
        self::assertSame('Cerrojo: Security header preset', $disabled['label']);
        self::assertStringContainsString('baseline preference is disabled', $disabled['description']);
        self::assertStringContainsString('0 active optional groups (none)', $disabled['description']);

        $enabledPolicy = new SecurityHeadersPolicy(
            static fn (): bool => true,
            static fn (): bool => true,
            static fn (): array => ['resource_isolation', 'framing'],
        );
        $enabled = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            securityHeadersPolicy: $enabledPolicy,
        );
        $result = $enabled->securityHeaders();

        self::assertSame('good', $result['status']);
        self::assertStringContainsString('baseline preference is enabled', $result['description']);
        self::assertStringContainsString('2 active optional groups (framing, resource_isolation)', $result['description']);
        self::assertStringContainsString('configuration is not end-to-end delivery proof', $result['description']);
        self::assertStringContainsString('browser or CDN edge', $result['actions']);
        self::assertStringContainsString('per-site', $result['description']);
    }

    public function testOptionalGroupsAloneMakeTheDiagnosticConfiguredButNotProven(): void
    {
        $policy = new SecurityHeadersPolicy(
            static fn (): bool => false,
            static fn (): bool => true,
            static fn (): array => ['legacy_cross_domain'],
        );
        $diagnostics = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            securityHeadersPolicy: $policy,
        );

        $result = $diagnostics->securityHeaders();

        self::assertSame('good', $result['status']);
        self::assertStringContainsString('baseline preference is disabled', $result['description']);
        self::assertStringContainsString('1 active optional group (legacy_cross_domain)', $result['description']);
    }

    public function testBootstrapRegistersLoginProtectionHooksAtExactPrioritiesAndPreservesHeaderBehavior(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/Bootstrap.php');
        $policySource = (string) file_get_contents(dirname(__DIR__, 2) . '/src/Security/SecurityHeadersPolicy.php');
        $xmlRpcSource = (string) file_get_contents(dirname(__DIR__, 2) . '/src/Security/XmlRpcPingbackPolicy.php');

        self::assertStringContainsString("add_filter('authenticate', \$loginProtectionPolicy->filterAuthentication(...), 100, 3)", $source);
        self::assertStringContainsString("add_action('wp_login_failed', \$loginProtectionPolicy->recordFailure(...), 10, 2)", $source);
        self::assertStringContainsString("add_action('wp_login', \$loginProtectionPolicy->recordSuccess(...), 10, 2)", $source);
        self::assertStringContainsString("admin_post_' . LoginProtectionAdmin::POST_ACTION", $source);
        self::assertStringContainsString("admin_post_' . PluginActivityAlertAdmin::POST_ACTION", $source);
        self::assertStringContainsString("admin_post_' . XmlRpcPingbackAdmin::POST_ACTION", $source);
        self::assertStringContainsString("add_filter('xmlrpc_methods', \$xmlRpcPingbackPolicy->filterMethods(...), PHP_INT_MAX, 1)", $source);
        self::assertStringContainsString("add_filter('wp_headers', \$xmlRpcPingbackPolicy->filterHeaders(...), PHP_INT_MAX, 1)", $source);
        self::assertStringContainsString("add_filter('rest_request_before_callbacks', \$restRouteControlsPolicy->filterRequest(...), PHP_INT_MAX, 3)", $source);
        self::assertStringNotContainsString("add_filter('wp_is_application_passwords_available'", $source);
        self::assertStringNotContainsString("add_filter('rest_jsonp_enabled'", $source);
        self::assertStringContainsString("admin_post_' . RestRouteControlsAdmin::POST_ACTION", $source);
        self::assertStringContainsString("add_action('upgrader_process_complete', \$pluginActivityAlertPolicy->handleUpgraderProcessComplete(...), 10, 2)", $source);
        self::assertStringContainsString("add_action('activated_plugin', \$pluginActivityAlertPolicy->handleActivatedPlugin(...), 10, 2)", $source);
        self::assertStringContainsString("add_action('add_user_role', \$administratorAccountAlertPolicy->handleAddUserRole(...), 10, 2)", $source);
        self::assertStringContainsString("add_action('remove_user_role', \$administratorAccountAlertPolicy->handleRemoveUserRole(...), 10, 2)", $source);
        self::assertStringContainsString("add_action('deleted_user', \$administratorAccountAlertPolicy->handleDeletedUser(...), 10, 3)", $source);
        self::assertStringContainsString("admin_post_' . AdministratorAccountAlertAdmin::POST_ACTION", $source);
        self::assertStringNotContainsString("add_action('set_user_role'", $source);
        self::assertStringNotContainsString("add_action('user_register'", $source);
        self::assertStringNotContainsString("add_action('delete_user'", $source);
        self::assertStringContainsString("add_filter('wp_headers'", $source);
        self::assertStringNotContainsString('header(', $source . $policySource . $xmlRpcSource);
        self::assertStringNotContainsString('header_remove', $source . $xmlRpcSource);
        self::assertStringNotContainsString('send_headers', $source . $policySource . $xmlRpcSource);
        self::assertStringNotContainsString('switch_to_blog', $source . $xmlRpcSource);
    }

    #[DataProvider('runtimeBoundaryVersions')]
    public function testRuntimeBoundaryVersionsUseTheDocumentedTarget(
        string $wordpressVersion,
        string $phpVersion,
        string $expectedStatus,
    ): void {
        $this->values['wordpress_version'] = $wordpressVersion;
        $this->values['php_version'] = $phpVersion;

        $result = $this->diagnostics()->runtime();

        self::assertSame($expectedStatus, $result['status']);
        self::assertStringContainsString(
            sprintf('WordPress %s and PHP %s', $wordpressVersion, $phpVersion),
            $result['description'],
        );
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function runtimeBoundaryVersions(): iterable
    {
        yield 'WordPress lower bound' => ['6.8', '8.4.1', 'good'];
        yield 'WordPress below lower bound' => ['6.7', '8.4.1', 'recommended'];
        yield 'WordPress 7.1 target' => ['7.1', '8.4.1', 'good'];
        yield 'WordPress 7.1 patch target' => ['7.1.99', '8.4.1', 'good'];
        yield 'WordPress upper exclusive bound' => ['7.2', '8.4.1', 'recommended'];
        yield 'PHP upper supported patch' => ['7.1', '8.4.99', 'good'];
        yield 'PHP upper exclusive bound' => ['7.1', '8.5', 'recommended'];
    }

    public function testUnsupportedAndHostileRuntimeValuesAreNotCountedAsGoodOrReflected(): void
    {
        $this->values['wordpress_version'] = '<script>secret-token</script>';
        $this->values['php_version'] = '8.5.0';

        $result = $this->diagnostics()->runtime();

        self::assertSame('recommended', $result['status']);
        self::assertStringContainsString('Not assessed', $result['description']);
        self::assertStringContainsString('unavailable', $result['description']);
        self::assertStringNotContainsString('secret-token', $result['description']);
        self::assertStringNotContainsString('<script>', $result['description']);
    }

    public function testRuntimeVersionsAreEscapedAtPresentationTime(): void
    {
        $result = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => 'escaped[' . $value . ']',
        );

        self::assertStringContainsString('WordPress escaped[6.8.2] and PHP escaped[8.4.1]', $result->runtime()['description']);
    }

    public function testThrowingEscaperFailsOpenWithoutLeakingItsMessage(): void
    {
        $diagnostics = new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static function (string $value): never {
                throw new RuntimeException('secret-token');
            },
        );

        $result = $diagnostics->runtime();

        self::assertSame('recommended', $result['status']);
        self::assertStringContainsString('Not assessed', $result['description']);
        self::assertStringNotContainsString('secret-token', serialize($result));
    }

    public function testOneObservationFailureDoesNotStopOtherCallbacks(): void
    {
        $diagnostics = new SiteHealthDiagnostics(
            function (string $key): mixed {
                if ($key === 'is_ssl') {
                    throw new RuntimeException('secret-cookie-value');
                }

                return $this->values[$key];
            },
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
        );

        $transport = $diagnostics->transport();
        $editor = $diagnostics->fileEditor();

        self::assertSame('recommended', $transport['status']);
        self::assertStringContainsString('Not assessed', $transport['description']);
        self::assertStringNotContainsString('secret-cookie-value', serialize($transport));
        self::assertSame('good', $editor['status']);
        self::assertStringContainsString('editor is disabled', $editor['description']);
    }

    public function testKnownVulnerabilityDiagnosticIsRecommendedWhenNoCheckRanAndMakesNoRequest(): void
    {
        $calls = 0;
        $writes = 0;
        $report = new KnownVulnerabilityReport(
            httpGet: static function () use (&$calls): mixed { ++$calls; throw new RuntimeException('must not request'); },
            readOption: static fn (): mixed => null,
            writeOption: static function () use (&$writes): bool { ++$writes; return true; },
            lockAcquire: static fn (string $name, string $token): bool => true,
            lockRead: static fn (string $name): mixed => false,
            lockRelease: static fn (string $name, string $token): bool => false,
        );
        $diagnostics = new SiteHealthDiagnostics(
            knownVulnerabilityReport: $report,
            now: static fn (): int => 1_700_000_000,
        );

        $result = $diagnostics->knownVulnerabilities();

        self::assertSame('recommended', $result['status']);
        self::assertSame('bastion_security_wp_known_vulnerabilities', $result['test']);
        self::assertStringContainsString('No known-vulnerability check', $result['description']);
        self::assertSame(0, $calls);
        self::assertSame(0, $writes);
    }

    public function testKnownVulnerabilityDiagnosticIsCriticalWhenAnyComponentIsVulnerableAndCountsNotTrackedAndUnverified(): void
    {
        $snapshot = $this->knownSnapshot(1_700_000_000, [
            $this->knownComponent('core', 'core', 'vulnerable'),
            $this->knownComponent('plugin', 'single', 'not_tracked'),
            $this->knownComponent('plugin', 'broken', 'unverified'),
            $this->knownComponent('plugin', 'fine', 'no_known'),
        ]);
        $diagnostics = new SiteHealthDiagnostics(
            knownVulnerabilityReport: $this->reportWith($snapshot),
            now: static fn (): int => 1_700_000_100,
        );

        $result = $diagnostics->knownVulnerabilities();

        self::assertSame('critical', $result['status']);
        self::assertStringContainsString('1 component was not tracked', $result['description']);
        self::assertStringContainsString('1 component could not be verified', $result['description']);
        self::assertStringContainsString('not proof of safety', $result['description']);
    }

    public function testKnownVulnerabilityDiagnosticIsRecommendedWhenOlderThanSevenDaysAndGoodOtherwise(): void
    {
        $now = 1_700_000_000;
        foreach ([
            'exactly seven days is not older' => [$now - 604800, 'good'],
            'older than seven days' => [$now - 604801, 'recommended'],
        ] as $label => [$checkedAt, $expected]) {
            $diagnostics = new SiteHealthDiagnostics(
                knownVulnerabilityReport: $this->reportWith($this->knownSnapshot($checkedAt, [
                    $this->knownComponent('plugin', 'fine', 'no_known'),
                    $this->knownComponent('plugin', 'single', 'not_tracked'),
                    $this->knownComponent('plugin', 'broken', 'unverified'),
                    $this->knownComponent('plugin', 'other', 'not_tracked'),
                ])),
                now: static fn (): int => $now,
            );

            $result = $diagnostics->knownVulnerabilities();

            self::assertSame($expected, $result['status'], $label);
            self::assertStringContainsString('2 components were not tracked', $result['description'], $label);
            self::assertStringContainsString('1 component could not be verified', $result['description'], $label);
        }
    }

    public function testKnownVulnerabilityDiagnosticIsRecommendedWhenNoComponentWasAnswered(): void
    {
        $now = 1_700_000_000;
        foreach ([
            'all unverified and not tracked' => [
                $this->knownComponent('plugin', 'broken', 'unverified'),
                $this->knownComponent('plugin', 'single', 'not_tracked'),
            ],
            'all not tracked' => [
                $this->knownComponent('plugin', 'single', 'not_tracked'),
            ],
            'no components' => [],
        ] as $label => $components) {
            $diagnostics = new SiteHealthDiagnostics(
                knownVulnerabilityReport: $this->reportWith($this->knownSnapshot($now, $components)),
                now: static fn (): int => $now,
            );

            $result = $diagnostics->knownVulnerabilities();

            self::assertSame('recommended', $result['status'], $label);
            self::assertStringContainsString('No component was answered', $result['description'], $label);
            self::assertStringContainsString('not proof of safety', $result['description'], $label);
        }
    }

    public function testKnownVulnerabilityDiagnosticNeverShowsAStaleSnapshotAsCurrent(): void
    {
        $now = 1_700_000_000;
        $checkedAt = $now - 604801;
        $diagnostics = new SiteHealthDiagnostics(
            knownVulnerabilityReport: $this->reportWith($this->knownSnapshot($checkedAt, [
                $this->knownComponent('core', 'core', 'vulnerable'),
            ])),
            now: static fn (): int => $now,
        );

        $result = $diagnostics->knownVulnerabilities();

        self::assertSame('recommended', $result['status'], 'A stale snapshot is never reported as a current critical result.');
        self::assertStringContainsString('older than 7 days', $result['description']);
        self::assertStringContainsString('not current', $result['description']);
        self::assertStringContainsString('run a new check', $result['description']);
    }

    public function testKnownVulnerabilityDiagnosticTreatsMalformedSnapshotAsNoCheck(): void
    {
        $diagnostics = new SiteHealthDiagnostics(
            knownVulnerabilityReport: $this->reportWith(['schema' => 99, 'broken' => true]),
            now: static fn (): int => 1_700_000_000,
        );

        self::assertSame('recommended', $diagnostics->knownVulnerabilities()['status']);
    }

    public function testExposedFilesDiagnosticIsRecommendedWhenNoCheckRanAndMakesNoRequest(): void
    {
        $calls = 0;
        $writes = 0;
        $report = new ExposedFileReport(
            httpGet: static function () use (&$calls): mixed { ++$calls; throw new RuntimeException('must not probe'); },
            readOption: static fn (): mixed => null,
            writeOption: static function () use (&$writes): bool { ++$writes; return true; },
            lockAcquire: static fn (string $name, string $token): bool => true,
            lockRead: static fn (string $name): mixed => false,
            lockRelease: static fn (string $name, string $token): bool => false,
        );
        $diagnostics = new SiteHealthDiagnostics(
            exposedFileReport: $report,
            now: static fn (): int => 1_700_000_000,
        );

        $result = $diagnostics->exposedFiles();

        self::assertSame('recommended', $result['status']);
        self::assertSame('bastion_security_wp_exposed_files', $result['test']);
        self::assertStringContainsString('No exposed-files check', $result['description']);
        self::assertStringContainsString('not proof of safety', $result['description']);
        self::assertSame(0, $calls);
        self::assertSame(0, $writes);
    }

    #[DataProvider('criticalExposedProbes')]
    public function testExposedFilesDiagnosticIsCriticalForHighRiskExposedProbes(string $key): void
    {
        $snapshot = $this->exposedSnapshot(1_700_000_000, [$key => 'exposed']);
        $diagnostics = new SiteHealthDiagnostics(
            exposedFileReport: $this->exposedReportWith($snapshot),
            now: static fn (): int => 1_700_000_100,
        );

        $result = $diagnostics->exposedFiles();

        self::assertSame('critical', $result['status'], $key);
        self::assertStringContainsString('1 probe exposed', $result['description']);
        self::assertStringContainsString('from the server itself', $result['description']);
        self::assertStringContainsString('CDN or firewall may answer outside visitors differently', $result['description']);
    }

    /** @return array<string, array{0: string}> */
    public static function criticalExposedProbes(): array
    {
        return [
            'debug_log' => ['debug_log'],
            'env_file' => ['env_file'],
            'wp_config_backup' => ['wp_config_backup'],
            'git_repository' => ['git_repository'],
        ];
    }

    #[DataProvider('lowerRiskExposedProbes')]
    public function testExposedFilesDiagnosticIsRecommendedForOtherExposedProbes(string $key): void
    {
        $snapshot = $this->exposedSnapshot(1_700_000_000, [$key => 'exposed']);
        $diagnostics = new SiteHealthDiagnostics(
            exposedFileReport: $this->exposedReportWith($snapshot),
            now: static fn (): int => 1_700_000_100,
        );

        self::assertSame('recommended', $diagnostics->exposedFiles()['status'], $key);
    }

    /** @return array<string, array{0: string}> */
    public static function lowerRiskExposedProbes(): array
    {
        return [
            'uploads_listing' => ['uploads_listing'],
            'rest_user_listing' => ['rest_user_listing'],
            'author_enumeration' => ['author_enumeration'],
        ];
    }

    public function testExposedFilesDiagnosticIsRecommendedWhenAnyProbeWasUnverifiedAndGoodOnlyWithoutUnverified(): void
    {
        $withUnverified = $this->exposedSnapshot(1_700_000_000, ['env_file' => 'not_exposed', 'debug_log' => 'not_exposed', 'git_repository' => 'not_exposed', 'wp_config_backup' => 'not_exposed', 'uploads_listing' => 'not_exposed', 'rest_user_listing' => 'not_exposed', 'author_enumeration' => 'unverified']);
        $diagnostics = new SiteHealthDiagnostics(
            exposedFileReport: $this->exposedReportWith($withUnverified),
            now: static fn (): int => 1_700_000_100,
        );

        $result = $diagnostics->exposedFiles();

        self::assertSame('recommended', $result['status'], 'Any unverified probe makes Site Health recommended, never good.');
        self::assertStringContainsString('0 probes exposed', $result['description']);
        self::assertStringContainsString('1 probe could not be checked', $result['description']);
        self::assertStringContainsString('unverified is not proof of safety', $result['description']);

        $allChecked = $this->exposedSnapshot(1_700_000_000, []);
        $good = (new SiteHealthDiagnostics(
            exposedFileReport: $this->exposedReportWith($allChecked),
            now: static fn (): int => 1_700_000_100,
        ))->exposedFiles();
        self::assertSame('good', $good['status']);
        self::assertStringContainsString('0 probes exposed', $good['description']);
        self::assertStringContainsString('0 probes could not be checked', $good['description']);
    }

    public function testExposedFilesDiagnosticNamesTheLastSeenExposedDateAsNotCurrent(): void
    {
        $lastSeen = 1_700_000_000 - 3600;
        $snapshot = $this->exposedSnapshot(1_700_000_000, ['debug_log' => 'unverified'], ['debug_log' => $lastSeen]);
        $diagnostics = new SiteHealthDiagnostics(
            exposedFileReport: $this->exposedReportWith($snapshot),
            now: static fn (): int => 1_700_000_100,
        );

        $result = $diagnostics->exposedFiles();

        self::assertSame('recommended', $result['status']);
        self::assertStringContainsString(
            'A probe was last seen exposed on ' . gmdate('Y-m-d H:i:s T', $lastSeen) . ', not current.',
            $result['description'],
        );
    }

    public function testExposedFilesDiagnosticIsRecommendedWhenEveryProbeWasUnverified(): void
    {
        $snapshot = $this->exposedSnapshot(1_700_000_000, [
            'debug_log' => 'unverified',
            'env_file' => 'unverified',
            'wp_config_backup' => 'unverified',
            'git_repository' => 'unverified',
            'uploads_listing' => 'unverified',
            'rest_user_listing' => 'unverified',
            'author_enumeration' => 'unverified',
        ]);
        $diagnostics = new SiteHealthDiagnostics(
            exposedFileReport: $this->exposedReportWith($snapshot),
            now: static fn (): int => 1_700_000_100,
        );

        $result = $diagnostics->exposedFiles();

        self::assertSame('recommended', $result['status']);
        self::assertStringContainsString('0 probes exposed', $result['description']);
        self::assertStringContainsString('7 probes could not be checked', $result['description']);
        self::assertStringContainsString('unverified is not proof of safety', $result['description']);
    }

    public function testExposedFilesDiagnosticTreatsMalformedSnapshotAsNoCheck(): void
    {
        $diagnostics = new SiteHealthDiagnostics(
            exposedFileReport: $this->exposedReportWith(['schema' => 99, 'broken' => true]),
            now: static fn (): int => 1_700_000_000,
        );

        self::assertSame('recommended', $diagnostics->exposedFiles()['status']);
    }

    private function exposedReportWith(mixed $stored): ExposedFileReport
    {
        return new ExposedFileReport(
            httpGet: static function (): never { throw new RuntimeException('Site Health must not probe.'); },
            readOption: static fn (): mixed => $stored,
            writeOption: static fn (array $value): bool => false,
            lockAcquire: static fn (string $name, string $token): bool => true,
            lockRead: static fn (string $name): mixed => false,
            lockRelease: static fn (string $name, string $token): bool => false,
        );
    }

    /**
     * @param array<string, string> $statuses
     * @param array<string, int> $lastExposedAt
     * @return array<string, mixed>
     */
    private function exposedSnapshot(int $checkedAt, array $statuses, array $lastExposedAt = []): array
    {
        $probes = [];
        foreach (ExposedFileReport::PROBE_KEYS as $key) {
            $status = $statuses[$key] ?? 'not_exposed';
            $exposedAt = $lastExposedAt[$key] ?? 0;
            if ($key === ExposedFileReport::PROBE_WP_CONFIG_BACKUP) {
                $probes[] = ['key' => $key, 'status' => $status, 'http_code' => $status === 'unverified' ? 0 : 200, 'reason' => $status === 'unverified' ? 'timeout' : '', 'last_exposed_at' => $exposedAt, 'suffixes' => $status === 'exposed' ? ['.bak'] : [], 'unchecked_suffixes' => $status === 'unverified' ? ['.bak'] : [], 'unchecked_reasons' => $status === 'unverified' ? ['.bak' => 'timeout'] : []];
            } elseif ($key === ExposedFileReport::PROBE_REST_USER_LISTING) {
                $probes[] = ['key' => $key, 'status' => $status, 'http_code' => $status === 'unverified' ? 0 : 200, 'reason' => $status === 'unverified' ? 'timeout' : '', 'last_exposed_at' => $exposedAt, 'user_count' => $status === 'exposed' ? 2 : 0, 'user_count_partial' => false];
            } else {
                $probes[] = ['key' => $key, 'status' => $status, 'http_code' => $status === 'unverified' ? 0 : 200, 'reason' => $status === 'unverified' ? 'timeout' : '', 'last_exposed_at' => $exposedAt];
            }
        }
        $requests = [];
        foreach (ExposedFileReport::REQUEST_KEYS as $requestKey) {
            $requests[] = ['key' => $requestKey, 'unanswered' => false, 'last_answered_at' => $checkedAt, 'last_exposed_at' => 0, 'last_attempt_at' => $checkedAt];
        }

        return [
            'schema' => 4,
            'checked_at' => $checkedAt,
            'requests' => $requests,
            'probes' => $probes,
        ];
    }

    private function reportWith(mixed $stored): KnownVulnerabilityReport
    {
        return new KnownVulnerabilityReport(
            httpGet: static function (): never { throw new RuntimeException('Site Health must not make a request.'); },
            readOption: static fn (): mixed => $stored,
            writeOption: static fn (array $value): bool => false,
            lockAcquire: static fn (string $name, string $token): bool => true,
            lockRead: static fn (string $name): mixed => false,
            lockRelease: static fn (string $name, string $token): bool => false,
        );
    }

    /** @param list<array<string, mixed>> $components
     *  @return array<string, mixed>
     */
    private function knownSnapshot(int $checkedAt, array $components): array
    {
        return [
            'schema' => 2,
            'checked_at' => $checkedAt,
            'source' => 'https://www.wpvulnerability.net/',
            'components' => $components,
        ];
    }

    /** @return array<string, mixed> */
    private function knownComponent(string $kind, string $slug, string $status): array
    {
        $entries = [];
        if ($status === 'vulnerable') {
            $entries[] = [
                'uuid' => 'uuid',
                'source_id' => 'CVE-2024-0001',
                'name' => 'Vulnerability',
                'cves' => ['CVE-2024-0001'],
                'cvss_score' => '7.5',
                'cvss_severity' => 'high',
                'min_version' => null,
                'min_operator' => null,
                'max_version' => null,
                'max_operator' => null,
                'unfixed' => false,
                'sources' => [],
            ];
        }

        return [
            'kind' => $kind,
            'slug' => $slug,
            'name' => ucfirst($slug),
            'installed' => '1.0',
            'status' => $status,
            'unverified_reason' => $status === 'unverified' ? 'transport' : '',
            'checked_at' => 1_700_000_000,
            'closed' => false,
            'closed_reason' => '',
            'entry_count' => $status === 'vulnerable' ? 1 : 0,
            'malformed_count' => 0,
            'entries' => $entries,
        ];
    }

    private function diagnostics(): SiteHealthDiagnostics
    {
        return new SiteHealthDiagnostics(
            fn (string $key): mixed => $this->values[$key],
            static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES, 'UTF-8'),
            securityHeadersPolicy: new SecurityHeadersPolicy(static fn (): bool => false, static fn (): bool => true),
            xmlRpcPingbackPolicy: new XmlRpcPingbackPolicy(static fn (): bool => false),
            restRouteControlsPolicy: new RestRouteControlsPolicy(static fn (): bool => false),
        );
    }
}
