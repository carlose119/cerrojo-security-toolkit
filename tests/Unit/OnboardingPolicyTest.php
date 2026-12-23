<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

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
 * Onboarding decision layer: the suggested safe set is exactly the four
 * reversible controls, the one-click apply touches nothing outside that set,
 * and the global rollback disables every control the plugin owns while keeping
 * every stored option, recipient list, baseline and last result.
 *
 * Every policy is the real policy over an in-memory option store, so the exact
 * public arguments each policy receives are observable.
 */
final class OnboardingPolicyTest extends TestCase
{
    /** @var list<string> */
    private const SUGGESTED_KEYS = ['file_editor_lock', 'login_protection', 'xmlrpc_pingback', 'security_headers_baseline'];

    /** @var list<string> */
    private const ROLLBACK_KEYS = [
        'file_editor_lock',
        'login_protection',
        'xmlrpc_pingback',
        'security_headers_baseline',
        'security_header_groups',
        'rest_route_controls',
        'administrator_account_alerts',
        'critical_settings_alerts',
        'plugin_activity_alerts',
        'file_integrity_alerts',
        'known_vulnerability_alerts',
        'webhook_channels',
    ];

    /** @var array<string, mixed> */
    private array $store = [];

    /** @var array<string, int> */
    private array $reads = [];

    /** @var array<string, int> */
    private array $writes = [];

    /** @var array<string, list<mixed>> */
    private array $written = [];

    /** @var array<string, int> */
    private array $factoryCalls = [];

    /** @var array<string, mixed> */
    private array $flags = [];

    /** @var list<string> */
    private array $cronCleared = [];

    public function testSuggestedReturnsExactlyTheFourReversibleControlsWithTheirCurrentStates(): void
    {
        $policy = $this->policy();

        $suggested = $policy->suggested();

        self::assertSame(self::SUGGESTED_KEYS, array_column($suggested, 'key'));
        foreach ($suggested as $item) {
            self::assertSame(['key', 'label', 'enabled'], array_keys($item));
            self::assertIsString($item['label']);
            self::assertNotSame('', $item['label'], 'Every suggested control carries a label.');
            self::assertFalse($item['enabled'], 'An unconfigured site starts with every suggested control disabled.');
        }

        $policy = $this->policy([
            FileEditorPolicy::OPTION_NAME => true,
            LoginProtectionPolicy::CONFIG_OPTION => ['enabled' => true, 'generation' => 2],
        ]);
        $states = [];
        foreach ($policy->suggested() as $item) {
            $states[$item['key']] = $item['enabled'];
        }

        self::assertSame([
            'file_editor_lock' => true,
            'login_protection' => true,
            'xmlrpc_pingback' => false,
            'security_headers_baseline' => false,
        ], $states);

        $policy = $this->policy([
            XmlRpcPingbackPolicy::OPTION_NAME => true,
            SecurityHeadersPolicy::OPTION_NAME => true,
        ]);
        $states = [];
        foreach ($policy->suggested() as $item) {
            $states[$item['key']] = $item['enabled'];
        }

        self::assertSame([
            'file_editor_lock' => false,
            'login_protection' => false,
            'xmlrpc_pingback' => true,
            'security_headers_baseline' => true,
        ], $states);
    }

    public function testSuggestedNeverDependsOnAlertWebhookRestOrTripwireState(): void
    {
        $policy = $this->policy($this->enabledSeed(), ['forbid_factories' => ['rest', 'admin_alert', 'critical_alert', 'plugin_alert', 'tripwire', 'webhooks']]);

        $policy->suggested();

        foreach (['rest', 'admin_alert', 'critical_alert', 'plugin_alert', 'tripwire', 'webhooks'] as $key) {
            self::assertSame(0, $this->factoryCalls[$key] ?? 0, 'suggested() must not build ' . $key);
        }
        foreach ([
            RestRouteControlsPolicy::OPTION_NAME,
            AdministratorAccountAlertPolicy::OPTION_NAME,
            CriticalSettingsAlertPolicy::OPTION_NAME,
            PluginActivityAlertPolicy::OPTION_NAME,
            FileIntegrityAlertPolicy::OPTION_NAME,
            WebhookChannelsPolicy::OPTION_NAME,
        ] as $option) {
            self::assertSame(0, $this->reads[$option] ?? 0, 'suggested() must not read ' . $option);
            self::assertSame(0, $this->writes[$option] ?? 0, 'suggested() must not write ' . $option);
        }
    }

    public function testApplySuggestedEnablesOnlyMissingControlsAndLeavesEnabledOnesUntouched(): void
    {
        $policy = $this->policy(
            [
                FileEditorPolicy::OPTION_NAME => true,
                SecurityHeadersPolicy::OPTION_NAME => true,
                LoginProtectionPolicy::CONFIG_OPTION => ['enabled' => false, 'generation' => 1],
                XmlRpcPingbackPolicy::OPTION_NAME => false,
            ],
            ['forbid_factories' => ['rest', 'admin_alert', 'critical_alert', 'plugin_alert', 'tripwire', 'webhooks']],
        );

        $result = $policy->applySuggested();

        self::assertSame(['applied' => 2, 'unchanged' => 2, 'failed' => 0], [
            'applied' => $result['applied'],
            'unchanged' => $result['unchanged'],
            'failed' => $result['failed'],
        ]);
        self::assertSame([
            'file_editor_lock' => 'unchanged',
            'login_protection' => 'enabled',
            'xmlrpc_pingback' => 'updated',
            'security_headers_baseline' => 'unchanged',
        ], $result['results']);
        self::assertSame(self::SUGGESTED_KEYS, array_keys($result['results']), 'Only the suggested keys are reported.');

        self::assertSame(0, $this->writes[FileEditorPolicy::OPTION_NAME] ?? 0, 'An already enabled control is never enabled again.');
        self::assertSame(0, $this->writes[SecurityHeadersPolicy::OPTION_NAME] ?? 0, 'An already enabled control is never enabled again.');
        self::assertSame(1, $this->writes[LoginProtectionPolicy::CONFIG_OPTION] ?? 0);
        self::assertSame(['enabled' => true, 'generation' => 1], $this->written[LoginProtectionPolicy::CONFIG_OPTION][0]);
        self::assertSame(1, $this->writes[XmlRpcPingbackPolicy::OPTION_NAME] ?? 0);
        self::assertSame([true], $this->written[XmlRpcPingbackPolicy::OPTION_NAME]);

        foreach (['rest', 'admin_alert', 'critical_alert', 'plugin_alert', 'tripwire', 'webhooks'] as $key) {
            self::assertSame(0, $this->factoryCalls[$key] ?? 0, 'applySuggested() must not build ' . $key);
        }
        self::assertSame(0, $this->writes[RestRouteControlsPolicy::OPTION_NAME] ?? 0, 'REST rules are never touched by apply.');
        self::assertSame(0, $this->reads[RestRouteControlsPolicy::OPTION_NAME] ?? 0, 'REST rules are never read by apply.');
        self::assertSame(0, $this->writes[AdministratorAccountAlertPolicy::OPTION_NAME] ?? 0);
        self::assertSame(0, $this->writes[CriticalSettingsAlertPolicy::OPTION_NAME] ?? 0);
        self::assertSame(0, $this->writes[PluginActivityAlertPolicy::OPTION_NAME] ?? 0);
        self::assertSame(0, $this->writes[FileIntegrityAlertPolicy::OPTION_NAME] ?? 0);
        self::assertSame(0, $this->writes[WebhookChannelsPolicy::OPTION_NAME] ?? 0);
    }

    public function testApplySuggestedMapsWriteFailuresExternalConflictAndUnavailableIntoFailedAndKeepsGoing(): void
    {
        $policy = $this->policy(
            [SecurityHeadersPolicy::OPTION_NAME => false],
            ['fail_write' => [SecurityHeadersPolicy::OPTION_NAME]],
        );

        $result = $policy->applySuggested();

        self::assertSame(3, $result['applied']);
        self::assertSame(0, $result['unchanged']);
        self::assertSame(1, $result['failed']);
        self::assertSame([
            'file_editor_lock' => 'updated',
            'login_protection' => 'enabled',
            'xmlrpc_pingback' => 'updated',
            'security_headers_baseline' => 'write_failed',
        ], $result['results']);
        self::assertFalse($this->store[SecurityHeadersPolicy::OPTION_NAME], 'A failed write leaves the control as it was.');

        $policy = $this->policy([FileEditorPolicy::OPTION_NAME => false], ['external_defined' => true]);
        $conflict = $policy->applySuggested();

        self::assertSame('external_conflict', $conflict['results']['file_editor_lock']);
        self::assertSame(1, $conflict['failed']);
        self::assertSame(3, $conflict['applied'], 'A conflict on one control does not stop the others.');

        $policy = $this->policy([XmlRpcPingbackPolicy::OPTION_NAME => false], ['null_factories' => ['xmlrpc_pingback']]);
        $unavailable = $policy->applySuggested();

        self::assertSame('unavailable', $unavailable['results']['xmlrpc_pingback'], 'A policy that cannot be built is reported as unavailable.');
        self::assertSame(1, $unavailable['failed']);
        self::assertSame(3, $unavailable['applied']);
        self::assertFalse($this->store[XmlRpcPingbackPolicy::OPTION_NAME], 'An unavailable control is left as it was.');

        $policy = $this->policy(
            [FileEditorPolicy::OPTION_NAME => false],
            ['throw_write' => [FileEditorPolicy::OPTION_NAME]],
        );
        $thrown = $policy->applySuggested();

        self::assertSame('unavailable', $thrown['results']['file_editor_lock'], 'A throwing write seam is reported, not thrown.');
        self::assertSame(1, $thrown['failed']);
        self::assertSame(3, $thrown['applied'], 'A thrown seam on one item does not stop the remaining items.');
        self::assertTrue($this->store[LoginProtectionPolicy::CONFIG_OPTION]['enabled'] ?? false);
        self::assertTrue($this->store[SecurityHeadersPolicy::OPTION_NAME] ?? false);
    }

    public function testApplySuggestedSurvivesANullOrThrowingPolicyFactory(): void
    {
        $policy = $this->policy([], ['throw_factories' => ['login_protection', 'xmlrpc_pingback']]);

        $result = $policy->applySuggested();

        self::assertSame([
            'file_editor_lock' => 'updated',
            'login_protection' => 'unavailable',
            'xmlrpc_pingback' => 'unavailable',
            'security_headers_baseline' => 'updated',
        ], $result['results']);
        self::assertSame(2, $result['applied']);
        self::assertSame(2, $result['failed']);

        $nullFactory = new OnboardingPolicy(
            fileEditor: static fn (): ?FileEditorPolicy => null,
            loginProtection: static fn (): ?LoginProtectionPolicy => null,
            xmlrpcPingback: static fn (): ?XmlRpcPingbackPolicy => null,
            securityHeaders: static fn (): ?SecurityHeadersPolicy => null,
        );
        $suggested = $nullFactory->suggested();
        self::assertSame(self::SUGGESTED_KEYS, array_column($suggested, 'key'));
        $result = $nullFactory->applySuggested();
        self::assertSame(array_fill_keys(self::SUGGESTED_KEYS, 'unavailable'), $result['results']);
        self::assertSame(0, $result['applied']);
        self::assertSame(4, $result['failed']);
    }

    public function testRollbackAllDisablesEveryOwnedControlWithTheExactArgumentsAndKeepsEveryStoredOption(): void
    {
        $policy = $this->policy($this->enabledSeed());
        $keysBefore = array_keys($this->store);

        $result = $policy->rollbackAll();

        self::assertSame(self::ROLLBACK_KEYS, array_keys($result['results']));
        self::assertSame([
            'file_editor_lock' => 'updated',
            'login_protection' => 'disabled',
            'xmlrpc_pingback' => 'updated',
            'security_headers_baseline' => 'updated',
            'security_header_groups' => 'updated',
            'rest_route_controls' => 'updated',
            'administrator_account_alerts' => 'updated',
            'critical_settings_alerts' => 'updated',
            'plugin_activity_alerts' => 'disabled',
            'file_integrity_alerts' => 'disabled',
            'known_vulnerability_alerts' => 'disabled',
            'webhook_channels' => 'updated',
        ], $result['results']);
        self::assertSame(12, $result['changed']);
        self::assertContains(KnownVulnerabilityAlertPolicy::CRON_HOOK, $this->cronCleared);
        self::assertSame(0, $result['unchanged']);
        self::assertSame(0, $result['failed']);

        self::assertFalse($this->store[FileEditorPolicy::OPTION_NAME]);
        self::assertSame(['enabled' => false, 'generation' => 5], $this->store[LoginProtectionPolicy::CONFIG_OPTION]);
        self::assertFalse($this->store[XmlRpcPingbackPolicy::OPTION_NAME]);
        self::assertFalse($this->store[SecurityHeadersPolicy::OPTION_NAME]);
        self::assertSame([], $this->store[SecurityHeadersPolicy::GROUPS_OPTION_NAME]);
        self::assertSame(
            ['schema_version' => 1, 'rules' => []],
            $this->store[RestRouteControlsPolicy::OPTION_NAME],
            'REST route blocks are cleared through saveRules([]), the option is kept.',
        );
        self::assertSame(
            ['enabled' => false, 'recipients' => ['admin@example.com']],
            $this->store[AdministratorAccountAlertPolicy::OPTION_NAME],
            'Administrator account alert recipients are preserved.',
        );
        self::assertSame(
            ['schema_version' => 1, 'enabled' => false, 'recipients' => ['alerts@example.com']],
            $this->store[CriticalSettingsAlertPolicy::OPTION_NAME],
            'URL change alert recipients are preserved.',
        );
        self::assertSame(
            ['enabled' => false, 'recipients' => ['plugins@example.com']],
            $this->store[PluginActivityAlertPolicy::OPTION_NAME],
            'Plugin activity alert recipients are preserved.',
        );
        self::assertSame(
            ['schema' => 1, 'enabled' => false, 'recipients' => ['tripwire@example.com'], 'known' => []],
            $this->store[FileIntegrityAlertPolicy::OPTION_NAME],
            'Tripwire recipients and known findings are preserved.',
        );
        self::assertSame(
            ['schema' => 1, 'enabled' => false, 'recipients' => ['vulns@example.com'], 'alerted' => ['plugin:demo|uuid-demo'], 'overflow' => 0],
            $this->store[KnownVulnerabilityAlertPolicy::OPTION_NAME],
            'Known-vulnerability alert recipients and alerted set are preserved.',
        );
        self::assertSame(
            ['plugins', 'themes'],
            $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME],
            'Tripwire surfaces are preserved: the surfaces option is never written.',
        );
        self::assertSame(0, $this->writes[FileIntegrityScanner::SURFACES_OPTION_NAME] ?? 0);
        self::assertSame([
            'schema' => 1,
            'enabled' => false,
            'channels' => [
                ['type' => 'slack', 'target' => 'https://hooks.slack.com/services/T/B/X', 'credential' => ''],
                ['type' => 'telegram', 'target' => '123456789', 'credential' => '12345:AAbbCCddEEffGGhhIIjjKK'],
            ],
        ], $this->store[WebhookChannelsPolicy::OPTION_NAME], 'Webhook channels are disabled with the stored list kept.');

        self::assertSame($keysBefore, array_keys($this->store), 'Rollback deletes no option.');
    }

    public function testRollbackAllDisablesWebhooksViaSetEnabledWithoutRebuildingChannelLines(): void
    {
        $channels = [
            ['type' => 'json', 'target' => 'https://monitor.example.test/hooks/a|b"c\\d', 'credential' => ''],
            ['type' => 'telegram', 'target' => '123456789', 'credential' => '12345:AAbbCCddEEffGGhhIIjjKK'],
        ];
        $seed = $this->enabledSeed();
        $seed[WebhookChannelsPolicy::OPTION_NAME] = ['schema' => 1, 'enabled' => true, 'channels' => $channels];

        $policy = $this->policy($seed);
        $result = $policy->rollbackAll();

        self::assertSame('updated', $result['results']['webhook_channels'], 'Rollback calls setEnabled(), which reports updated.');
        self::assertSame($channels, $this->store[WebhookChannelsPolicy::OPTION_NAME]['channels'], 'Stored channels are kept byte-for-byte without delimiter round-tripping.');
        self::assertFalse($this->store[WebhookChannelsPolicy::OPTION_NAME]['enabled']);
    }

    public function testRollbackAllCountsUnchangedOperationsWhenEverythingIsAlreadyOff(): void
    {
        $policy = $this->policy();
        $before = $this->store;

        $result = $policy->rollbackAll();

        self::assertSame(self::ROLLBACK_KEYS, array_keys($result['results']));
        self::assertSame(0, $result['changed']);
        self::assertSame(12, $result['unchanged']);
        self::assertSame(0, $result['failed']);
        self::assertSame([
            'file_editor_lock' => 'unchanged',
            'login_protection' => 'unchanged',
            'xmlrpc_pingback' => 'unchanged',
            'security_headers_baseline' => 'unchanged',
            'security_header_groups' => 'unchanged',
            'rest_route_controls' => 'unchanged',
            'administrator_account_alerts' => 'unchanged',
            'critical_settings_alerts' => 'unchanged',
            'plugin_activity_alerts' => 'unchanged',
            'file_integrity_alerts' => 'unchanged',
            'known_vulnerability_alerts' => 'unchanged',
            'webhook_channels' => 'unchanged',
        ], $result['results']);
        self::assertSame($before, $this->store, 'A rollback of an already-off site writes nothing.');
    }

    public function testRollbackAllReportsFailuresAndThrownSeamsPerItemWithoutStopping(): void
    {
        $policy = $this->policy(
            $this->enabledSeed(),
            [
                'fail_write' => [FileEditorPolicy::OPTION_NAME, RestRouteControlsPolicy::OPTION_NAME],
                'throw_write' => [LoginProtectionPolicy::CONFIG_OPTION],
                'throw_factories' => ['webhooks'],
            ],
        );

        $result = $policy->rollbackAll();

        self::assertSame('write_failed', $result['results']['file_editor_lock']);
        self::assertSame('unavailable', $result['results']['login_protection'], 'A thrown seam is caught per item.');
        self::assertSame('write_failed', $result['results']['rest_route_controls']);
        self::assertSame('unavailable', $result['results']['webhook_channels'], 'A throwing factory is caught per item.');
        self::assertSame(4, $result['failed']);
        self::assertSame(8, $result['changed']);
        self::assertSame(0, $result['unchanged']);
        self::assertFalse($this->store[KnownVulnerabilityAlertPolicy::OPTION_NAME]['enabled']);

        self::assertFalse($this->store[XmlRpcPingbackPolicy::OPTION_NAME], 'Later controls still run after an earlier throw.');
        self::assertFalse($this->store[SecurityHeadersPolicy::OPTION_NAME]);
        self::assertSame([], $this->store[SecurityHeadersPolicy::GROUPS_OPTION_NAME]);
        self::assertFalse($this->store[FileIntegrityAlertPolicy::OPTION_NAME]['enabled']);
        self::assertTrue($this->store[FileEditorPolicy::OPTION_NAME], 'A failed write leaves the prior value.');
        self::assertSame(
            [['method' => 'GET', 'route_pattern' => '/wp/v2/users']],
            $this->store[RestRouteControlsPolicy::OPTION_NAME]['rules'],
            'A failed REST clear leaves the stored rules untouched.'
        );
    }

    public function testTheSharedSuccessMapIsTheClosedSetOfKnownSuccessCodes(): void
    {
        self::assertSame(
            ['updated', 'enabled', 'disabled', 'saved', 'cleared', 'reset', 'unchanged'],
            array_keys(OnboardingPolicy::SUCCESS_CODES),
            'The map is shared with the admin panel and lists every code a policy reports for a success.',
        );

        foreach (['write_failed', 'unavailable', 'external_conflict', 'invalid_recipients', 'invalid_channels', 'surfaces_required', ''] as $notSuccess) {
            self::assertArrayNotHasKey($notSuccess, OnboardingPolicy::SUCCESS_CODES, $notSuccess . ' is a failure code.');
        }
    }

    public function testDefaultConstructionWithoutWordPressReportsUnavailableInsteadOfThrowing(): void
    {
        self::assertFalse(
            function_exists('get_option'),
            'The unit suite must run without WordPress option functions for this default-guard check to mean anything.',
        );

        $policy = new OnboardingPolicy();

        $suggested = $policy->suggested();
        self::assertSame(self::SUGGESTED_KEYS, array_column($suggested, 'key'));
        foreach ($suggested as $item) {
            self::assertIsString($item['label']);
            self::assertNotSame('', $item['label']);
            self::assertFalse($item['enabled'], 'Without WordPress functions no control can be reported as enabled.');
        }

        $apply = $policy->applySuggested();
        self::assertSame(0, $apply['applied']);
        self::assertSame(0, $apply['unchanged']);
        self::assertSame(4, $apply['failed']);
        self::assertSame(array_fill_keys(self::SUGGESTED_KEYS, 'unavailable'), $apply['results']);

        $rollback = $policy->rollbackAll();
        self::assertSame(0, $rollback['changed']);
        self::assertSame(0, $rollback['unchanged']);
        self::assertSame(12, $rollback['failed']);
        self::assertSame(array_fill_keys(self::ROLLBACK_KEYS, 'unavailable'), $rollback['results']);
    }

    /**
     * @param array<string, mixed> $seed
     * @param array<string, mixed> $flags
     */
    private function policy(array $seed = [], array $flags = []): OnboardingPolicy
    {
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
        $this->reads = [];
        $this->writes = [];
        $this->written = [];
        $this->factoryCalls = [];
        $this->flags = $flags;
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
                if (in_array($key, $flags['null_factories'] ?? [], true)) {
                    return null;
                }

                return $factory();
            };
        };

        return new OnboardingPolicy(
            fileEditor: $guard('file_editor', fn (): FileEditorPolicy => new FileEditorPolicy(
                readOption: fn (): bool => (bool) $this->recordRead(FileEditorPolicy::OPTION_NAME),
                writeOption: fn (bool $value): bool => $this->recordWrite(FileEditorPolicy::OPTION_NAME, $value),
                isMultisite: static fn (): bool => false,
                constantState: fn (): array => [
                    'defined' => (bool) ($this->flags['external_defined'] ?? false),
                    'value' => ($this->flags['external_defined'] ?? false) ? true : null,
                ],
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
        $this->reads[$name] = ($this->reads[$name] ?? 0) + 1;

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

        $this->written[$name][] = $value;
        $this->store[$name] = $value;

        return true;
    }
}
