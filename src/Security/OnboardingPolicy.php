<?php

declare(strict_types=1);

namespace BastionSecurityWP\Security;

use BastionSecurityWP\FileIntegrityBaseline;
use Closure;
use Throwable;

/**
 * Decision layer of the onboarding quick setup: the suggested safe set, the
 * one-click apply of that set, and the global rollback of every control this
 * plugin owns.
 *
 * The suggested set is exactly the four reversible controls that need no
 * configuration from the administrator: the file editor lock, Login
 * Protection, XML-RPC Pingback Protection and the security headers baseline.
 * Alert delivery tools, webhook channels, REST route blocks and the file change
 * tripwire need recipients, endpoints or rules only the administrator can
 * decide, so the quick setup never enables them.
 *
 * Apply only enables suggested controls that are still off and never calls any
 * API outside the suggested set. Rollback disables every control this plugin
 * owns, including the opt-in known-vulnerability daily alerts and their
 * scheduled event, through each policy's existing public method, preserving
 * recipients, watched surfaces, baselines, last results and metrics: it never
 * deletes an option and never touches WordPress core, other files or other plugins.
 * Every dependency is a factory closure so the policies are built only when
 * their WordPress functions exist and nothing is written at construction.
 */
final class OnboardingPolicy
{
    /**
     * The closed map of codes a policy reports for a successful operation.
     * Apply and rollback count their outcomes from it, and the admin panel's
     * redirect marks failed controls against it: any code outside this map is
     * a failure. The map is shared so both layers can never disagree about
     * what counts as a success.
     */
    public const SUCCESS_CODES = [
        'updated' => true,
        'enabled' => true,
        'disabled' => true,
        'saved' => true,
        'cleared' => true,
        'reset' => true,
        'unchanged' => true,
    ];

    /** @var Closure(): ?FileEditorPolicy */
    private Closure $fileEditor;

    /** @var Closure(): ?LoginProtectionPolicy */
    private Closure $loginProtection;

    /** @var Closure(): ?XmlRpcPingbackPolicy */
    private Closure $xmlrpcPingback;

    /** @var Closure(): ?SecurityHeadersPolicy */
    private Closure $securityHeaders;

    /** @var Closure(): ?RestRouteControlsPolicy */
    private Closure $restRouteControls;

    /** @var Closure(): ?AdministratorAccountAlertPolicy */
    private Closure $administratorAccountAlerts;

    /** @var Closure(): ?CriticalSettingsAlertPolicy */
    private Closure $criticalSettingsAlerts;

    /** @var Closure(): ?PluginActivityAlertPolicy */
    private Closure $pluginActivityAlerts;

    /** @var Closure(): ?FileIntegrityAlertPolicy */
    private Closure $fileIntegrityAlerts;

    /** @var Closure(): ?WebhookChannelsPolicy */
    private Closure $webhookChannels;

    /** @var Closure(): ?KnownVulnerabilityAlertPolicy */
    private Closure $knownVulnerabilityAlerts;

    /** @var Closure(string): mixed */
    private Closure $cronClear;

    /**
     * Each argument is a factory closure returning the policy instance to use,
     * or null when the WordPress option functions it depends on are absent.
     * The default factories check for those functions before building the real
     * policy; wiring that shares one policy instance with the rest of the
     * plugin injects `static fn (): FileEditorPolicy => $shared` instead.
     */
    public function __construct(
        ?callable $fileEditor = null,
        ?callable $loginProtection = null,
        ?callable $xmlrpcPingback = null,
        ?callable $securityHeaders = null,
        ?callable $restRouteControls = null,
        ?callable $administratorAccountAlerts = null,
        ?callable $criticalSettingsAlerts = null,
        ?callable $pluginActivityAlerts = null,
        ?callable $fileIntegrityAlerts = null,
        ?callable $webhookChannels = null,
        ?callable $knownVulnerabilityAlerts = null,
        ?callable $cronClear = null,
    ) {
        $this->fileEditor = Closure::fromCallable($fileEditor ?? static fn (): ?FileEditorPolicy => self::wordpressOptionFunctionsAvailable() ? new FileEditorPolicy() : null);
        $this->loginProtection = Closure::fromCallable($loginProtection ?? static fn (): ?LoginProtectionPolicy => self::wordpressOptionFunctionsAvailable() ? new LoginProtectionPolicy() : null);
        $this->xmlrpcPingback = Closure::fromCallable($xmlrpcPingback ?? static fn (): ?XmlRpcPingbackPolicy => self::wordpressOptionFunctionsAvailable() ? new XmlRpcPingbackPolicy() : null);
        $this->securityHeaders = Closure::fromCallable($securityHeaders ?? static fn (): ?SecurityHeadersPolicy => self::wordpressOptionFunctionsAvailable() ? new SecurityHeadersPolicy() : null);
        $this->restRouteControls = Closure::fromCallable($restRouteControls ?? static fn (): ?RestRouteControlsPolicy => self::wordpressOptionFunctionsAvailable() ? new RestRouteControlsPolicy() : null);
        $this->administratorAccountAlerts = Closure::fromCallable($administratorAccountAlerts ?? static fn (): ?AdministratorAccountAlertPolicy => self::wordpressOptionFunctionsAvailable() ? new AdministratorAccountAlertPolicy() : null);
        $this->criticalSettingsAlerts = Closure::fromCallable($criticalSettingsAlerts ?? static fn (): ?CriticalSettingsAlertPolicy => self::wordpressOptionFunctionsAvailable() ? new CriticalSettingsAlertPolicy() : null);
        $this->pluginActivityAlerts = Closure::fromCallable($pluginActivityAlerts ?? static fn (): ?PluginActivityAlertPolicy => self::wordpressOptionFunctionsAvailable() ? new PluginActivityAlertPolicy() : null);
        $this->fileIntegrityAlerts = Closure::fromCallable($fileIntegrityAlerts ?? static fn (): ?FileIntegrityAlertPolicy => self::wordpressOptionFunctionsAvailable() ? new FileIntegrityAlertPolicy(baseline: new FileIntegrityBaseline()) : null);
        $this->webhookChannels = Closure::fromCallable($webhookChannels ?? static fn (): ?WebhookChannelsPolicy => self::wordpressOptionFunctionsAvailable() ? new WebhookChannelsPolicy() : null);
        $this->knownVulnerabilityAlerts = Closure::fromCallable($knownVulnerabilityAlerts ?? static fn (): ?KnownVulnerabilityAlertPolicy => self::wordpressOptionFunctionsAvailable() ? new KnownVulnerabilityAlertPolicy() : null);
        $this->cronClear = Closure::fromCallable($cronClear ?? static fn (string $hook): mixed => \function_exists('wp_clear_scheduled_hook') ? \wp_clear_scheduled_hook($hook) : false);
    }

    /**
     * The suggested safe set with each control's current state, bounded to the
     * four reversible controls that need no configuration from the
     * administrator.
     *
     * @return list<array{key: string, label: string, enabled: bool}>
     */
    public function suggested(): array
    {
        $states = $this->currentStates();

        return [
            [
                'key' => 'file_editor_lock',
                'label' => \__('WordPress file editor lock', 'cerrojo-security-toolkit'),
                'enabled' => $states['file_editor_lock'],
            ],
            [
                'key' => 'login_protection',
                'label' => \__('Login Protection', 'cerrojo-security-toolkit'),
                'enabled' => $states['login_protection'],
            ],
            [
                'key' => 'xmlrpc_pingback',
                'label' => \__('XML-RPC Pingback Protection', 'cerrojo-security-toolkit'),
                'enabled' => $states['xmlrpc_pingback'],
            ],
            [
                'key' => 'security_headers_baseline',
                'label' => \__('HTTP security header baseline', 'cerrojo-security-toolkit'),
                'enabled' => $states['security_headers_baseline'],
            ],
        ];
    }

    /**
     * Enable every suggested control that is still off. Already-enabled
     * controls are reported as unchanged without calling their enable method,
     * codes that are not a change or an unchanged answer count as failed, and a
     * throwing control is reported as unavailable while the rest continue.
     * Nothing outside the suggested set is ever enabled or read.
     *
     * @return array{applied: int, unchanged: int, failed: int, results: array<string, string>}
     */
    public function applySuggested(): array
    {
        $applied = 0;
        $unchanged = 0;
        $failed = 0;
        $results = [];

        foreach ($this->suggested() as $item) {
            $key = $item['key'];
            if ($item['enabled']) {
                $results[$key] = 'unchanged';
                ++$unchanged;
                continue;
            }

            $code = self::attempt(fn (): string => $this->enable($key));
            $results[$key] = $code;
            $outcome = self::outcome($code);
            if ($outcome === 'changed') {
                ++$applied;
            } elseif ($outcome === 'unchanged') {
                ++$unchanged;
            } else {
                ++$failed;
            }
        }

        return ['applied' => $applied, 'unchanged' => $unchanged, 'failed' => $failed, 'results' => $results];
    }

    /**
     * Disable every control this plugin owns through each policy's existing
     * public method, keeping recipients, watched surfaces, baselines, last
     * results, metrics and every stored option. A throwing control is reported
     * as unavailable while the remaining controls still run.
     *
     * @return array{changed: int, unchanged: int, failed: int, results: array<string, string>}
     */
    public function rollbackAll(): array
    {
        $results = [
            'file_editor_lock' => self::attempt(fn (): string => ($policy = $this->policyOrNull($this->fileEditor, FileEditorPolicy::class)) !== null ? $policy->setEnabled(false) : 'unavailable'),
            'login_protection' => self::attempt(fn (): string => ($policy = $this->policyOrNull($this->loginProtection, LoginProtectionPolicy::class)) !== null ? $policy->setEnabled(false) : 'unavailable'),
            'xmlrpc_pingback' => self::attempt(fn (): string => ($policy = $this->policyOrNull($this->xmlrpcPingback, XmlRpcPingbackPolicy::class)) !== null ? $policy->setEnabled(false) : 'unavailable'),
            'security_headers_baseline' => self::attempt(fn (): string => ($policy = $this->policyOrNull($this->securityHeaders, SecurityHeadersPolicy::class)) !== null ? $policy->setEnabled(false) : 'unavailable'),
            'security_header_groups' => self::attempt(fn (): string => ($policy = $this->policyOrNull($this->securityHeaders, SecurityHeadersPolicy::class)) !== null ? $policy->disableAllGroups() : 'unavailable'),
            'rest_route_controls' => self::attempt(fn (): string => ($policy = $this->policyOrNull($this->restRouteControls, RestRouteControlsPolicy::class)) !== null ? $policy->saveRules([]) : 'unavailable'),
            'administrator_account_alerts' => self::attempt(fn (): string => $this->disableRecipientAlert($this->policyOrNull($this->administratorAccountAlerts, AdministratorAccountAlertPolicy::class))),
            'critical_settings_alerts' => self::attempt(fn (): string => $this->disableRecipientAlert($this->policyOrNull($this->criticalSettingsAlerts, CriticalSettingsAlertPolicy::class))),
            'plugin_activity_alerts' => self::attempt(fn (): string => $this->disableRecipientAlert($this->policyOrNull($this->pluginActivityAlerts, PluginActivityAlertPolicy::class))),
            'file_integrity_alerts' => self::attempt(fn (): string => $this->disableRecipientAlert($this->policyOrNull($this->fileIntegrityAlerts, FileIntegrityAlertPolicy::class))),
            'known_vulnerability_alerts' => self::attempt(fn (): string => $this->disableKnownVulnerabilityAlerts()),
            'webhook_channels' => self::attempt(fn (): string => $this->disableWebhooks()),
        ];

        $changed = 0;
        $unchanged = 0;
        $failed = 0;
        foreach ($results as $code) {
            $outcome = self::outcome($code);
            if ($outcome === 'changed') {
                ++$changed;
            } elseif ($outcome === 'unchanged') {
                ++$unchanged;
            } else {
                ++$failed;
            }
        }

        return ['changed' => $changed, 'unchanged' => $unchanged, 'failed' => $failed, 'results' => $results];
    }

    private static function wordpressOptionFunctionsAvailable(): bool
    {
        return function_exists('get_option') && function_exists('update_option');
    }

    /**
     * @return array<string, bool>
     */
    private function currentStates(): array
    {
        $states = [
            'file_editor_lock' => false,
            'login_protection' => false,
            'xmlrpc_pingback' => false,
            'security_headers_baseline' => false,
        ];

        try {
            $policy = ($this->fileEditor)();
            if ($policy instanceof FileEditorPolicy) {
                $states['file_editor_lock'] = (bool) ($policy->state()['option_enabled'] ?? false);
            }
        } catch (Throwable) {
            $states['file_editor_lock'] = false;
        }

        try {
            $policy = ($this->loginProtection)();
            if ($policy instanceof LoginProtectionPolicy) {
                $states['login_protection'] = (bool) ($policy->state()['enabled'] ?? false);
            }
        } catch (Throwable) {
            $states['login_protection'] = false;
        }

        try {
            $policy = ($this->xmlrpcPingback)();
            if ($policy instanceof XmlRpcPingbackPolicy) {
                $state = $policy->state();
                $states['xmlrpc_pingback'] = (bool) ($state['assessed'] ?? false) && (bool) ($state['enabled'] ?? false);
            }
        } catch (Throwable) {
            $states['xmlrpc_pingback'] = false;
        }

        try {
            $policy = ($this->securityHeaders)();
            if ($policy instanceof SecurityHeadersPolicy) {
                $states['security_headers_baseline'] = $policy->isEnabled();
            }
        } catch (Throwable) {
            $states['security_headers_baseline'] = false;
        }

        return $states;
    }

    /**
     * Enable one control of the suggested set. This allowlist is the only place
     * applySuggested() reaches an enable method, so nothing outside the
     * suggested set can ever be turned on.
     */
    private function enable(string $key): string
    {
        switch ($key) {
            case 'file_editor_lock':
                $policy = ($this->fileEditor)();

                return $policy instanceof FileEditorPolicy ? $policy->setEnabled(true) : 'unavailable';
            case 'login_protection':
                $policy = ($this->loginProtection)();

                return $policy instanceof LoginProtectionPolicy ? $policy->setEnabled(true) : 'unavailable';
            case 'xmlrpc_pingback':
                $policy = ($this->xmlrpcPingback)();

                return $policy instanceof XmlRpcPingbackPolicy ? $policy->setEnabled(true) : 'unavailable';
            case 'security_headers_baseline':
                $policy = ($this->securityHeaders)();

                return $policy instanceof SecurityHeadersPolicy ? $policy->setEnabled(true) : 'unavailable';
            default:
                return 'unavailable';
        }
    }

    /**
     * @template T of object
     * @param Closure(): ?object $factory
     * @param class-string<T> $expected
     * @return T|null
     */
    private function policyOrNull(Closure $factory, string $expected): ?object
    {
        $policy = $factory();

        return $policy instanceof $expected ? $policy : null;
    }

    /**
     * Disable an email alert tool through its existing setConfiguration(),
     * passing the recipients currently configured so the saved recipient list
     * is never erased.
     */
    private function disableRecipientAlert(AdministratorAccountAlertPolicy|CriticalSettingsAlertPolicy|PluginActivityAlertPolicy|FileIntegrityAlertPolicy|KnownVulnerabilityAlertPolicy|null $policy): string
    {
        if ($policy === null) {
            return 'unavailable';
        }

        $state = $policy->state();
        $recipients = is_array($state['recipients'] ?? null) ? $state['recipients'] : [];
        $lines = [];
        foreach ($recipients as $recipient) {
            if (is_string($recipient) && $recipient !== '') {
                $lines[] = $recipient;
            }
        }

        return $policy->setConfiguration(false, implode(',', $lines));
    }

    /**
     * Disable known-vulnerability alerts preserving recipients and clear the
     * daily scheduled event.
     */
    private function disableKnownVulnerabilityAlerts(): string
    {
        $policy = $this->policyOrNull($this->knownVulnerabilityAlerts, KnownVulnerabilityAlertPolicy::class);
        if ($policy === null) {
            return 'unavailable';
        }

        $code = $this->disableRecipientAlert($policy);
        if (in_array($code, ['disabled', 'unchanged'], true)) {
            try {
                ($this->cronClear)(KnownVulnerabilityAlertPolicy::CRON_HOOK);
            } catch (Throwable) {
                // An unavailable cron API cannot block disabling the setting.
            }
        }

        return $code;
    }

    /**
     * Disable webhook delivery while keeping the stored channel list
     * byte-for-byte through the policy's flag-only setter.
     */
    private function disableWebhooks(): string
    {
        $policy = $this->policyOrNull($this->webhookChannels, WebhookChannelsPolicy::class);
        if ($policy === null) {
            return 'unavailable';
        }

        return $policy->setEnabled(false);
    }

    /** Run one rollback operation, reporting a thrown seam as unavailable. */
    private static function attempt(callable $operation): string
    {
        try {
            $code = $operation();
        } catch (Throwable) {
            return 'unavailable';
        }

        return is_string($code) ? $code : 'unavailable';
    }

    /** @return 'changed'|'unchanged'|'failed' */
    private static function outcome(string $code): string
    {
        if (! isset(self::SUCCESS_CODES[$code])) {
            return 'failed';
        }

        return $code === 'unchanged' ? 'unchanged' : 'changed';
    }
}
