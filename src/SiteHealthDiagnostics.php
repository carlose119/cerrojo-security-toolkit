<?php

declare(strict_types=1);

namespace BastionSecurityWP;

use BastionSecurityWP\Security\AdministratorAccountAlertPolicy;
use BastionSecurityWP\Security\ExposedFileReport;
use BastionSecurityWP\Security\RestRouteControlsPolicy;
use BastionSecurityWP\Security\FileEditorPolicy;
use BastionSecurityWP\Security\KnownVulnerabilityReport;
use BastionSecurityWP\Security\LoginProtectionPolicy;
use BastionSecurityWP\Security\PluginActivityAlertPolicy;
use BastionSecurityWP\Security\SecurityHeadersPolicy;
use BastionSecurityWP\Security\XmlRpcPingbackPolicy;
use Closure;
use Throwable;

final class SiteHealthDiagnostics
{
    private Closure $observe;
    private Closure $escape;
    private RestSurfaceInventory $restInventory;
    private PluginUpdateCompatibility $pluginUpdateCompatibility;
    private KnownVulnerabilityReport $knownVulnerabilityReport;
    private ExposedFileReport $exposedFileReport;
    private Closure $now;

    public function __construct(
        ?callable $observe = null,
        ?callable $escape = null,
        ?RestSurfaceInventory $restInventory = null,
        private readonly ?FileEditorPolicy $fileEditorPolicy = null,
        private readonly ?SecurityHeadersPolicy $securityHeadersPolicy = null,
        ?PluginUpdateCompatibility $pluginUpdateCompatibility = null,
        private readonly ?LoginProtectionPolicy $loginProtectionPolicy = null,
        private readonly ?PluginActivityAlertPolicy $pluginActivityAlertPolicy = null,
        private readonly ?AdministratorAccountAlertPolicy $administratorAccountAlertPolicy = null,
        private readonly ?XmlRpcPingbackPolicy $xmlRpcPingbackPolicy = null,
        private readonly ?RestRouteControlsPolicy $restRouteControlsPolicy = null,
        ?KnownVulnerabilityReport $knownVulnerabilityReport = null,
        ?callable $now = null,
        ?ExposedFileReport $exposedFileReport = null,
    ) {
        $this->observe = Closure::fromCallable($observe ?? self::observe(...));
        $this->escape = Closure::fromCallable($escape ?? static fn (string $value): string => \esc_html($value));
        $this->restInventory = $restInventory ?? new RestSurfaceInventory();
        $this->pluginUpdateCompatibility = $pluginUpdateCompatibility ?? new PluginUpdateCompatibility();
        $this->knownVulnerabilityReport = $knownVulnerabilityReport ?? new KnownVulnerabilityReport();
        $this->exposedFileReport = $exposedFileReport ?? new ExposedFileReport();
        $this->now = Closure::fromCallable($now ?? static fn (): int => \function_exists('time') ? \time() : 0);
    }

    /** @param array<string, mixed> $tests
     *  @return array<string, mixed>
     */
    public function register(array $tests): array
    {
        foreach ($this->definitions() as $id => $definition) {
            $tests['direct'][$id] = $definition;
        }

        return $tests;
    }

    /** @return list<array<string, mixed>> */
    public function reports(): array
    {
        return array_values(array_map(
            static fn (array $definition): array => ($definition['test'])(),
            $this->definitions(),
        ));
    }

    /** @return array<string, array{label: string, test: callable(): array<string, mixed>}> */
    private function definitions(): array
    {
        return [
            'bastion_security_wp_transport' => [
                'label' => 'Cerrojo: HTTPS and admin transport posture',
                'test' => $this->transport(...),
            ],
            'bastion_security_wp_file_editor' => [
                'label' => 'Cerrojo: File editor posture',
                'test' => $this->fileEditor(...),
            ],
            'bastion_security_wp_login_protection' => [
                'label' => 'Cerrojo: Login Protection',
                'test' => $this->loginProtection(...),
            ],
            'bastion_security_wp_xmlrpc_pingback_protection' => [
                'label' => 'Cerrojo: XML-RPC Pingback Protection',
                'test' => $this->xmlRpcPingbackProtection(...),
            ],
            'bastion_security_wp_rest_route_controls' => [
                'label' => 'Cerrojo: REST Route Controls',
                'test' => $this->restRouteControls(...),
            ],
            'bastion_security_wp_plugin_activity_alerts' => [
                'label' => 'Cerrojo: Plugin activity email alerts',
                'test' => $this->pluginActivityAlerts(...),
            ],
            'bastion_security_wp_administrator_account_alerts' => [
                'label' => 'Cerrojo: Administrator account alerts',
                'test' => $this->administratorAccountAlerts(...),
            ],
            'bastion_security_wp_security_headers' => [
                'label' => 'Cerrojo: Security header preset',
                'test' => $this->securityHeaders(...),
            ],
            'bastion_security_wp_file_modifications' => [
                'label' => 'Cerrojo: File modification posture',
                'test' => $this->fileModifications(...),
            ],
            'bastion_security_wp_runtime' => [
                'label' => 'Cerrojo: Runtime compatibility notice',
                'test' => $this->runtime(...),
            ],
            'bastion_security_wp_plugin_update_compatibility' => [
                'label' => 'Cerrojo: Plugin update compatibility',
                'test' => $this->pluginUpdateCompatibility->report(...),
            ],
            'bastion_security_wp_rest_surface_inventory' => [
                'label' => 'Cerrojo: REST surface inventory',
                'test' => $this->restInventory->report(...),
            ],
            'bastion_security_wp_debug_display' => [
                'label' => 'Cerrojo: Debug display configuration',
                'test' => $this->debugDisplay(...),
            ],
            'bastion_security_wp_known_vulnerabilities' => [
                'label' => 'Cerrojo: Known vulnerability check',
                'test' => $this->knownVulnerabilities(...),
            ],
            'bastion_security_wp_exposed_files' => [
                'label' => 'Cerrojo: Exposed sensitive files',
                'test' => $this->exposedFiles(...),
            ],
        ];
    }

    /** @return array<string, mixed> */
    public function transport(): array
    {
        try {
            $ssl = (bool) ($this->observe)('is_ssl');
            $admin = (bool) ($this->observe)('force_ssl_admin');

            return $this->result(
                $ssl && $admin ? DiagnosticStatus::Good : DiagnosticStatus::Recommended,
                'Cerrojo: HTTPS and admin transport posture',
                sprintf('Evidence: The current request is %s; FORCE_SSL_ADMIN is %s.', $ssl ? 'HTTPS' : 'not HTTPS', $admin ? 'enabled' : 'not enabled'),
                'Meaning: Encrypted administration transport reduces exposure of authenticated sessions in transit.',
                'Remediation: The site owner should validate HTTPS end to end, then enable FORCE_SSL_ADMIN in WordPress configuration.',
            );
        } catch (Throwable) {
            return $this->notAssessed('Cerrojo: HTTPS and admin transport posture');
        }
    }

    /** @return array<string, mixed> */
    public function fileEditor(): array
    {
        try {
            if ($this->fileEditorPolicy === null) {
                $disabled = (bool) ($this->observe)('disallow_file_edit');
                $evidence = 'Evidence: The built-in plugin and theme editor is ' . ($disabled ? 'disabled.' : 'available.');
                $remediation = $disabled
                    ? 'Remediation: No change is suggested for the file-editor lock.'
                    : 'Remediation: Open Cerrojo Security Toolkit to enable the plugin-managed lock, or define DISALLOW_FILE_EDIT externally.';
            } else {
                $state = $this->fileEditorPolicy->state();
                $disabled = $state['effective_disabled'];

                if ($state['external_defined']) {
                    $evidence = 'Evidence: The built-in plugin and theme editor is ' . ($disabled ? 'disabled.' : 'available.') . ' DISALLOW_FILE_EDIT is defined outside Cerrojo.';
                    $remediation = 'Remediation: Review the external WordPress configuration. Cerrojo will not override or remove that value.';
                } elseif ($state['plugin_managed']) {
                    $evidence = 'Evidence: The built-in plugin and theme editor is disabled by the Cerrojo-managed lock.';
                    $remediation = 'Remediation: Open Cerrojo Security Toolkit to review or disable the Cerrojo preference.';
                } else {
                    $evidence = 'Evidence: The built-in plugin and theme editor is available and Cerrojo does not manage the lock.';
                    $remediation = 'Remediation: Open Cerrojo Security Toolkit to enable the plugin-managed lock.';
                }
            }

            return $this->result(
                $disabled ? DiagnosticStatus::Good : DiagnosticStatus::Recommended,
                'Cerrojo: File editor posture',
                $evidence,
                'Meaning: Disabling dashboard code editing reduces accidental or compromised-admin source changes. Cerrojo supports multisite; the runtime DISALLOW_FILE_EDIT definition applies only to requests of the site where the Cerrojo preference is enabled.',
                $remediation,
            );
        } catch (Throwable) {
            return $this->notAssessed('Cerrojo: File editor posture');
        }
    }

    /** @return array<string, mixed> */
    public function loginProtection(): array
    {
        try {
            $enabled = $this->loginProtectionPolicy?->isEnabled() ?? false;

            return $this->result(
                $enabled ? DiagnosticStatus::Good : DiagnosticStatus::Recommended,
                'Cerrojo: Login Protection',
                'Evidence: The per-site Login Protection setting is ' . ($enabled ? 'enabled.' : 'disabled.'),
                'Meaning: A Good result means only that the setting is enabled; it does not guarantee authentication availability or attack prevention. Standard wp-login and flows through wp_authenticate(), including ordinary XML-RPC, are covered. REST Application Passwords are not covered. Only REMOTE_ADDR identifies the direct peer; forwarded headers are not trusted, so shared proxy users can share a bucket. Transient eviction and read-modify-write races can weaken enforcement. This is not WAF or DDoS protection.',
                'Remediation: Review Cerrojo Security Toolkit > Hardening, assess shared-address lockout risk, and retain an independent recovery path.',
            );
        } catch (Throwable) {
            return $this->notAssessed('Cerrojo: Login Protection');
        }
    }

    /** @return array<string, mixed> */
    public function xmlRpcPingbackProtection(): array
    {
        try {
            $state = $this->xmlRpcPingbackPolicy?->state() ?? ['assessed' => false, 'enabled' => false];
            if (! $state['assessed']) {
                return $this->result(
                    DiagnosticStatus::Recommended,
                    'Cerrojo: XML-RPC Pingback Protection',
                    'Evidence: The per-site XML-RPC Pingback Protection setting could not be read.',
                    'Meaning: Not assessed. Cerrojo made no claim about pingback method or header filtering.',
                    'Remediation: Retry Site Health, investigate the local option read, then review Cerrojo Security Toolkit > Hardening.',
                );
            }

            return $this->result(
                $state['enabled'] ? DiagnosticStatus::Good : DiagnosticStatus::Recommended,
                'Cerrojo: XML-RPC Pingback Protection',
                'Evidence: The readable per-site XML-RPC Pingback Protection setting is ' . ($state['enabled'] ? 'enabled.' : 'disabled.'),
                'Meaning: A Good result means only that Cerrojo is configured to remove pingback.ping, pingback.extensions.getPingbacks, and WordPress-filtered X-Pingback headers. It is not absolute enforcement: later same-priority filters and direct server, proxy, or CDN headers are outside this result. Other authenticated XML-RPC methods remain available.',
                $state['enabled']
                    ? 'Remediation: Verify application compatibility and final headers independently; disable the setting under Cerrojo Security Toolkit > Hardening if native pingback behavior is required.'
                    : 'Remediation: Review native pingback compatibility, then enable the per-site setting under Cerrojo Security Toolkit > Hardening if the removals are appropriate.',
            );
        } catch (Throwable) {
            return $this->notAssessed('Cerrojo: XML-RPC Pingback Protection');
        }
    }

    /** @return array<string, mixed> */
    public function restRouteControls(): array
    {
        try {
            $state = $this->restRouteControlsPolicy?->state()
                ?? ['assessed' => false, 'rules' => []];
            if (! $state['assessed']) {
                return $this->result(
                    DiagnosticStatus::Recommended,
                    'Cerrojo: REST Route Controls',
                    'Evidence: The per-site REST Route Controls configuration could not be read.',
                    'Meaning: Not assessed. Cerrojo makes no claim about REST route-template blocking.',
                    'Remediation: Retry Site Health, investigate the local option read, then review Cerrojo Security Toolkit > REST API.',
                );
            }

            $count = count($state['rules']);

            return $this->result(
                $count > 0 ? DiagnosticStatus::Good : DiagnosticStatus::Recommended,
                'Cerrojo: REST Route Controls',
                sprintf('Evidence: The readable per-site configuration has %d selected REST route template %s.', $count, $count === 1 ? 'rule' : 'rules'),
                'Meaning: A Good result means only that 1–100 rules are readable. This diagnostic does not load the active catalog, reveal patterns, prove final enforcement, hide routes, or disable all REST.',
                'Remediation: Review compatibility and selected methods under Cerrojo Security Toolkit > REST API, then verify required API clients independently.',
            );
        } catch (Throwable) {
            return $this->notAssessed('Cerrojo: REST Route Controls');
        }
    }

    /** @return array<string, mixed> */
    public function pluginActivityAlerts(): array
    {
        try {
            $state = $this->pluginActivityAlertPolicy?->state() ?? ['enabled' => false, 'recipients' => []];
            $recipientCount = count($state['recipients']);

            return $this->result(
                $state['enabled'] ? DiagnosticStatus::Good : DiagnosticStatus::Recommended,
                'Cerrojo: Plugin activity email alerts',
                sprintf(
                    'Evidence: The per-site plugin activity email alert setting is %s with %d configured %s.',
                    $state['enabled'] ? 'enabled' : 'disabled',
                    $recipientCount,
                    $recipientCount === 1 ? 'recipient' : 'recipients',
                ),
                'Meaning: An enabled result means Cerrojo will attempt sends for observed plugin installations and successful activations; it does not prove delivery.',
                'Remediation: Review recipients and event limitations under Cerrojo Security Toolkit > Hardening, and verify the site wp_mail transport independently.',
            );
        } catch (Throwable) {
            return $this->notAssessed('Cerrojo: Plugin activity email alerts');
        }
    }

    /** @return array<string, mixed> */
    public function administratorAccountAlerts(): array
    {
        try {
            $state = $this->administratorAccountAlertPolicy?->diagnosticState()
                ?? ['assessed' => false, 'enabled' => false, 'recipients' => []];
            if (! $state['assessed']) {
                return $this->result(
                    DiagnosticStatus::Recommended,
                    'Cerrojo: Administrator account alerts',
                    'Evidence: The per-site Administrator Account Alerts configuration could not be read.',
                    'Meaning: Not assessed. Cerrojo makes no claim about alert configuration, email delivery, or complete administrator-event capture.',
                    'Remediation: Retry Site Health, investigate the local option read, then review Cerrojo Security Toolkit > Hardening.',
                );
            }

            $recipientCount = count($state['recipients']);

            return $this->result(
                $state['enabled'] && $recipientCount > 0 ? DiagnosticStatus::Good : DiagnosticStatus::Recommended,
                'Cerrojo: Administrator account alerts',
                sprintf(
                    'Evidence: The readable per-site Administrator Account Alerts setting is %s with %d configured %s.',
                    $state['enabled'] ? 'enabled' : 'disabled',
                    $recipientCount,
                    $recipientCount === 1 ? 'recipient' : 'recipients',
                ),
                'Meaning: A Good result means only that the configuration is readable, enabled, and has recipients. It does not prove wp_mail delivery or complete event capture.',
                'Remediation: Review recipients, privacy, actor context, and event limitations under Cerrojo Security Toolkit > Hardening, then verify mail transport independently.',
            );
        } catch (Throwable) {
            return $this->notAssessed('Cerrojo: Administrator account alerts');
        }
    }

    /** @return array<string, mixed> */
    public function securityHeaders(): array
    {
        try {
            $baselineEnabled = $this->securityHeadersPolicy?->isEnabled() ?? false;
            $groups = $this->securityHeadersPolicy?->enabledGroupIds() ?? [];
            $groupCount = count($groups);
            $groupSummary = $groupCount === 0 ? 'none' : implode(', ', $groups);
            $configured = $baselineEnabled || $groupCount > 0;

            return $this->result(
                $configured ? DiagnosticStatus::Good : DiagnosticStatus::Recommended,
                'Cerrojo: Security header preset',
                sprintf(
                    'Evidence: The per-site Cerrojo security-header baseline preference is %s; %d active optional %s (%s).',
                    $baselineEnabled ? 'enabled' : 'disabled',
                    $groupCount,
                    $groupCount === 1 ? 'group' : 'groups',
                    $groupSummary,
                ),
                'Meaning: A Good result only means at least one Cerrojo preference is configured; configuration is not end-to-end delivery proof.',
                'Remediation: Open Cerrojo Security Toolkit to review the policies, then inspect final response headers at the browser or CDN edge.',
            );
        } catch (Throwable) {
            return $this->notAssessed('Cerrojo: Security header preset');
        }
    }

    /** @return array<string, mixed> */
    public function fileModifications(): array
    {
        try {
            $blocked = (bool) ($this->observe)('disallow_file_mods');

            return $this->result(
                $blocked ? DiagnosticStatus::Recommended : DiagnosticStatus::Good,
                'Cerrojo: File modification posture',
                'Evidence: WordPress file installation and updates are ' . ($blocked ? 'blocked.' : 'permitted.'),
                'Meaning: DISALLOW_FILE_MODS is distinct from editor hardening and can prevent security updates.',
                'Remediation: The site owner should keep updates available or document and verify an external patching process.',
            );
        } catch (Throwable) {
            return $this->notAssessed('Cerrojo: File modification posture');
        }
    }

    /** @return array<string, mixed> */
    public function runtime(): array
    {
        try {
            $wp = $this->safeVersion(($this->observe)('wordpress_version'));
            $php = $this->safeVersion(($this->observe)('php_version'));
            $target = $wp !== null && $php !== null
                && version_compare($wp, '6.8', '>=') && version_compare($wp, '7.2', '<')
                && version_compare($php, '8.1', '>=') && version_compare($php, '8.5', '<');
            $evidence = sprintf(
                'Evidence: WordPress %s and PHP %s were observed.',
                ($this->escape)($wp ?? 'unavailable'),
                ($this->escape)($php ?? 'unavailable'),
            );

            if (! $target) {
                return $this->result(
                    DiagnosticStatus::Recommended,
                    'Cerrojo: Runtime compatibility notice',
                    $evidence,
                    'Meaning: Not assessed. This runtime is outside Cerrojo validation targets; that alone is not an insecurity finding.',
                    'Remediation: The site owner should consult official WordPress and PHP compatibility and support guidance.',
                );
            }

            return $this->result(
                DiagnosticStatus::Good,
                'Cerrojo: Runtime compatibility notice',
                $evidence,
                'Meaning: This runtime is within Cerrojo validation targets; this is not a security guarantee.',
                'Remediation: The site owner should continue applying supported WordPress and PHP updates.',
            );
        } catch (Throwable) {
            return $this->notAssessed('Cerrojo: Runtime compatibility notice');
        }
    }

    /** @return array<string, mixed> */
    public function debugDisplay(): array
    {
        $label = 'Cerrojo: Debug display configuration';
        try {
            $debug = ($this->observe)('wp_debug');
            if (! is_scalar($debug)) {
                return $this->notAssessed($label);
            }

            $visible = false;
            $evidence = 'Evidence: WP_DEBUG is disabled.';
            if ((bool) $debug) {
                $display = ($this->observe)('wp_debug_display');
                if ($display === null) {
                    return $this->result(
                        DiagnosticStatus::Recommended,
                        $label,
                        'Evidence: WP_DEBUG is enabled; WP_DEBUG_DISPLAY is null and defers to PHP display_errors.',
                        'Meaning: Not assessed. These constants do not establish whether display is suppressed; this is not runtime proof.',
                        'Remediation: The site owner or hosting administrator should review PHP display_errors and WordPress debug configuration outside Cerrojo.',
                    );
                }
                if (! is_scalar($display)) {
                    return $this->notAssessed($label);
                }
                $visible = (bool) $display;
                $evidence = 'Evidence: WP_DEBUG is enabled; WP_DEBUG_DISPLAY is ' . ($visible ? 'enabled.' : 'disabled.');
            }

            return $this->result(
                $visible ? DiagnosticStatus::Recommended : DiagnosticStatus::Good,
                $label,
                $evidence,
                'Meaning: This is configuration posture only, not runtime proof. Debugging can expose error details when display is enabled. Later runtime changes and request-specific suppression are not evaluated.',
                $visible
                    ? 'Remediation: The site owner should disable public debug display in WordPress configuration; Cerrojo does not change configuration.'
                    : 'Remediation: Retain the intended debug configuration and verify public error handling independently; Cerrojo does not change configuration.',
            );
        } catch (Throwable) {
            return $this->notAssessed($label);
        }
    }

    /** @return array<string, mixed> */
    public function knownVulnerabilities(): array
    {
        $label = 'Cerrojo: Known vulnerability check';
        try {
            $snapshot = $this->knownVulnerabilityReport->lastSnapshot();
            if ($snapshot === null) {
                return $this->result(
                    DiagnosticStatus::Recommended,
                    $label,
                    'Evidence: No known-vulnerability check has been recorded yet.',
                    'Meaning: Not assessed. A good result only means the stored snapshot is recent and contains no vulnerable component; no known vulnerabilities is not proof of safety, and not tracked and unverified are not either.',
                    'Remediation: Open Cerrojo Security Toolkit > Overview and run Check known vulnerabilities, or enable the daily check, then review the results.',
                );
            }

            $vulnerable = false;
            $answered = 0;
            $notTracked = 0;
            $unverified = 0;
            foreach ($snapshot['components'] as $component) {
                $status = is_array($component) ? ($component['status'] ?? '') : '';
                if ($status === KnownVulnerabilityReport::STATUS_VULNERABLE) {
                    $vulnerable = true;
                    ++$answered;
                } elseif ($status === KnownVulnerabilityReport::STATUS_NO_KNOWN) {
                    ++$answered;
                } elseif ($status === KnownVulnerabilityReport::STATUS_NOT_TRACKED) {
                    ++$notTracked;
                } elseif ($status === KnownVulnerabilityReport::STATUS_UNVERIFIED) {
                    ++$unverified;
                }
            }

            $trackedText = $notTracked === 1
                ? '1 component was not tracked'
                : sprintf('%d components were not tracked', $notTracked);
            $unverifiedText = sprintf(
                '%d %s could not be verified',
                $unverified,
                $unverified === 1 ? 'component' : 'components',
            );
            $checkedAt = (int) $snapshot['checked_at'];
            $evidence = sprintf(
                'Evidence: The stored known-vulnerability check was recorded %s; %s and %s.',
                gmdate('Y-m-d H:i:s T', $checkedAt),
                $trackedText,
                $unverifiedText,
            );
            try {
                $now = (int) ($this->now)();
            } catch (Throwable) {
                $now = 0;
            }
            $future = $now >= 1 && $checkedAt > $now + KnownVulnerabilityReport::CLOCK_SKEW_SECONDS;
            $stale = $now < 1 || ($now - $checkedAt) > 604800;
            if ($future) {
                $evidence .= ' The stored snapshot is dated in the future, so this result is not current; run a new check.';
            } elseif ($stale) {
                $evidence .= ' The stored snapshot is older than 7 days, so this result is not current; run a new check.';
            }
            if ($answered === 0) {
                $evidence .= ' No component was answered in the stored snapshot.';
            }
            $meaning = 'Meaning: A critical result lists known vulnerabilities that the third-party WPVulnerability database reports for an installed version; a good result only means the stored snapshot is at most 7 days old, has no vulnerable component and answered at least one component, and no known vulnerabilities is not proof of safety. A stale snapshot and a snapshot with no answered component are recommended, never shown as current or good.';
            $remediation = $stale || $answered === 0
                ? 'Remediation: Open Cerrojo Security Toolkit > Overview and run Check known vulnerabilities to refresh the stored snapshot; enabling the daily check keeps it current.'
                : ($vulnerable
                    ? 'Remediation: Open Cerrojo Security Toolkit > Overview, review each affected component and update, replace or remove it. The check only reports what the service answered at that time.'
                    : 'Remediation: Open Cerrojo Security Toolkit > Overview to review the stored snapshot; enable the daily check to keep it current.');

            $status = DiagnosticStatus::Good;
            if ($stale || $future) {
                $status = DiagnosticStatus::Recommended;
            } elseif ($vulnerable) {
                $status = DiagnosticStatus::Critical;
            } elseif ($answered === 0) {
                $status = DiagnosticStatus::Recommended;
            }

            return $this->result($status, $label, $evidence, $meaning, $remediation);
        } catch (Throwable) {
            return $this->notAssessed($label);
        }
    }

    /** @return array<string, mixed> */
    public function exposedFiles(): array
    {
        $label = 'Cerrojo: Exposed sensitive files';
        try {
            $snapshot = $this->exposedFileReport->lastSnapshot();
            if ($snapshot === null) {
                return $this->result(
                    DiagnosticStatus::Recommended,
                    $label,
                    'Evidence: No exposed-files check has been recorded yet.',
                    'Meaning: Not assessed. A good result only means the stored snapshot has no exposed probe; not exposed covers only the listed paths and signatures, and unverified is not proof of safety.',
                    'Remediation: Open Cerrojo Security Toolkit > Overview and run Check exposed files; the Site Health test only reads the stored snapshot and makes no probe.',
                );
            }

            $criticalKeys = [
                ExposedFileReport::PROBE_DEBUG_LOG,
                ExposedFileReport::PROBE_ENV_FILE,
                ExposedFileReport::PROBE_WP_CONFIG_BACKUP,
                ExposedFileReport::PROBE_GIT_REPOSITORY,
            ];
            $critical = false;
            $otherExposed = 0;
            $exposedTotal = 0;
            $unverified = 0;
            $lastExposedAt = 0;
            foreach ($snapshot['probes'] as $probe) {
                $status = is_array($probe) ? ($probe['status'] ?? '') : '';
                if ($status === ExposedFileReport::STATUS_EXPOSED) {
                    ++$exposedTotal;
                    if (in_array($probe['key'] ?? '', $criticalKeys, true)) {
                        $critical = true;
                    } else {
                        ++$otherExposed;
                    }
                } elseif ($status === ExposedFileReport::STATUS_UNVERIFIED) {
                    ++$unverified;
                    $lastExposedAt = max($lastExposedAt, (int) ($probe['last_exposed_at'] ?? 0));
                }
            }

            $evidence = sprintf(
                'Evidence: The stored exposed-files check was recorded %s; %d %s exposed and %d %s could not be checked.',
                gmdate('Y-m-d H:i:s T', (int) $snapshot['checked_at']),
                $exposedTotal,
                $exposedTotal === 1 ? 'probe' : 'probes',
                $unverified,
                $unverified === 1 ? 'probe' : 'probes',
            );
            if ($lastExposedAt > 0) {
                $evidence .= sprintf(' A probe was last seen exposed on %s, not current.', gmdate('Y-m-d H:i:s T', $lastExposedAt));
            }
            $meaning = 'Meaning: A critical result means a probe in the high-risk set (debug_log, env_file, wp_config_backup or git_repository) is exposed; recommended covers the other exposed probes, no recorded check or any unverified probe; a good result only means the stored snapshot has no exposed probe and no unverified probe. The check runs from the server itself, so a CDN or firewall may answer outside visitors differently, and not exposed covers only the listed paths; unverified is not proof of safety.';
            $remediation = $exposedTotal > 0
                ? 'Remediation: Open Cerrojo Security Toolkit > Overview, review each exposed finding and its remediation line, remove or deny the file, disable directory indexes or restrict the REST users endpoint, then run Check exposed files again. The check only reports what this server observed at that time.'
                : 'Remediation: Open Cerrojo Security Toolkit > Overview and run Check exposed files; the stored snapshot is what Site Health reads and Site Health makes no probe.';

            $status = DiagnosticStatus::Good;
            if ($critical) {
                $status = DiagnosticStatus::Critical;
            } elseif ($otherExposed > 0 || $unverified > 0) {
                $status = DiagnosticStatus::Recommended;
            }

            return $this->result($status, $label, $evidence, $meaning, $remediation);
        } catch (Throwable) {
            return $this->notAssessed($label);
        }
    }

    private static function observe(string $key): mixed
    {
        global $wp_version;

        return match ($key) {
            'wp_debug' => defined('WP_DEBUG') ? (bool) constant('WP_DEBUG') : (
                (function_exists('wp_get_development_mode') && (bool) \wp_get_development_mode())
                || \wp_get_environment_type() === 'development'
            ),
            'wp_debug_display' => defined('WP_DEBUG_DISPLAY') ? constant('WP_DEBUG_DISPLAY') : true,
            'is_ssl' => \is_ssl(),
            'force_ssl_admin' => defined('FORCE_SSL_ADMIN') && (bool) constant('FORCE_SSL_ADMIN'),
            'disallow_file_edit' => defined('DISALLOW_FILE_EDIT') && (bool) constant('DISALLOW_FILE_EDIT'),
            'disallow_file_mods' => defined('DISALLOW_FILE_MODS') && (bool) constant('DISALLOW_FILE_MODS'),
            'wordpress_version' => $wp_version,
            'php_version' => PHP_VERSION,
        };
    }

    private function safeVersion(mixed $version): ?string
    {
        return is_string($version) && preg_match('/^\d+(?:\.\d+){1,2}$/', $version) === 1 ? $version : null;
    }

    /** @return array<string, mixed> */
    private function notAssessed(string $label): array
    {
        return $this->result(
            DiagnosticStatus::Recommended,
            $label,
            'Evidence: The observation was unavailable for this request.',
            'Meaning: Not assessed. No posture conclusion was made.',
            'Remediation: The site owner should retry Site Health and investigate the local observation failure.',
        );
    }

    /** @return array<string, mixed> */
    private function result(DiagnosticStatus $status, string $label, string $evidence, string $meaning, string $remediation): array
    {
        return [
            'label' => $label,
            'status' => $status->value,
            'badge' => ['label' => 'Cerrojo Security Toolkit', 'color' => 'blue'],
            'description' => '<p>' . $evidence . '</p><p>' . $meaning . '</p><p>Ownership: Site owner or hosting administrator.</p>',
            'actions' => '<p>' . $remediation . '</p>',
            'test' => 'bastion_security_wp_' . match ($label) {
                'Cerrojo: HTTPS and admin transport posture' => 'transport',
                'Cerrojo: File editor posture' => 'file_editor',
                'Cerrojo: Login Protection' => 'login_protection',
                'Cerrojo: XML-RPC Pingback Protection' => 'xmlrpc_pingback_protection',
                'Cerrojo: REST Route Controls' => 'rest_route_controls',
                'Cerrojo: Plugin activity email alerts' => 'plugin_activity_alerts',
                'Cerrojo: Administrator account alerts' => 'administrator_account_alerts',
                'Cerrojo: Security header preset' => 'security_headers',
                'Cerrojo: File modification posture' => 'file_modifications',
                'Cerrojo: Debug display configuration' => 'debug_display',
                'Cerrojo: Known vulnerability check' => 'known_vulnerabilities',
                'Cerrojo: Exposed sensitive files' => 'exposed_files',
                default => 'runtime',
            },
        ];
    }
}
