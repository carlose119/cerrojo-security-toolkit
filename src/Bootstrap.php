<?php

declare(strict_types=1);

namespace BastionSecurityWP;

use BastionSecurityWP\Admin\AdministratorAccountAlertAdmin;
use BastionSecurityWP\Admin\CriticalSettingsAlertAdmin;
use BastionSecurityWP\Admin\CoreIntegrityAdmin;
use BastionSecurityWP\Admin\ExposedFileAdmin;
use BastionSecurityWP\Admin\FileIntegrityAdmin;
use BastionSecurityWP\Admin\RestRouteControlsAdmin;
use BastionSecurityWP\Admin\FileEditorAdmin;
use BastionSecurityWP\Admin\LoginProtectionAdmin;
use BastionSecurityWP\Admin\OnboardingAdmin;
use BastionSecurityWP\Admin\KnownVulnerabilitiesAdmin;
use BastionSecurityWP\Admin\OutdatedSoftwareAdmin;
use BastionSecurityWP\Admin\PluginActivityAlertAdmin;
use BastionSecurityWP\Admin\RestExposurePanel;
use BastionSecurityWP\Admin\SecurityDashboard;
use BastionSecurityWP\Admin\SecurityHeadersAdmin;
use BastionSecurityWP\Admin\WebhookChannelsAdmin;
use BastionSecurityWP\Admin\XmlRpcPingbackAdmin;
use BastionSecurityWP\Security\AdministratorAccountAlertPolicy;
use BastionSecurityWP\Security\CriticalSettingsAlertPolicy;
use BastionSecurityWP\Security\RestRouteControlsPolicy;
use BastionSecurityWP\Security\FileEditorPolicy;
use BastionSecurityWP\Security\ExposedFileReport;
use BastionSecurityWP\Security\CoreChecksumVerifier;
use BastionSecurityWP\Security\FileIntegrityAlertPolicy;
use BastionSecurityWP\Security\LoginProtectionPolicy;
use BastionSecurityWP\Security\OnboardingPolicy;
use BastionSecurityWP\Security\KnownVulnerabilityAlertPolicy;
use BastionSecurityWP\Security\KnownVulnerabilityReport;
use BastionSecurityWP\Security\OutdatedSoftwareReport;
use BastionSecurityWP\Security\WebhookChannelsPolicy;
use BastionSecurityWP\Security\PluginActivityAlertPolicy;
use BastionSecurityWP\Security\SecurityHeadersPolicy;
use BastionSecurityWP\Cli\CerrojoCli;
use BastionSecurityWP\Security\XmlRpcPingbackPolicy;

use BastionSecurityWP\FileIntegrityBaseline;
use BastionSecurityWP\FileIntegrityScanner;

final class Bootstrap
{
    private static bool $booted = false;

    private function __construct()
    {
    }

    public static function boot(): void
    {
        if (self::$booted) {
            return;
        }

        self::$booted = true;

        new DiagnosticRunner(new DiagnosticRegistry());

        if (! function_exists('get_option') || ! function_exists('is_multisite')) {
            return;
        }

        $fileEditorPolicy = new FileEditorPolicy();
        $fileEditorPolicy->enforce();
        $securityHeadersPolicy = new SecurityHeadersPolicy();
        $loginProtectionPolicy = new LoginProtectionPolicy();
        $webhookChannelsPolicy = new WebhookChannelsPolicy();
        $pluginActivityAlertPolicy = new PluginActivityAlertPolicy(notifyWebhooks: $webhookChannelsPolicy->notify(...));
        $administratorAccountAlertPolicy = new AdministratorAccountAlertPolicy(notifyWebhooks: $webhookChannelsPolicy->notify(...));
        $criticalSettingsAlertPolicy = new CriticalSettingsAlertPolicy(notifyWebhooks: $webhookChannelsPolicy->notify(...));
        $xmlRpcPingbackPolicy = new XmlRpcPingbackPolicy();
        $restRouteControlsPolicy = new RestRouteControlsPolicy();
        $restRouteCatalog = new RestRouteCatalog();
        $restSurfaceSnapshot = new RestSurfaceSnapshot();
        $knownVulnerabilityReport = new KnownVulnerabilityReport();
        $exposedFileReport = new ExposedFileReport();
        $knownVulnerabilityAlertPolicy = new KnownVulnerabilityAlertPolicy(
            notifyWebhooks: $webhookChannelsPolicy->notify(...),
        );

        $siteHealth = new SiteHealthDiagnostics(
            fileEditorPolicy: $fileEditorPolicy,
            securityHeadersPolicy: $securityHeadersPolicy,
            loginProtectionPolicy: $loginProtectionPolicy,
            pluginActivityAlertPolicy: $pluginActivityAlertPolicy,
            administratorAccountAlertPolicy: $administratorAccountAlertPolicy,
            xmlRpcPingbackPolicy: $xmlRpcPingbackPolicy,
            restRouteControlsPolicy: $restRouteControlsPolicy,
            knownVulnerabilityReport: $knownVulnerabilityReport,
            exposedFileReport: $exposedFileReport,
        );

        if (function_exists('add_filter')) {
            \add_filter('site_status_tests', $siteHealth->register(...));
            \add_filter('wp_headers', $securityHeadersPolicy->apply(...));
            \add_filter('authenticate', $loginProtectionPolicy->filterAuthentication(...), 100, 3);
            \add_filter('xmlrpc_methods', $xmlRpcPingbackPolicy->filterMethods(...), PHP_INT_MAX, 1);
            \add_filter('wp_headers', $xmlRpcPingbackPolicy->filterHeaders(...), PHP_INT_MAX, 1);
            \add_filter('rest_request_before_callbacks', $restRouteControlsPolicy->filterRequest(...), PHP_INT_MAX, 3);
        }

        if (function_exists('add_action')) {
            $fileEditorAdmin = new FileEditorAdmin($fileEditorPolicy);
            $loginProtectionAdmin = new LoginProtectionAdmin($loginProtectionPolicy);
            $xmlRpcPingbackAdmin = new XmlRpcPingbackAdmin($xmlRpcPingbackPolicy);
            $restRouteControlsAdmin = new RestRouteControlsAdmin($restRouteControlsPolicy, $restRouteCatalog);
            $pluginActivityAlertAdmin = new PluginActivityAlertAdmin($pluginActivityAlertPolicy);
            $administratorAccountAlertAdmin = new AdministratorAccountAlertAdmin($administratorAccountAlertPolicy);
            $criticalSettingsAlertAdmin = new CriticalSettingsAlertAdmin($criticalSettingsAlertPolicy);
            $securityHeadersAdmin = new SecurityHeadersAdmin($securityHeadersPolicy);
            // The exposure panel is an advertisement in readme.txt: without this
            // wiring it renders nothing and its capture/clear actions are dead.
            $restExposurePanel = new RestExposurePanel($restSurfaceSnapshot);
            // The tripwire shares one scanner between the policy and the panel, and
            // holds the baseline the panel captures into.
            $fileIntegrityScanner = new FileIntegrityScanner();
            $fileIntegrityBaseline = new FileIntegrityBaseline();
            $fileIntegrityPolicy = new FileIntegrityAlertPolicy($fileIntegrityBaseline, $fileIntegrityScanner->scan(...), notifyWebhooks: $webhookChannelsPolicy->notify(...));
            $fileIntegrityAdmin = new FileIntegrityAdmin(
                $fileIntegrityPolicy,
                $fileIntegrityBaseline,
                $fileIntegrityScanner->scan(...),
            );
            $coreIntegrityAdmin = new CoreIntegrityAdmin(new CoreChecksumVerifier());
            $webhookChannelsAdmin = new WebhookChannelsAdmin($webhookChannelsPolicy);
            $outdatedSoftwareAdmin = new OutdatedSoftwareAdmin(new OutdatedSoftwareReport());
            $knownVulnerabilitiesAdmin = new KnownVulnerabilitiesAdmin($knownVulnerabilityReport, alertPolicy: $knownVulnerabilityAlertPolicy);
            $exposedFilesAdmin = new ExposedFileAdmin($exposedFileReport);
            $onboardingPolicy = new OnboardingPolicy(
                fileEditor: static fn (): FileEditorPolicy => $fileEditorPolicy,
                loginProtection: static fn (): LoginProtectionPolicy => $loginProtectionPolicy,
                xmlrpcPingback: static fn (): XmlRpcPingbackPolicy => $xmlRpcPingbackPolicy,
                securityHeaders: static fn (): SecurityHeadersPolicy => $securityHeadersPolicy,
                restRouteControls: static fn (): RestRouteControlsPolicy => $restRouteControlsPolicy,
                administratorAccountAlerts: static fn (): AdministratorAccountAlertPolicy => $administratorAccountAlertPolicy,
                criticalSettingsAlerts: static fn (): CriticalSettingsAlertPolicy => $criticalSettingsAlertPolicy,
                pluginActivityAlerts: static fn (): PluginActivityAlertPolicy => $pluginActivityAlertPolicy,
                fileIntegrityAlerts: static fn (): FileIntegrityAlertPolicy => $fileIntegrityPolicy,
                webhookChannels: static fn (): WebhookChannelsPolicy => $webhookChannelsPolicy,
                knownVulnerabilityAlerts: static fn (): KnownVulnerabilityAlertPolicy => $knownVulnerabilityAlertPolicy,
            );
            $onboardingAdmin = new OnboardingAdmin($onboardingPolicy);
            $dashboard = new SecurityDashboard(
                $siteHealth,
                $fileEditorAdmin,
                $securityHeadersAdmin,
                $loginProtectionAdmin,
                $xmlRpcPingbackAdmin,
                $restRouteControlsAdmin,
                $pluginActivityAlertAdmin,
                $administratorAccountAlertAdmin,
                criticalSettingsAlertAdmin: $criticalSettingsAlertAdmin,
                restExposurePanel: $restExposurePanel,
                fileIntegrityAdmin: $fileIntegrityAdmin,
                coreIntegrityAdmin: $coreIntegrityAdmin,
                webhookChannelsAdmin: $webhookChannelsAdmin,
                outdatedSoftwareAdmin: $outdatedSoftwareAdmin,
                onboardingAdmin: $onboardingAdmin,
                knownVulnerabilitiesAdmin: $knownVulnerabilitiesAdmin,
                exposedFilesAdmin: $exposedFilesAdmin,
            );
            \add_action('wp_login_failed', $loginProtectionPolicy->recordFailure(...), 10, 2);
            \add_action('wp_login', $loginProtectionPolicy->recordSuccess(...), 10, 2);
            \add_action('upgrader_process_complete', $pluginActivityAlertPolicy->handleUpgraderProcessComplete(...), 10, 2);
            \add_action('activated_plugin', $pluginActivityAlertPolicy->handleActivatedPlugin(...), 10, 2);
            \add_action('add_user_role', $administratorAccountAlertPolicy->handleAddUserRole(...), 10, 2);
            \add_action('remove_user_role', $administratorAccountAlertPolicy->handleRemoveUserRole(...), 10, 2);
            \add_action('deleted_user', $administratorAccountAlertPolicy->handleDeletedUser(...), 10, 3);
            \add_action('update_option_home', $criticalSettingsAlertPolicy->onOptionUpdated(...), 10, 3);
            \add_action('update_option_siteurl', $criticalSettingsAlertPolicy->onOptionUpdated(...), 10, 3);
            \add_action('admin_menu', $dashboard->registerPage(...));
            // The catalogue ships inside the plugin, so the domain has to point at it.
            // Hooked on `init` because WordPress 6.7 and later report a domain loaded
            // before that as loaded too early, and a bundled catalogue is worth nothing
            // if loading it raises a notice on every request.
            \add_action('init', static function (): void {
                if (! function_exists('load_plugin_textdomain') || ! function_exists('plugin_basename')) {
                    return;
                }

                \load_plugin_textdomain(
                    'cerrojo-security-toolkit',
                    false,
                    dirname(\plugin_basename(dirname(__DIR__) . '/cerrojo-security-toolkit.php')) . '/languages',
                );
            });
            \add_action('admin_post_' . FileEditorAdmin::POST_ACTION, $fileEditorAdmin->handleRequest(...));
            \add_action('admin_post_' . LoginProtectionAdmin::POST_ACTION, $loginProtectionAdmin->handleRequest(...));
            \add_action('admin_post_' . XmlRpcPingbackAdmin::POST_ACTION, $xmlRpcPingbackAdmin->handleRequest(...));
            \add_action('admin_post_' . RestRouteControlsAdmin::POST_ACTION, $restRouteControlsAdmin->handleRequest(...));
            \add_action('admin_post_' . PluginActivityAlertAdmin::POST_ACTION, $pluginActivityAlertAdmin->handleRequest(...));
            \add_action('admin_post_' . AdministratorAccountAlertAdmin::POST_ACTION, $administratorAccountAlertAdmin->handleRequest(...));
            \add_action('admin_post_' . CriticalSettingsAlertAdmin::POST_ACTION, $criticalSettingsAlertAdmin->handleRequest(...));
            \add_action('admin_post_' . SecurityHeadersAdmin::POST_ACTION, $securityHeadersAdmin->handleRequest(...));
            \add_action('admin_post_' . FileIntegrityAdmin::POST_ACTION, $fileIntegrityAdmin->handleRequest(...));
            \add_action('admin_post_' . CoreIntegrityAdmin::POST_ACTION, $coreIntegrityAdmin->handleRequest(...));
            \add_action('wp_ajax_' . CoreIntegrityAdmin::AJAX_ACTION, $coreIntegrityAdmin->handleAjaxRequest(...));
            \add_action('admin_post_' . WebhookChannelsAdmin::POST_ACTION, $webhookChannelsAdmin->handleRequest(...));
            \add_action('admin_post_' . OutdatedSoftwareAdmin::POST_ACTION, $outdatedSoftwareAdmin->handleRequest(...));
            \add_action('admin_post_' . KnownVulnerabilitiesAdmin::POST_ACTION, $knownVulnerabilitiesAdmin->handleRequest(...));
            \add_action('admin_post_' . ExposedFileAdmin::POST_ACTION, $exposedFilesAdmin->handleRequest(...));
            \add_action('admin_post_' . OnboardingAdmin::POST_ACTION, $onboardingAdmin->handleRequest(...));
            \add_action(FileIntegrityAdmin::CRON_HOOK, static function () use ($fileIntegrityPolicy): void {
                // A scheduled event can outlive the switch. When alerting is off, a
                // cycle would still hash every watched file and write a result nobody
                // asked for, so the event does nothing until alerting is re-enabled.
                if ($fileIntegrityPolicy->isEnabled()) {
                    $fileIntegrityPolicy->check();
                }
            });
            \add_action(KnownVulnerabilityAlertPolicy::CRON_HOOK, static function () use ($knownVulnerabilityReport, $knownVulnerabilityAlertPolicy): void {
                // A stale event outliving the setting must make no request and
                // write nothing while the opt-in daily check is off.
                if (! $knownVulnerabilityAlertPolicy->isEnabled()) {
                    return;
                }
                $knownVulnerabilityReport->run(
                    static fn (): string => $knownVulnerabilityAlertPolicy->evaluate($knownVulnerabilityReport->lastSnapshot()),
                );
            });
            // The daily cycle exists only while tripwire alerting is enabled; disabling
            // it through the panel clears the scheduled hook again.
            if (
                $fileIntegrityPolicy->isEnabled()
                && \function_exists('wp_next_scheduled')
                && \function_exists('wp_schedule_event')
                && \wp_next_scheduled(FileIntegrityAdmin::CRON_HOOK) === false
            ) {
                \wp_schedule_event((int) \wp_next_scheduled(FileIntegrityAdmin::CRON_HOOK) ?: \time(), 'daily', FileIntegrityAdmin::CRON_HOOK);
            }
            // The known-vulnerability daily cycle exists only while its alert setting is enabled.
            if (
                $knownVulnerabilityAlertPolicy->isEnabled()
                && \function_exists('wp_next_scheduled')
                && \function_exists('wp_schedule_event')
                && \wp_next_scheduled(KnownVulnerabilityAlertPolicy::CRON_HOOK) === false
            ) {
                \wp_schedule_event(\time(), 'daily', KnownVulnerabilityAlertPolicy::CRON_HOOK);
            }
        }

        // WP-CLI registers its commands only when running under the CLI; the
        // call is a no-op elsewhere.
        CerrojoCli::register();
    }
}
