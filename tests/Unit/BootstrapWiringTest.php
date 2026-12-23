<?php

declare(strict_types=1);

namespace BastionSecurityWP\Tests\Unit;

use BastionSecurityWP\Admin\FileIntegrityAdmin;
use BastionSecurityWP\Security\KnownVulnerabilityAlertPolicy;
use PHPUnit\Framework\TestCase;

/**
 * Proves the composition graph that production really builds, not the graph a
 * test can assemble by hand: this runs `Bootstrap::boot()` in a subprocess with
 * a minimal WordPress surface and renders the admin page the way WordPress
 * would.
 *
 * The defect it pins: a tool whose panel is never constructed by `Bootstrap`
 * passes every hand-assembled test and shows the administrator nothing.
 */
final class BootstrapWiringTest extends TestCase
{
    public function testBootstrapRegistersTheExactAdminPostActionsIncludingOnboarding(): void
    {
        $output = $this->runDashboard('overview');

        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $output);

        $line = $this->scalarMarker($output, 'BASTION_STUB_ACTIONS');
        $hooks = $line === '' ? [] : explode(',', $line);
        $adminPost = array_values(array_filter($hooks, static fn (string $hook): bool => str_starts_with($hook, 'admin_post_')));

        self::assertSame(
            [
                'admin_post_bastion_security_wp_file_editor_lock',
                'admin_post_bastion_security_wp_login_protection',
                'admin_post_bastion_security_wp_xmlrpc_pingback_protection',
                'admin_post_bastion_security_wp_rest_route_controls',
                'admin_post_bastion_security_wp_plugin_activity_alerts',
                'admin_post_bastion_security_wp_administrator_account_alerts',
                'admin_post_bastion_security_wp_critical_settings_alerts',
                'admin_post_bastion_security_wp_security_headers',
                'admin_post_bastion_security_wp_file_integrity_tools',
                'admin_post_bastion_security_wp_core_integrity',
                'admin_post_bastion_security_wp_webhook_channels',
                'admin_post_bastion_security_wp_outdated_software',
                'admin_post_bastion_security_wp_known_vulnerabilities',
                'admin_post_bastion_security_wp_exposed_files',
                'admin_post_bastion_security_wp_onboarding',
            ],
            $adminPost,
            'Bootstrap must register the exact admin_post mutation handlers in order, including the onboarding quick setup.'
        );
    }

    public function testBootstrapRegistersOnlyTheLoggedInCoreIntegrityAjaxAction(): void
    {
        $output = $this->runDashboard('integrity');

        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $output);

        $line = $this->scalarMarker($output, 'BASTION_STUB_ACTIONS');
        $hooks = $line === '' ? [] : explode(',', $line);
        $ajax = array_values(array_filter($hooks, static fn (string $hook): bool => str_starts_with($hook, 'wp_ajax_')));

        self::assertSame(
            ['wp_ajax_bastion_security_wp_core_integrity_step'],
            $ajax,
            'Bootstrap registers exactly the logged-in core integrity step AJAX action.'
        );
        self::assertSame(
            [],
            array_values(array_filter($hooks, static fn (string $hook): bool => str_starts_with($hook, 'wp_ajax_nopriv_'))),
            'No unauthenticated AJAX handler is ever registered.'
        );
    }

    public function testRestApiTabRendersTheExposurePanelFromTheProductionGraph(): void
    {
        $output = $this->runDashboard('rest-api');

        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $output);
        self::assertStringContainsString('REST Route Controls', $output);
        self::assertStringContainsString(
            'REST Exposure Findings',
            $output,
            'Bootstrap must construct the exposure panel; the administrator must see it.',
        );
        self::assertTrue(
            strpos($output, 'REST Route Controls') < strpos($output, 'REST Exposure Findings'),
            'The exposure section must render after the route catalog.',
        );
    }

    public function testRenderingThePanelWritesNoOption(): void
    {
        $output = $this->runDashboard('rest-api');

        self::assertMatchesRegularExpression('/^BASTION_STUB_OPTIONS=$/m', $output, 'Rendering must not store anything.');
        self::assertStringNotContainsString('BASTION_STUB_OPTIONS=bastion_', $output);
    }

    public function testOverviewRendersTheKnownVulnerabilityPanelFromTheProductionGraphWithoutWritingAnOption(): void
    {
        $output = $this->runDashboard('overview');

        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $output);
        self::assertStringContainsString(
            'Known vulnerability check',
            $output,
            'Bootstrap must construct the known-vulnerability panel; the administrator must see it.'
        );
        self::assertStringContainsString('name="action" value="bastion_security_wp_known_vulnerabilities"', $output);
        self::assertStringContainsString('Check known vulnerabilities', $output);
        self::assertMatchesRegularExpression('/^BASTION_STUB_OPTION_WRITES=0$/m', $output, 'Rendering the overview must not make an outbound request or store a snapshot.');
    }

    public function testOverviewRendersTheExposedFilesPanelFromTheProductionGraphWithoutProbingOrWriting(): void
    {
        $output = $this->runDashboard('overview');

        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $output);
        self::assertStringContainsString('Exposed sensitive files', $output, 'Bootstrap must construct the exposed-files panel; the administrator must see it.');
        self::assertStringContainsString('name="action" value="bastion_security_wp_exposed_files"', $output);
        self::assertStringContainsString('Check exposed files', $output);
        self::assertSame('0', $this->scalarMarker($output, 'BASTION_STUB_HTTP_CALLS'), 'Rendering the overview must never probe.');
        self::assertSame('0', $this->scalarMarker($output, 'BASTION_STUB_OPTION_WRITES'), 'Rendering the overview must not store a snapshot.');
    }

    public function testOtherTabsDoNotRenderTheExposurePanel(): void
    {
        $output = $this->runDashboard('headers');

        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $output);
        self::assertStringNotContainsString('REST Exposure Findings', $output);
    }

    public function testTheBundledCatalogueIsRegisteredFromThePluginDirectory(): void
    {
        $output = $this->runDashboard('headers');

        self::assertMatchesRegularExpression(
            '/^BASTION_STUB_TEXTDOMAINS=cerrojo-security-toolkit\|(?:[^,\r\n]+\/)?languages$/m',
            $output,
            'The text domain must be registered once, pointing at the bundled languages directory.',
        );
    }

    public function testIntegrityTabRendersTheTripwireFromTheProductionGraphWithTheDailyCronScheduledExactlyOnce(): void
    {
        $output = $this->runDashboard('integrity', enableIntegrity: true);

        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $output);
        self::assertStringContainsString('File change tripwire', $output, 'Bootstrap must construct the tripwire panel; the administrator must see it.');
        self::assertStringContainsString('name="command" value="check"', $output);

        $scheduled = $this->marker($output, 'BASTION_STUB_SCHEDULED');
        self::assertCount(1, $scheduled, 'Enabling alerting must schedule the check exactly once: ' . var_export($scheduled, true));
        $entry = $scheduled[0];
        self::assertSame(FileIntegrityAdmin::CRON_HOOK, $entry['hook']);
        self::assertSame('daily', $entry['recurrence']);
        self::assertGreaterThan(0, $entry['timestamp'], 'The event must have a real next-run timestamp.');
        self::assertSame([], $this->marker($output, 'BASTION_STUB_CRON_CLEARED'), 'Booting must not clear the schedule.');
    }

    public function testTheTripwireCronIsNotScheduledWhenAlertingIsDisabled(): void
    {
        $output = $this->runDashboard('integrity');

        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $output);
        self::assertSame([], $this->marker($output, 'BASTION_STUB_SCHEDULED'), 'The daily check is scheduled only while alerting is enabled.');
        self::assertSame([], $this->marker($output, 'BASTION_STUB_CRON_CLEARED'));
    }

    public function testRenderingTheIntegrityPanelWritesNoOption(): void
    {
        $output = $this->runDashboard('integrity', enableIntegrity: true);

        self::assertSame('0', $this->scalarMarker($output, 'BASTION_STUB_OPTION_WRITES'), 'Rendering must not store or delete anything.');
        self::assertStringNotContainsString('BASTION_STUB_OPTION_WRITES=1', $output);
    }

    /** @return list<array<string, mixed>> */
    private function marker(string $output, string $name): array
    {
        $line = $this->scalarMarker($output, $name);
        if ($line === '') {
            return [];
        }

        $decoded = json_decode($line, true);
        self::assertIsArray($decoded, $name . ' marker must parse: ' . $line);

        return $decoded;
    }

    private function scalarMarker(string $output, string $name): string
    {
        self::assertMatchesRegularExpression('/^' . $name . '=.*/m', $output, 'The dashboard runner must print a ' . $name . ' marker.');

        preg_match('/^' . $name . '=(.*)$/m', $output, $matches);

        return (string) $matches[1];
    }

    public function testAScheduledCheckDoesNothingWhileAlertingIsDisabled(): void
    {
        $root = dirname(__DIR__, 2);
        $runner = $root . '/tests/Unit/fixtures/bootstrap-admin-runner.php';

        $process = proc_open(
            [PHP_BINARY, '-d', 'xdebug.mode=off', $runner],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            $root,
            array_merge(getenv(), ['BASTION_STUB_TAB' => 'integrity', 'BASTION_STUB_FIRE_CRON' => '1']),
        );
        self::assertIsResource($process);

        $output = (string) stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        proc_close($process);

        self::assertMatchesRegularExpression('/^BASTION_STUB_OPTION_WRITES=0$/m', $output, 'A cycle must not run while alerting is off.');
        self::assertMatchesRegularExpression('/^BASTION_STUB_OPTIONS=$/m', $output, 'A cycle must not store a result while alerting is off.');
    }

    public function testKnownVulnerabilityDailyCronIsScheduledOnceOnlyWhileAlertsAreEnabled(): void
    {
        $enabled = $this->runDashboard('overview', enableKnownVulnAlerts: true);
        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $enabled);
        $scheduled = $this->marker($enabled, 'BASTION_STUB_SCHEDULED');
        self::assertCount(1, $scheduled, 'Enabling the daily check schedules exactly one event: ' . var_export($scheduled, true));
        self::assertSame(KnownVulnerabilityAlertPolicy::CRON_HOOK, $scheduled[0]['hook']);
        self::assertSame('daily', $scheduled[0]['recurrence']);
        self::assertGreaterThan(0, $scheduled[0]['timestamp']);
        self::assertSame([], $this->marker($enabled, 'BASTION_STUB_CRON_CLEARED'));

        $disabled = $this->runDashboard('overview');
        self::assertSame([], $this->marker($disabled, 'BASTION_STUB_SCHEDULED'), 'The daily check is not scheduled while alerts are off.');
        self::assertSame([], $this->marker($disabled, 'BASTION_STUB_CRON_CLEARED'));
    }

    public function testAKnownVulnerabilityCronEventDoesNothingWhileAlertsAreOffEvenWhenItFires(): void
    {
        $output = $this->runDashboard('overview', fireKnownCron: true);

        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $output);
        self::assertSame('0', $this->scalarMarker($output, 'BASTION_STUB_HTTP_CALLS'), 'A stale event must make no request while alerts are off.');
        self::assertSame('0', $this->scalarMarker($output, 'BASTION_STUB_OPTION_WRITES'), 'A stale event must write nothing while alerts are off.');
        self::assertMatchesRegularExpression('/^BASTION_STUB_OPTIONS=$/m', $output);
    }

    public function testAKnownVulnerabilityCronEventRunsTheCheckWhenEnabledAndDoesNotOverlapALockedRun(): void
    {
        $enabled = $this->runDashboard('overview', enableKnownVulnAlerts: true, fireKnownCron: true);
        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $enabled);
        self::assertSame('1', $this->scalarMarker($enabled, 'BASTION_STUB_HTTP_CALLS'), 'The scheduled run performs the same bounded check.');
        self::assertStringContainsString('bastion_security_wp_known_vulnerabilities_snapshot', $this->scalarMarker($enabled, 'BASTION_STUB_OPTIONS'));

        $locked = $this->runDashboard('overview', enableKnownVulnAlerts: true, fireKnownCron: true, holdKnownLock: true);
        self::assertStringContainsString('BASTION_BOOTSTRAP_OK', $locked);
        self::assertSame('0', $this->scalarMarker($locked, 'BASTION_STUB_HTTP_CALLS'), 'A scheduled run does not overlap a locked manual run.');
        self::assertSame('0', $this->scalarMarker($locked, 'BASTION_STUB_OPTION_WRITES'), 'A busy scheduled run writes no snapshot.');
        self::assertStringNotContainsString('bastion_security_wp_known_vulnerabilities_snapshot', $this->scalarMarker($locked, 'BASTION_STUB_OPTIONS'));
    }

    public function testDeactivationHookClearsBothScheduledChecks(): void
    {
        $source = (string) file_get_contents(dirname(__DIR__, 2) . '/cerrojo-security-toolkit.php');

        self::assertStringContainsString('wp_clear_scheduled_hook', $source);
        self::assertStringContainsString('FileIntegrityAdmin::CRON_HOOK', $source);
        self::assertStringContainsString('KnownVulnerabilityAlertPolicy::CRON_HOOK', $source);
    }

    private function runDashboard(
        string $tab,
        bool $enableIntegrity = false,
        bool $enableKnownVulnAlerts = false,
        bool $fireKnownCron = false,
        bool $holdKnownLock = false,
    ): string {
        $root = dirname(__DIR__, 2);
        $runner = $root . '/tests/Unit/fixtures/bootstrap-admin-runner.php';

        $env = array_merge(getenv(), ['BASTION_STUB_TAB' => $tab]);
        if ($enableIntegrity) {
            $env['BASTION_STUB_ENABLE_INTEGRITY'] = '1';
        }
        if ($enableKnownVulnAlerts) {
            $env['BASTION_STUB_ENABLE_KNOWN_VULN_ALERTS'] = '1';
        }
        if ($fireKnownCron) {
            $env['BASTION_STUB_FIRE_KNOWN_CRON'] = '1';
        }
        if ($holdKnownLock) {
            $env['BASTION_STUB_HOLD_KNOWN_VULN_LOCK'] = '1';
        }

        $process = proc_open(
            [PHP_BINARY, '-d', 'xdebug.mode=off', $runner],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            $root,
            $env,
        );

        self::assertIsResource($process);

        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);

        self::assertSame(0, $exitCode, 'The dashboard runner failed: ' . $stderr);

        return $stdout;
    }
}
