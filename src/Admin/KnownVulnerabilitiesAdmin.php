<?php

declare(strict_types=1);

namespace BastionSecurityWP\Admin;

use BastionSecurityWP\Security\KnownVulnerabilityReport;
use Closure;
use Throwable;

/**
 * Admin panel section of the manual known-vulnerability check on the Overview
 * tab.
 *
 * Rendering is read-only: it reads the report's stored snapshot, never queries
 * WPVulnerability and never writes or deletes an option. The one command
 * (`check`) is capability gated and verified against its own operation-bound
 * nonce before the run starts, then follows the admin-post and redirect shape
 * of the other mutating panels.
 *
 * The copy states every limit: the data comes from a third-party community
 * database, no known vulnerabilities is not proof of safety, premium and custom
 * components are usually not tracked, it lists exactly what is sent and to
 * whom, the run budget and 12 h reuse, the entry and source bounds, and that
 * only one non-autoloaded snapshot is stored.
 */
final class KnownVulnerabilitiesAdmin
{
    public const POST_ACTION = 'bastion_security_wp_known_vulnerabilities';
    public const TARGET = 'known_vulnerabilities';
    public const CAPABILITY = 'manage_options';
    public const NOTICE_QUERY = 'bastion_known_vulnerabilities_notice';

    /** @var list<string> */
    private const COMMANDS = ['check'];

    private Closure $check;
    private Closure $currentUserCan;
    private Closure $verifyNonce;
    private Closure $nonceField;
    private Closure $adminUrl;
    private Closure $requestMethod;
    private Closure $safeRedirect;
    private Closure $terminate;
    private Closure $formatDate;

    public function __construct(
        private readonly KnownVulnerabilityReport $report,
        ?callable $check = null,
        ?callable $currentUserCan = null,
        ?callable $verifyNonce = null,
        ?callable $nonceField = null,
        ?callable $adminUrl = null,
        ?callable $requestMethod = null,
        ?callable $safeRedirect = null,
        ?callable $terminate = null,
        ?callable $formatDate = null,
    ) {
        $this->check = Closure::fromCallable($check ?? fn (): string => $this->report->run());
        $this->currentUserCan = Closure::fromCallable($currentUserCan ?? static fn (string $capability): bool => \current_user_can($capability));
        $this->verifyNonce = Closure::fromCallable($verifyNonce ?? static fn (string $nonce, string $action): bool => (bool) \wp_verify_nonce($nonce, $action));
        $this->nonceField = Closure::fromCallable($nonceField ?? static fn (string $action): string => (string) \wp_nonce_field($action, '_wpnonce', true, false));
        $this->adminUrl = Closure::fromCallable($adminUrl ?? static fn (string $path): string => \admin_url($path));
        $this->requestMethod = Closure::fromCallable($requestMethod ?? static fn (): string => is_string($_SERVER['REQUEST_METHOD'] ?? null)
            ? \sanitize_text_field(\wp_unslash($_SERVER['REQUEST_METHOD']))
            : '');
        $this->safeRedirect = Closure::fromCallable($safeRedirect ?? static fn (string $url): bool => \wp_safe_redirect($url));
        $this->terminate = Closure::fromCallable($terminate ?? static function (): never {
            exit;
        });
        $this->formatDate = Closure::fromCallable($formatDate ?? static fn (int $timestamp): string => (string) \wp_date('Y-m-d H:i', $timestamp));
    }

    public static function nonceAction(string $command): string
    {
        return self::POST_ACTION . ':' . self::TARGET . ':' . $command;
    }

    /** @param array<string, mixed> $post */
    public function handle(array $post): void
    {
        if (strtoupper((string) ($this->requestMethod)()) !== 'POST') {
            $this->redirect('invalid_request');

            return;
        }

        if (! ($this->currentUserCan)(self::CAPABILITY)) {
            $this->redirect('forbidden');

            return;
        }

        if (($post['target'] ?? null) !== self::TARGET) {
            $this->redirect('invalid_command');

            return;
        }

        $command = $post['command'] ?? null;
        if (! is_string($command) || ! in_array($command, self::COMMANDS, true)) {
            $this->redirect('invalid_command');

            return;
        }

        $nonce = $post['_wpnonce'] ?? null;
        if (! is_string($nonce) || ! ($this->verifyNonce)($nonce, self::nonceAction($command))) {
            $this->redirect('invalid_nonce');

            return;
        }

        try {
            $status = ($this->check)();
        } catch (Throwable) {
            $this->redirect('check_failed');

            return;
        }

        $this->redirect(match ($status) {
            KnownVulnerabilityReport::RUN_CHECKED => 'checked',
            KnownVulnerabilityReport::RUN_PARTIAL => 'partial',
            KnownVulnerabilityReport::RUN_UNAVAILABLE => 'unavailable',
            KnownVulnerabilityReport::RUN_NOT_RECORDED => 'check_failed',
            default => 'check_failed',
        });
    }

    public function handleRequest(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- handle() verifies capability, target, command, and the operation-bound nonce before the run.
        $post = $_POST;
        if (is_string($post['_wpnonce'] ?? null)) {
            $post['_wpnonce'] = \sanitize_text_field(\wp_unslash($post['_wpnonce']));
        }

        $this->handle($post);
    }

    public function renderToolSection(string $notice = ''): void
    {
        if (! ($this->currentUserCan)(self::CAPABILITY)) {
            return;
        }

        $snapshot = $this->report->lastSnapshot();

        echo '<section id="bastion-known-vulnerabilities" class="bastion-tools bastion-known-vulnerabilities">';
        echo '<div class="bastion-card bastion-card--tool">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-warning"></span></span><h2>' . \esc_html__('Known vulnerability check', 'cerrojo-security-toolkit') . '</h2></div>';
        $this->renderNotice($notice);
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Cerrojo queries the WPVulnerability community database for the installed WordPress core, plugins and themes and shows known vulnerabilities that apply to the installed versions. No known vulnerabilities is not proof of safety.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';
        $this->renderSummary($snapshot);
        $this->renderForm();
        $this->renderLimits();
        echo '</section>';
    }

    /** @param array<string, mixed>|null $snapshot */
    private function renderSummary(?array $snapshot): void
    {
        echo '<div class="bastion-card bastion-card--state">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-chart-bar"></span></span><h3>' . \esc_html__('Last check summary', 'cerrojo-security-toolkit') . '</h3></div>';

        if ($snapshot === null) {
            echo '<div class="bastion-empty"><span class="dashicons dashicons-clock" aria-hidden="true"></span><p>' . \esc_html__('No known-vulnerability check recorded yet, which is not proof the site is safe.', 'cerrojo-security-toolkit') . '</p></div>';
            echo '</div>';

            return;
        }

        echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(
            \__('Last check: %s.', 'cerrojo-security-toolkit'),
            (string) ($this->formatDate)((int) $snapshot['checked_at']),
        )) . '</p>';

        $counts = [
            KnownVulnerabilityReport::STATUS_VULNERABLE => 0,
            KnownVulnerabilityReport::STATUS_NO_KNOWN => 0,
            KnownVulnerabilityReport::STATUS_NOT_TRACKED => 0,
            KnownVulnerabilityReport::STATUS_UNVERIFIED => 0,
        ];
        foreach ($snapshot['components'] as $component) {
            $status = $component['status'] ?? '';
            if (is_string($status) && isset($counts[$status])) {
                ++$counts[$status];
            }
        }

        echo '<div class="bastion-stats">';
        $this->renderStatTile(\esc_html__('Vulnerable', 'cerrojo-security-toolkit'), $counts[KnownVulnerabilityReport::STATUS_VULNERABLE], 'critical');
        $this->renderStatTile(\esc_html__('No known', 'cerrojo-security-toolkit'), $counts[KnownVulnerabilityReport::STATUS_NO_KNOWN], 'info');
        $this->renderStatTile(\esc_html__('Not tracked', 'cerrojo-security-toolkit'), $counts[KnownVulnerabilityReport::STATUS_NOT_TRACKED], 'neutral');
        $this->renderStatTile(\esc_html__('Unverified', 'cerrojo-security-toolkit'), $counts[KnownVulnerabilityReport::STATUS_UNVERIFIED], 'warn');
        echo '</div>';

        $this->renderComponentTable($snapshot['components']);
        foreach ($snapshot['components'] as $component) {
            $this->renderComponentEntries($component);
        }
        echo '</div>';
    }

    /** @param list<array<string, mixed>> $components */
    private function renderComponentTable(array $components): void
    {
        if ($components === []) {
            return;
        }

        echo '<div class="bastion-table-wrap"><table class="bastion-table bastion-known-vulnerabilities-table">';
        echo '<thead><tr><th>' . \esc_html__('Kind', 'cerrojo-security-toolkit') . '</th><th>' . \esc_html__('Component', 'cerrojo-security-toolkit') . '</th><th>' . \esc_html__('Installed', 'cerrojo-security-toolkit') . '</th><th>' . \esc_html__('Status', 'cerrojo-security-toolkit') . '</th><th>' . \esc_html__('Details', 'cerrojo-security-toolkit') . '</th></tr></thead><tbody>';
        foreach ($components as $component) {
            $status = (string) $component['status'];
            $kind = match ((string) $component['kind']) {
                'core' => \__('Core', 'cerrojo-security-toolkit'),
                'theme' => \__('Theme', 'cerrojo-security-toolkit'),
                default => \__('Plugin', 'cerrojo-security-toolkit'),
            };

            echo '<tr><td>' . \esc_html($kind) . '</td><td>' . \esc_html((string) $component['name'])
                . ' <span class="bastion-mono">' . \esc_html((string) $component['slug']) . '</span></td>'
                . '<td class="bastion-mono">' . \esc_html((string) $component['installed']) . '</td>'
                . '<td><span class="bastion-pill bastion-pill--code bastion-pill--' . \esc_attr($this->statusTone($status)) . '">' . \esc_html($this->statusLabel($status)) . '</span></td>'
                . '<td>' . \esc_html($this->statusDescription($component));
            if (($component['closed'] ?? false) === true) {
                $reason = (string) ($component['closed_reason'] ?? '');
                echo '<br>' . \esc_html($reason === ''
                    ? \__('Closed on WordPress.org', 'cerrojo-security-toolkit')
                    : \sprintf(\__('Closed on WordPress.org: %s', 'cerrojo-security-toolkit'), $reason));
            }
            echo '</td></tr>';
        }
        echo '</tbody></table></div>';
    }

    /** @param array<string, mixed> $component */
    private function renderComponentEntries(array $component): void
    {
        $entries = is_array($component['entries'] ?? null) ? $component['entries'] : [];
        $entryCount = (int) ($component['entry_count'] ?? 0);
        $malformed = (int) ($component['malformed_count'] ?? 0);
        if ($entries === [] && $malformed === 0) {
            return;
        }

        echo '<div class="bastion-known-vulnerability-entries">';
        echo '<h4>' . \esc_html((string) $component['name']) . '</h4>';
        if ($malformed > 0) {
            $message = \_n(
                'Skipped %d malformed entry from the API answer.',
                'Skipped %d malformed entries from the API answer.',
                $malformed,
                'cerrojo-security-toolkit',
            );
            echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf($message, $malformed)) . '</p>';
        }
        if ($entries !== []) {
            echo '<ul class="bastion-known-vulnerability-entry-list">';
            foreach ($entries as $entry) {
                $this->renderEntry($entry, (string) $component['kind']);
            }
            echo '</ul>';
        }
        if ($entryCount > count($entries)) {
            echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(
                \__('Showing %1$d of %2$d applicable entries; the remaining entries are omitted for length.', 'cerrojo-security-toolkit'),
                count($entries),
                $entryCount,
            )) . '</p>';
        }
        echo '</div>';
    }

    /** @param array<string, mixed> $entry */
    private function renderEntry(array $entry, string $kind): void
    {
        $sources = is_array($entry['sources'] ?? null) ? $entry['sources'] : [];
        $title = (string) $entry['name'];
        if ($kind === 'core') {
            foreach ($sources as $source) {
                if (is_array($source) && is_string($source['name'] ?? null) && $source['name'] !== '') {
                    $title = $source['name'];
                    break;
                }
            }
        }

        echo '<li class="bastion-known-vulnerability-entry">';
        echo '<strong>' . \esc_html($title) . '</strong>';

        $cves = is_array($entry['cves'] ?? null) ? $entry['cves'] : [];
        if ($cves !== []) {
            echo ' <span class="bastion-mono">' . \esc_html(implode(', ', array_map('strval', $cves))) . '</span>';
        }

        $score = $entry['cvss_score'] ?? null;
        $severity = (string) ($entry['cvss_severity'] ?? '');
        $cvss = trim((is_string($score) ? $score : '') . ' ' . $severity);
        if ($cvss !== '') {
            echo '<p>' . \esc_html(\sprintf(\__('CVSS 3: %s', 'cerrojo-security-toolkit'), $cvss)) . '</p>';
        }

        $unfixed = ($entry['unfixed'] ?? false) === true;
        $range = KnownVulnerabilityReport::formatAffectedRange($entry);
        $showRange = $range !== '' || ($kind !== 'core' && $unfixed);
        if ($showRange) {
            echo '<p>' . \esc_html(\sprintf(
                \__('Affected versions: %s', 'cerrojo-security-toolkit'),
                $range === '' ? \__('all versions', 'cerrojo-security-toolkit') : $range,
            ));
            if ($unfixed) {
                echo ' ' . \esc_html__('No fixed version known', 'cerrojo-security-toolkit');
            }
            echo '</p>';
        } elseif ($unfixed) {
            echo '<p>' . \esc_html__('No fixed version known', 'cerrojo-security-toolkit') . '</p>';
        }

        if ($sources !== []) {
            echo '<p class="bastion-known-vulnerability-sources">';
            $first = true;
            foreach ($sources as $source) {
                if (! is_array($source) || ! is_string($source['link'] ?? null)) {
                    continue;
                }
                if (! $first) {
                    echo ' · ';
                }
                $first = false;
                $label = is_string($source['name'] ?? null) && $source['name'] !== '' ? $source['name'] : $source['link'];
                echo '<a href="' . \esc_url($source['link']) . '" rel="noopener noreferrer" target="_blank">' . \esc_html($label) . '</a>';
            }
            echo '</p>';
        }
        echo '</li>';
    }

    /** @param array<string, mixed> $component */
    private function statusDescription(array $component): string
    {
        return match ((string) ($component['status'] ?? '')) {
            KnownVulnerabilityReport::STATUS_VULNERABLE => \__('Known vulnerability entries apply to the installed version.', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::STATUS_NO_KNOWN => \__('Tracked by the database, but no listed vulnerability applies to the installed version. Not proof of safety.', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::STATUS_NOT_TRACKED => \__('The database does not track this component. Not proof of safety.', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::STATUS_UNVERIFIED => \sprintf(
                \__('The answer could not be verified (reason: %s). Not proof of safety.', 'cerrojo-security-toolkit'),
                $this->reasonLabel((string) ($component['unverified_reason'] ?? '')),
            ),
            default => '',
        };
    }

    private function statusLabel(string $status): string
    {
        return match ($status) {
            KnownVulnerabilityReport::STATUS_VULNERABLE => \__('Vulnerable', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::STATUS_NO_KNOWN => \__('No known vulnerabilities', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::STATUS_NOT_TRACKED => \__('Not tracked', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::STATUS_UNVERIFIED => \__('Unverified', 'cerrojo-security-toolkit'),
            default => \__('Unknown', 'cerrojo-security-toolkit'),
        };
    }

    private function reasonLabel(string $reason): string
    {
        return match ($reason) {
            KnownVulnerabilityReport::REASON_TRANSPORT => \__('Transport error', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::REASON_HTTP_STATUS => \__('HTTP status error', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::REASON_INVALID_JSON => \__('Invalid response', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::REASON_API_ERROR => \__('API error', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::REASON_BUDGET => \__('Run budget exhausted', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::REASON_MISSING_VERSION => \__('Missing installed version', 'cerrojo-security-toolkit'),
            KnownVulnerabilityReport::REASON_MALFORMED => \__('Only malformed entries in the answer', 'cerrojo-security-toolkit'),
            default => \__('Unknown reason', 'cerrojo-security-toolkit'),
        };
    }

    private function renderStatTile(string $label, int $value, string $tone): void
    {
        echo '<div class="bastion-stat bastion-stat--' . \esc_attr($tone) . ($value === 0 ? ' bastion-stat--zero' : '') . '"><span>' . \esc_html($label) . '</span><strong>' . \esc_html((string) $value) . '</strong></div>';
    }

    private function statusTone(string $status): string
    {
        return match ($status) {
            KnownVulnerabilityReport::STATUS_VULNERABLE => 'critical',
            KnownVulnerabilityReport::STATUS_NO_KNOWN => 'info',
            KnownVulnerabilityReport::STATUS_NOT_TRACKED => 'neutral',
            KnownVulnerabilityReport::STATUS_UNVERIFIED => 'warn',
            default => 'neutral',
        };
    }

    private function renderForm(): void
    {
        echo '<div class="bastion-card bastion-form-card">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-admin-generic"></span></span><h3>' . \esc_html__('Commands', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<form class="bastion-form-row" method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr(self::TARGET) . '">';
        echo '<input type="hidden" name="command" value="' . \esc_attr('check') . '">';
        echo ($this->nonceField)(self::nonceAction('check'));
        \submit_button(\esc_html__('Check known vulnerabilities', 'cerrojo-security-toolkit'), 'secondary');
        echo '</form>';
        echo '<p class="description">' . \esc_html__('Queries the WPVulnerability database for the installed core, plugins and themes and stores one snapshot. Nothing is installed, updated, deleted or changed; viewing this page makes no request.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';
    }

    private function renderLimits(): void
    {
        echo '<div class="bastion-card bastion-card--limits">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-info-outline"></span></span><h3>' . \esc_html__('What this check covers and what it does not', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<ul class="bastion-known-vulnerabilities-limits">';
        echo '<li>' . \esc_html__('Data comes from the third-party community database WPVulnerability; Cerrojo does not maintain it and cannot guarantee that it is complete or current.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A component with no known vulnerabilities is not proof of safety, and neither not tracked nor unverified is.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Premium, custom and private components are usually not tracked by the database.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Each check sends only the installed component slugs and the WordPress core version, one HTTPS request per component from this server IP address, to WPVulnerability at https://www.wpvulnerability.net/; no site URL, credentials, content, cookies or WordPress default user agent are sent.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A run stops issuing requests after a total of 20 seconds; components not queried within that budget are reported as unverified.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Answered components are reused for 12 hours; a rerun queries only components that are unverified, stale or whose installed version changed, and pending components are queried oldest unanswered first so none starves.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Each component lists at most 20 applicable entries and up to 10 HTTPS source links per entry; the total applicable entry count is still shown, and malformed entries are skipped and counted.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Only https:// source links are shown, and API strings are escaped and truncated (names at 200 characters).', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Single-file plugins without a directory are not queried and are reported as not tracked.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A component without an installed version is reported as unverified without querying it. A component whose answer has only malformed entries is reported as unverified, never as no known vulnerabilities.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Results are one stored snapshot in a single non-autoloaded option and are not refreshed until the next check. Nothing is installed, updated, deleted or changed.', 'cerrojo-security-toolkit') . '</li>';
        echo '</ul>';
        echo '<p class="description"><a href="' . \esc_url(KnownVulnerabilityReport::SOURCE_INFO_URL) . '" rel="noopener noreferrer" target="_blank">' . \esc_html__('About WPVulnerability', 'cerrojo-security-toolkit') . '</a> Â· <a href="' . \esc_url(KnownVulnerabilityReport::SOURCE_LEGAL_URL) . '" rel="noopener noreferrer" target="_blank">' . \esc_html__('WPVulnerability operator legal page', 'cerrojo-security-toolkit') . '</a></p>';
        echo '</div>';
    }

    private function renderNotice(string $notice): void
    {
        $message = match ($notice) {
            'checked' => \__('The check completed and its outcome is recorded below.', 'cerrojo-security-toolkit'),
            'partial' => \__('The check ran but some components could not be verified and are reported as unverified, never as safe.', 'cerrojo-security-toolkit'),
            'unavailable' => \__('The check could not verify any component. Nothing is reported as safe.', 'cerrojo-security-toolkit'),
            'check_failed' => \__('The check did not complete and nothing was recorded. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_request' => \__('The request was malformed or did not use POST. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_nonce' => \__('The request could not be verified. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_command' => \__('The requested known-vulnerability command is not supported. No change was made.', 'cerrojo-security-toolkit'),
            'forbidden' => \__('You are not allowed to perform this action. No change was made.', 'cerrojo-security-toolkit'),
            default => null,
        };

        if ($message === null) {
            return;
        }

        $severity = match ($notice) {
            'checked' => 'success',
            'partial', 'unavailable' => 'warning',
            default => 'error',
        };
        echo '<div class="notice notice-' . \esc_attr($severity) . ' bastion-notice"><p>' . \esc_html($message) . '</p></div>';
    }

    private function redirect(string $notice): void
    {
        $url = ($this->adminUrl)('admin.php?page=' . FileEditorAdmin::PAGE_SLUG . '&tab=overview&' . self::NOTICE_QUERY . '=' . rawurlencode($notice) . '#bastion-known-vulnerabilities');
        ($this->safeRedirect)($url);
        ($this->terminate)();
    }
}
