<?php

declare(strict_types=1);

namespace BastionSecurityWP\Admin;

use BastionSecurityWP\Security\OutdatedSoftwareReport;
use Closure;
use Throwable;

/**
 * Admin panel section of the outdated-software report on the overview tab.
 *
 * Rendering is read-only: it reads the report's stored snapshot, never queries
 * WordPress.org and never writes or deletes an option. The one command
 * (`check`) is capability gated and verified against its own operation-bound
 * nonce before the run starts, then follows the admin-post and redirect shape
 * of the other mutating panels.
 *
 * The copy states every limit the report has: it compares installed versions
 * against the latest published on WordPress.org only and is not a
 * vulnerability feed, an item whose answer is unusable is unknown and never up
 * to date, at most 25 plugins and 10 themes are queried per run with the rest
 * counted as skipped, a run stops querying after a total of 20 seconds so an
 * unqueried item is unknown, each item is one HTTPS request from this server,
 * results are a snapshot at the stored date, and nothing is installed, updated or
 * deleted.
 */
final class OutdatedSoftwareAdmin
{
    public const POST_ACTION = 'bastion_security_wp_outdated_software';
    public const TARGET = 'outdated_software';
    public const CAPABILITY = 'manage_options';
    public const NOTICE_QUERY = 'bastion_outdated_software_notice';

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
        private readonly OutdatedSoftwareReport $report,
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
            OutdatedSoftwareReport::STATUS_CHECKED => 'checked',
            OutdatedSoftwareReport::STATUS_PARTIAL => 'partial',
            OutdatedSoftwareReport::STATUS_UNAVAILABLE => 'unavailable',
            OutdatedSoftwareReport::STATUS_NOT_RECORDED => 'check_failed',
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

        $report = $this->report->lastReport();

        echo '<section id="bastion-outdated-software" class="bastion-tools bastion-outdated-software">';
        echo '<div class="bastion-card bastion-card--tool">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-update"></span></span><h2>' . \esc_html__('Outdated software report', 'cerrojo-security-toolkit') . '</h2></div>';
        $this->renderNotice($notice);
        if ($report !== null) {
            $status = $report['status'];
            echo '<p><strong>' . \esc_html__('Status:', 'cerrojo-security-toolkit') . '</strong> <span class="bastion-pill bastion-pill--code bastion-pill--' . \esc_attr($this->statusTone($status)) . '">' . \esc_html($status) . '</span></p>';
        }
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Cerrojo compares the installed WordPress core, plugins and themes against the latest versions published on WordPress.org and reports what is outdated with its age.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';
        $this->renderReport($report);
        $this->renderForm();
        $this->renderLimits();
        echo '</section>';
    }

    /** @param array<string, mixed>|null $report */
    private function renderReport(?array $report): void
    {
        echo '<div class="bastion-card bastion-card--state">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-chart-bar"></span></span><h3>' . \esc_html__('Last run summary', 'cerrojo-security-toolkit') . '</h3></div>';

        if ($report === null) {
            echo '<div class="bastion-empty"><span class="dashicons dashicons-clock" aria-hidden="true"></span><p>' . \esc_html__('No run recorded yet, which is not proof everything is updated.', 'cerrojo-security-toolkit') . '</p></div>';
            echo '</div>';

            return;
        }

        $this->renderStatusMessage((string) $report['status']);
        echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(
            \__('Last run: %s.', 'cerrojo-security-toolkit'),
            (string) ($this->formatDate)((int) $report['checked_at']),
        )) . '</p>';

        $this->renderCoreRow(is_array($report['core'] ?? null) ? $report['core'] : []);

        echo '<div class="bastion-stats">';
        $this->renderStatTile(\esc_html__('Outdated', 'cerrojo-security-toolkit'), (int) ($report['outdated_count'] ?? 0), 'warn');
        $this->renderStatTile(\esc_html__('Unknown', 'cerrojo-security-toolkit'), (int) ($report['unknown_count'] ?? 0), 'critical');
        $this->renderStatTile(\esc_html__('Skipped', 'cerrojo-security-toolkit'), (int) $report['skipped'], 'neutral');
        echo '</div>';

        $this->renderOutdatedTable(is_array($report['items'] ?? null) ? $report['items'] : [], (int) ($report['outdated_count'] ?? 0), $report['core']);
        echo '</div>';
    }

    /** @param array<string, mixed> $core */
    private function renderCoreRow(array $core): void
    {
        $installed = is_string($core['installed'] ?? null) && $core['installed'] !== ''
            ? $core['installed']
            : \__('unknown', 'cerrojo-security-toolkit');
        $latest = is_string($core['latest'] ?? null) && $core['latest'] !== ''
            ? $core['latest']
            : \__('unknown', 'cerrojo-security-toolkit');

        if (($core['unknown'] ?? false) === true) {
            $state = ['label' => \__('unknown', 'cerrojo-security-toolkit'), 'tone' => 'warn'];
        } elseif (($core['outdated'] ?? false) === true) {
            $state = ['label' => \__('outdated', 'cerrojo-security-toolkit'), 'tone' => 'critical'];
        } else {
            $state = ['label' => \__('up to date', 'cerrojo-security-toolkit'), 'tone' => 'info'];
        }

        echo '<p class="bastion-card-subtitle bastion-outdated-software-core"><strong>' . \esc_html__('WordPress core:', 'cerrojo-security-toolkit') . '</strong> <span class="bastion-mono">'
            . \esc_html($installed) . '</span> → <span class="bastion-mono">' . \esc_html($latest)
            . '</span> <span class="bastion-pill bastion-pill--code bastion-pill--' . \esc_attr($state['tone']) . '">' . \esc_html($state['label']) . '</span></p>';
    }

    /**
     * The outdated items as a table; unknown and up-to-date items are counted
     * but not listed here.
     *
     * @param list<mixed> $items
     * @param mixed $core
     */
    private function renderOutdatedTable(array $items, int $outdatedCount, mixed $core): void
    {
        $outdated = [];
        foreach ($items as $item) {
            if (is_array($item) && ($item['outdated'] ?? false) === true) {
                $outdated[] = $item;
            }
        }

        if ($outdated === []) {
            $coreOutdated = is_array($core) && ($core['outdated'] ?? false) === true;
            if (! $coreOutdated) {
                echo '<div class="bastion-empty"><span class="dashicons dashicons-yes-alt" aria-hidden="true"></span><p>' . \esc_html__('Nothing outdated found in this run, which is not proof everything is up to date.', 'cerrojo-security-toolkit') . '</p></div>';
            }

            return;
        }

        echo '<div class="bastion-table-wrap"><table class="bastion-table bastion-outdated-software-table">';
        echo '<thead><tr><th>' . \esc_html__('Kind', 'cerrojo-security-toolkit') . '</th><th>' . \esc_html__('Name', 'cerrojo-security-toolkit') . '</th><th>' . \esc_html__('Installed', 'cerrojo-security-toolkit') . '</th><th>' . \esc_html__('Latest', 'cerrojo-security-toolkit') . '</th><th>' . \esc_html__('Age in days', 'cerrojo-security-toolkit') . '</th></tr></thead><tbody>';
        foreach ($outdated as $item) {
            $kind = ($item['kind'] ?? '') === 'theme'
                ? \__('Theme', 'cerrojo-security-toolkit')
                : \__('Plugin', 'cerrojo-security-toolkit');
            $age = is_int($item['age_days'] ?? null) ? (string) $item['age_days'] : \__('unknown', 'cerrojo-security-toolkit');

            echo '<tr><td>' . \esc_html($kind) . '</td><td>' . \esc_html((string) ($item['name'] ?? ''))
                . ' <span class="bastion-mono">' . \esc_html((string) ($item['slug'] ?? '')) . '</span></td>'
                . '<td class="bastion-mono">' . \esc_html((string) ($item['installed'] ?? '')) . '</td>'
                . '<td class="bastion-mono">' . \esc_html((string) ($item['latest'] ?? '')) . '</td>'
                . '<td>' . \esc_html($age) . '</td></tr>';
        }
        echo '</tbody></table></div>';

        if ($outdatedCount > count($outdated)) {
            echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(
                \__('Showing %1$d of %2$d outdated item(s); the remainder is omitted for length.', 'cerrojo-security-toolkit'),
                count($outdated),
                $outdatedCount,
            )) . '</p>';
        }
    }

    private function renderStatTile(string $label, int $value, string $tone): void
    {
        echo '<div class="bastion-stat bastion-stat--' . \esc_attr($tone) . ($value === 0 ? ' bastion-stat--zero' : '') . '"><span>' . \esc_html($label) . '</span><strong>' . \esc_html((string) $value) . '</strong></div>';
    }

    private function statusTone(string $status): string
    {
        return match ($status) {
            OutdatedSoftwareReport::STATUS_CHECKED => 'info',
            OutdatedSoftwareReport::STATUS_PARTIAL => 'warn',
            OutdatedSoftwareReport::STATUS_UNAVAILABLE => 'critical',
            default => 'neutral',
        };
    }

    private function renderStatusMessage(string $status): void
    {
        $message = match ($status) {
            OutdatedSoftwareReport::STATUS_CHECKED => \__('The run compared the installed core, plugins and themes with the latest versions published on WordPress.org. A plugin or theme that is not outdated here is not proof that it is safe: this is not a vulnerability feed.', 'cerrojo-security-toolkit'),
            OutdatedSoftwareReport::STATUS_PARTIAL => \__('Some installed items could not be classified because their WordPress.org answer was unreachable or unusable, so they are reported as unknown and never as up to date.', 'cerrojo-security-toolkit'),
            OutdatedSoftwareReport::STATUS_UNAVAILABLE => \__('The run could not classify the site: the WordPress.org core version check failed or no installed item could be classified. Nothing is reported as up to date on this run.', 'cerrojo-security-toolkit'),
            default => '',
        };

        if ($message === '') {
            return;
        }

        echo '<div class="bastion-callout bastion-callout--' . \esc_attr($this->statusTone($status)) . '"><p>' . \esc_html($message) . '</p></div>';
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
        \submit_button(\esc_html__('Check now', 'cerrojo-security-toolkit'), 'secondary');
        echo '</form>';
        echo '<p class="description">' . \esc_html__('Queries WordPress.org for the latest published versions of the installed core, plugins and themes and stores one snapshot. Nothing is installed, updated or deleted.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';
    }

    private function renderLimits(): void
    {
        echo '<div class="bastion-card bastion-card--limits">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-info-outline"></span></span><h3>' . \esc_html__('What this report covers and what it does not', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<ul class="bastion-outdated-software-limits">';
        echo '<li>' . \esc_html__('Compares installed versions against the latest published on WordPress.org only. It is not a vulnerability feed and does not say whether a vulnerability exists.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A plugin or theme that is not found or whose answer is unusable is reported as unknown, never as up to date.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('At most 25 plugins and 10 themes are queried per run and the rest are counted as skipped.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Each item is one HTTPS request from this server, so a run makes one request for core plus one per queried plugin and theme.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A run stops querying after a total of 20 seconds; items not queried within that budget are reported as unknown, never as up to date.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Results are a snapshot at the stored date and are not refreshed until the next run.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Nothing is installed, updated or deleted.', 'cerrojo-security-toolkit') . '</li>';
        echo '</ul></div>';
    }

    private function renderNotice(string $notice): void
    {
        $message = match ($notice) {
            'checked' => \__('The check completed and its outcome is recorded below.', 'cerrojo-security-toolkit'),
            'partial' => \__('The check ran but some items could not be classified and are reported as unknown.', 'cerrojo-security-toolkit'),
            'unavailable' => \__('The check could not classify the core version or any installed item. Nothing is reported as up to date.', 'cerrojo-security-toolkit'),
            'check_failed' => \__('The check did not complete and nothing was recorded. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_request' => \__('The request was malformed or did not use POST. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_nonce' => \__('The request could not be verified. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_command' => \__('The requested outdated software command is not supported. No change was made.', 'cerrojo-security-toolkit'),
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
        $url = ($this->adminUrl)('admin.php?page=' . FileEditorAdmin::PAGE_SLUG . '&tab=overview&' . self::NOTICE_QUERY . '=' . rawurlencode($notice) . '#bastion-outdated-software');
        ($this->safeRedirect)($url);
        ($this->terminate)();
    }
}
