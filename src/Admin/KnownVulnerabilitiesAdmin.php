<?php

declare(strict_types=1);

namespace BastionSecurityWP\Admin;

use BastionSecurityWP\Security\KnownVulnerabilityAlertPolicy;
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
    public const OVERDUE_AFTER = 36 * 3600;
    public const LATE_AFTER = 3600;
    public const SCHEDULE_FINE = 'fine';
    public const SCHEDULE_NOT_SCHEDULED = 'not_scheduled';
    public const SCHEDULE_NOT_STARTED = 'not_started';
    public const SCHEDULE_NOT_FINISHED = 'not_finished';

    /** @var list<string> */
    private const COMMANDS = ['check', 'save', 'test'];

    private Closure $check;
    private Closure $currentUserCan;
    private Closure $verifyNonce;
    private Closure $nonceField;
    private Closure $adminUrl;
    private Closure $requestMethod;
    private Closure $safeRedirect;
    private Closure $terminate;
    private Closure $formatDate;
    private Closure $cronSchedule;
    private Closure $cronNext;
    private Closure $cronClear;
    private Closure $now;
    private KnownVulnerabilityAlertPolicy $alertPolicy;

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
        ?callable $cronSchedule = null,
        ?callable $cronNext = null,
        ?callable $cronClear = null,
        ?callable $now = null,
        ?KnownVulnerabilityAlertPolicy $alertPolicy = null,
    ) {
        $this->check = Closure::fromCallable($check ?? fn (?callable $afterRecorded = null): string => $this->report->run($afterRecorded));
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
        $this->cronSchedule = Closure::fromCallable($cronSchedule ?? static fn (int $timestamp, string $recurrence, string $hook): mixed => \function_exists('wp_schedule_event') ? \wp_schedule_event($timestamp, $recurrence, $hook) : false);
        $this->cronNext = Closure::fromCallable($cronNext ?? static fn (string $hook): mixed => \function_exists('wp_next_scheduled') ? \wp_next_scheduled($hook) : false);
        $this->cronClear = Closure::fromCallable($cronClear ?? static fn (string $hook): mixed => \function_exists('wp_clear_scheduled_hook') ? \wp_clear_scheduled_hook($hook) : false);
        $this->now = Closure::fromCallable($now ?? static fn (): int => \function_exists('time') ? \time() : 0);
        $this->alertPolicy = $alertPolicy ?? new KnownVulnerabilityAlertPolicy();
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

        if ($command === 'test') {
            $this->redirect($this->alertPolicy->sendTestEmail());

            return;
        }

        if ($command === 'save') {
            $this->handleAlertSave($post);

            return;
        }

        $alertResult = null;
        try {
            $status = ($this->check)(function () use (&$alertResult): void {
                $alertResult = $this->alertPolicy->evaluate($this->report->lastSnapshot());
            });
        } catch (Throwable) {
            $this->redirect('check_failed');

            return;
        }

        if ($alertResult === 'write_failed') {
            if ($this->alertPolicy->lastReadFailure() !== null) {
                $this->redirect('alert_read_failed');

                return;
            }
            $sent = $this->alertPolicy->lastDeliverySent();
            if ($sent === true) {
                $this->redirect('alert_write_failed');

                return;
            }
            if ($sent === false) {
                $this->redirect('alert_not_saved');

                return;
            }
            $this->redirect('alert_bookkeeping_unknown');

            return;
        }

        $this->redirect(match ($status) {
            KnownVulnerabilityReport::RUN_CHECKED => 'checked',
            KnownVulnerabilityReport::RUN_PARTIAL => 'partial',
            KnownVulnerabilityReport::RUN_UNAVAILABLE => 'unavailable',
            KnownVulnerabilityReport::RUN_BUSY => 'busy',
            KnownVulnerabilityReport::RUN_NOT_RECORDED => 'check_failed',
            default => 'check_failed',
        });
    }

    /** @param array<string, mixed> $post */
    private function handleAlertSave(array $post): void
    {
        $enabledValue = $post['enabled'] ?? null;
        $recipients = $post['recipients'] ?? null;
        if (($enabledValue !== null && $enabledValue !== '1') || ! is_string($recipients)) {
            $this->redirect('invalid_request');

            return;
        }

        $result = $this->alertPolicy->setConfiguration($enabledValue === '1', $recipients);
        $notice = $result;
        if ($enabledValue === '1' && in_array($result, ['enabled', 'unchanged'], true)) {
            if (! $this->ensureScheduled()) {
                $notice = $result === 'unchanged' ? 'unchanged_not_scheduled' : 'enabled_not_scheduled';
            }
        } elseif (in_array($result, ['disabled', 'unchanged'], true)) {
            $this->clearSchedule();
        }

        $this->redirect($notice);
    }

    private function ensureScheduled(): bool
    {
        try {
            if ($this->scheduledNext() !== false) {
                return true;
            }
            $timestamp = (int) ($this->now)();
            if ($timestamp < 1) {
                $timestamp = 1;
            }
            $scheduled = ($this->cronSchedule)($timestamp, 'daily', KnownVulnerabilityAlertPolicy::CRON_HOOK);
            if ($scheduled === false || $scheduled === null) {
                return false;
            }
            if (self::isWpError($scheduled)) {
                return false;
            }

            return $this->scheduledNext() !== false;
        } catch (Throwable) {
            // The schedule is best effort; the enabled setting remains stored.
            return false;
        }
    }

    private static function isWpError(mixed $value): bool
    {
        if (\function_exists('is_wp_error')) {
            return \is_wp_error($value);
        }

        return is_object($value) && method_exists($value, 'get_error_message');
    }

    private function scheduledNext(): int|false
    {
        try {
            $next = ($this->cronNext)(KnownVulnerabilityAlertPolicy::CRON_HOOK);
        } catch (Throwable) {
            return false;
        }
        if (is_int($next)) {
            return $next > 0 ? $next : false;
        }
        if (is_numeric($next) && (int) $next > 0) {
            return (int) $next;
        }

        return false;
    }

    /**
     * The late rule as one pure decision: alerts on, next event time (or
     * false), last check time (or null) and now. With alerts on and no event,
     * it is not scheduled. Otherwise the last expected start is the event time
     * when due, or one day earlier when the event is in the future because
     * WordPress schedules the next event before running the current one. It
     * warns only when that expected start is more than one hour ago and there
     * is no check, or the last check is older than both 36 hours and that
     * expected start: a due event did not start, a future event did not finish.
     */
    public static function scheduleState(bool $enabled, int|false $nextEvent, ?int $lastCheck, int $now): string
    {
        if (! $enabled) {
            return self::SCHEDULE_FINE;
        }
        if ($nextEvent === false || $nextEvent < 1) {
            return self::SCHEDULE_NOT_SCHEDULED;
        }
        $expectedStart = $nextEvent <= $now ? $nextEvent : $nextEvent - 86400;
        if (($now - $expectedStart) <= self::LATE_AFTER) {
            return self::SCHEDULE_FINE;
        }
        $noCheck = $lastCheck === null
            || $lastCheck < 1
            || $lastCheck > $now + KnownVulnerabilityReport::CLOCK_SKEW_SECONDS;
        $checkOlderThanBoth = ! $noCheck
            && ($now - $lastCheck) > self::OVERDUE_AFTER
            && $lastCheck < $expectedStart;
        if (! $noCheck && ! $checkOlderThanBoth) {
            return self::SCHEDULE_FINE;
        }

        return $nextEvent <= $now ? self::SCHEDULE_NOT_STARTED : self::SCHEDULE_NOT_FINISHED;
    }

    /** The expected start encoded by the late rule for a next event time. */
    public static function expectedStart(int $nextEvent, int $now): int
    {
        return $nextEvent <= $now ? $nextEvent : $nextEvent - 86400;
    }

    private function clearSchedule(): void
    {
        try {
            ($this->cronClear)(KnownVulnerabilityAlertPolicy::CRON_HOOK);
        } catch (Throwable) {
        }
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
        $this->renderAlertSection($snapshot);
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

        $checkedAt = (int) $snapshot['checked_at'];
        try {
            $now = (int) ($this->now)();
        } catch (Throwable) {
            $now = 0;
        }
        if ($now >= 1 && $checkedAt > $now + KnownVulnerabilityReport::CLOCK_SKEW_SECONDS) {
            echo '<div class="notice notice-warning inline bastion-notice"><p>' . \esc_html(\sprintf(
                \__('The stored known-vulnerability check is dated in the future (%s), so this snapshot is not shown as current. Check the site clock and run Check known vulnerabilities again.', 'cerrojo-security-toolkit'),
                (string) ($this->formatDate)($checkedAt),
            )) . '</p></div>';
            echo '</div>';

            return;
        }
        echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(
            \__('Last check: %s.', 'cerrojo-security-toolkit'),
            (string) ($this->formatDate)($checkedAt),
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
            KnownVulnerabilityReport::REASON_TRUNCATED => \__('Response exceeded the size limit', 'cerrojo-security-toolkit'),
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

    /** @param array<string, mixed>|null $snapshot */
    private function renderAlertSection(?array $snapshot): void
    {
        $state = $this->alertPolicy->state();
        echo '<div class="bastion-card bastion-form-card bastion-known-vulnerability-alerts" id="bastion-known-vulnerability-alerts">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-email-alt"></span></span><h3>' . \esc_html__('Daily check and alerts', 'cerrojo-security-toolkit') . '</h3><span class="bastion-pill bastion-pill--' . ($state['enabled'] ? 'good' : 'neutral') . '">' . ($state['enabled'] ? \esc_html__('Enabled', 'cerrojo-security-toolkit') : \esc_html__('Disabled', 'cerrojo-security-toolkit')) . '</span></div>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('While enabled, a daily WP-Cron event runs the same bounded check as the manual command and sends at most one plain-text summary for findings that apply and were not alerted before. Enabling stores the setting and schedule only: it makes no request.', 'cerrojo-security-toolkit') . '</p>';

        $deliveryFailure = $this->alertPolicy->lastDeliveryFailure();
        if ($state['enabled'] && $deliveryFailure !== null) {
            echo '<div class="notice notice-error bastion-notice"><p>' . \esc_html(\sprintf(
                \__('The last known-vulnerability alert could not be sent to any enabled channel on %s. Nothing was recorded as alerted, so the next check will try again. Review the saved recipients and webhook channels, and verify the site\'s mail transport.', 'cerrojo-security-toolkit'),
                (string) ($this->formatDate)((int) $deliveryFailure['at']),
            )) . '</p></div>';
        }
        $readFailure = $this->alertPolicy->lastReadFailure();
        if ($readFailure !== null) {
            echo '<div class="notice notice-error bastion-notice"><p>' . \esc_html(\sprintf(
                \__('A check run on %s could not read the saved alert settings, so no alert was sent. Nothing was changed; the next check will try again. If this repeats, check database read access for the options table.', 'cerrojo-security-toolkit'),
                (string) ($this->formatDate)((int) $readFailure['at']),
            )) . '</p></div>';
        }
        $interrupted = $this->alertPolicy->lastInterruptedSend();
        $lockLive = $this->report->hasLiveLock();
        if ($interrupted !== null) {
            if (! $lockLive) {
                echo '<div class="notice notice-error bastion-notice"><p>' . \esc_html(\sprintf(
                    \__('The known-vulnerability check on %s was interrupted while sending an alert. Whether the alert was sent is unknown, so the next check may repeat it. Run Check known vulnerabilities again to confirm the result.', 'cerrojo-security-toolkit'),
                    (string) ($this->formatDate)((int) $interrupted['at']),
                )) . '</p></div>';
            }
        } else {
            $writeFailure = $this->alertPolicy->lastWriteFailure();
            if ($writeFailure !== null) {
                if ($writeFailure['sent'] === true) {
                    $writeMessage = \__('The last alert was sent on %s, but WordPress could not save the alerted findings. The finding stays unrecorded, so the next check will try to alert again and may repeat the same findings. If this repeats, check that WordPress can write to the options table.', 'cerrojo-security-toolkit');
                } elseif ($writeFailure['sent'] === false) {
                    $writeMessage = \__('The check ran on %s, but WordPress could not save the alert bookkeeping and no alert was sent. The next check will try again. If this repeats, check that WordPress can write to the options table.', 'cerrojo-security-toolkit');
                } else {
                    $writeMessage = \__('A check run on %s could not save the alert bookkeeping, and whether an alert was sent could not be determined. The next check will try again; review the site\'s mail logs or recipients before then.', 'cerrojo-security-toolkit');
                }
                echo '<div class="notice notice-error bastion-notice"><p>' . \esc_html(\sprintf(
                    $writeMessage,
                    (string) ($this->formatDate)((int) $writeFailure['at']),
                )) . '</p></div>';
            }
        }
        if ($state['enabled']) {
            $this->renderScheduleAndLatencyWarnings($snapshot);
        }

        echo '<form class="bastion-form-row" method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr(self::TARGET) . '">';
        echo '<input type="hidden" name="command" value="' . \esc_attr('save') . '">';
        echo ($this->nonceField)(self::nonceAction('save'));
        echo '<fieldset><legend class="screen-reader-text">' . \esc_html__('Daily check and alert settings', 'cerrojo-security-toolkit') . '</legend>';
        echo '<label class="bastion-checkbox"><input type="checkbox" name="enabled" value="1"' . ($state['enabled'] ? ' checked' : '') . '> ' . \esc_html__('Check daily and alert', 'cerrojo-security-toolkit') . '</label>';
        echo '<p><label for="bastion-known-vulnerability-alert-recipients"><strong>' . \esc_html__('Recipients', 'cerrojo-security-toolkit') . '</strong></label></p>';
        echo '<textarea id="bastion-known-vulnerability-alert-recipients" name="recipients" rows="5" class="large-text">' . \esc_textarea(implode("\n", $state['recipients'])) . '</textarea>';
        echo '<p class="description">' . \esc_html__('Enter email addresses separated by commas or new lines. Every address must be valid. Enabling requires at least one recipient. Disabling preserves the recipients and clears the scheduled daily check. Re-enabling clears the alerted set so the first run sends one fresh summary with everything currently applicable.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p>' . \esc_html(\sprintf(\__('Tracked alerted findings: %d of %d.', 'cerrojo-security-toolkit'), $state['alerted'], KnownVulnerabilityAlertPolicy::MAX_ALERTED)) . '</p>';
        if ($state['overflow'] > 0) {
            echo '<p>' . \esc_html(\sprintf(\__('Applicable findings beyond the alert tracking bound are not tracked or alerted: %d.', 'cerrojo-security-toolkit'), $state['overflow'])) . '</p>';
        }
        echo '<div class="bastion-form-actions">';
        \submit_button(\esc_html__('Save daily check and alert settings', 'cerrojo-security-toolkit'));
        echo '</div></fieldset></form>';
        echo '<div class="bastion-form-row">';
        echo '<form method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr(self::TARGET) . '">';
        echo '<input type="hidden" name="command" value="' . \esc_attr('test') . '">';
        echo ($this->nonceField)(self::nonceAction('test'));
        echo '<div class="bastion-form-actions">';
        \submit_button(\esc_html__('Send test email', 'cerrojo-security-toolkit'), 'secondary');
        echo '</div></form>';
        echo '<p class="description">' . \esc_html__('Sends one test email to the saved recipients. It does not change the stored alert record and acceptance by the mail transport is not proof of delivery.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';
        echo '<p class="description">' . \esc_html(\sprintf(
            \__('The daily check runs through WP-Cron, which only runs when the site receives traffic unless a real cron is configured. When the event is scheduled, a real cron can run the hook %1$s directly. Disabling, deactivating or deleting the plugin clears the schedule. While the setting is off, a stale event makes no request, and neither page views nor the Site Health test query WPVulnerability.', 'cerrojo-security-toolkit'),
            KnownVulnerabilityAlertPolicy::CRON_HOOK,
        )) . '</p>';
        echo '<p class="description">' . \esc_html(\sprintf(
            \__('Alerts use the saved recipients and the existing opt-in webhook channels only for a finding not alerted before: component plus uuid for plugins and themes, all source ids for core (already alerted when any of them was recorded), and name plus description when an entry has no ids. A finding leaves the set only when its component is answered and it no longer applies, or the component is no longer installed; not tracked and unverified keep it. The first run after enabling, including after a previous disable, sends one fresh summary with everything currently applicable; a delivery failure on every enabled channel is retried on the next run. Messages are plain text, bounded, neutralize mentions and links, and state how many findings were omitted. At most %d alerted identities are tracked; when capacity is short the most severe findings are recorded first, and growing overflow is counted in the message and below. While a component has omitted findings above 0, its recorded identities missing from the stored list are kept; growth is compared with the count from the last answered run, so timeouts do not reset it.', 'cerrojo-security-toolkit'),
            KnownVulnerabilityAlertPolicy::MAX_ALERTED,
        )) . '</p>';
        echo '</div>';
    }

    /** @param array<string, mixed>|null $snapshot */
    private function renderScheduleAndLatencyWarnings(?array $snapshot): void
    {
        $next = $this->scheduledNext();
        try {
            $now = (int) ($this->now)();
        } catch (Throwable) {
            $now = 0;
        }
        $lastCheck = null;
        if (is_array($snapshot) && is_int($snapshot['checked_at'] ?? null) && $snapshot['checked_at'] >= 1) {
            $lastCheck = $snapshot['checked_at'];
        }
        $state = self::scheduleState(true, $next, $lastCheck, $now);
        if ($state === self::SCHEDULE_NOT_SCHEDULED) {
            echo '<div class="notice notice-warning inline bastion-notice"><p>' . \esc_html(\sprintf(
                \__('The daily known-vulnerability check is enabled, but no daily WP-Cron event is scheduled. Save these settings again to retry scheduling; check that scheduled events are allowed on this site, or call the hook %s directly from a real cron.', 'cerrojo-security-toolkit'),
                KnownVulnerabilityAlertPolicy::CRON_HOOK,
            )) . '</p></div>';

            return;
        }
        if ($state === self::SCHEDULE_NOT_STARTED && $next !== false) {
            $expected = self::expectedStart($next, $now);
            echo '<div class="notice notice-warning inline bastion-notice"><p>' . \esc_html(\sprintf(
                \__('The daily known-vulnerability check is enabled, but an expected daily run did not start: its event was due on %1$s, more than one hour ago. Run Check known vulnerabilities now, check that WP-Cron runs on site traffic or from a real cron, or run the scheduled hook %2$s, for example with "wp cron event run %2$s".', 'cerrojo-security-toolkit'),
                (string) ($this->formatDate)($expected),
                KnownVulnerabilityAlertPolicy::CRON_HOOK,
            )) . '</p></div>';

            return;
        }
        if ($state === self::SCHEDULE_NOT_FINISHED && $next !== false) {
            if ($this->report->hasLiveLock()) {
                return;
            }
            $expected = self::expectedStart($next, $now);
            echo '<div class="notice notice-warning inline bastion-notice"><p>' . \esc_html(\sprintf(
                \__('The daily known-vulnerability check is enabled, but an expected daily run started but did not finish: it was expected to start on %1$s, more than one hour ago. Check PHP time and memory limits and the PHP error log, run a manual check now, or run the scheduled hook %2$s with a real cron, for example with "wp cron event run %2$s".', 'cerrojo-security-toolkit'),
                (string) ($this->formatDate)($expected),
                KnownVulnerabilityAlertPolicy::CRON_HOOK,
            )) . '</p></div>';
        }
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
        echo '<li>' . \esc_html__('Each component lists at most 20 applicable entries and up to 10 HTTPS source links per entry, ordered by CVSS 3 score with the highest first and unscored last, with a deterministic tie-breaker; the total applicable entry count is still shown, and malformed entries are skipped and counted. Alert evaluation uses every applicable finding stored compactly up to 250 findings per component and 1000 overall; when capacity is short the most severe findings are kept first and unrecorded findings are counted.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Each request is capped at 2 MiB; an answer cut by that cap is reported as unverified, never parsed as complete.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Only https:// source links are shown, API strings are escaped and truncated (names at 200 characters). API-derived alert text is neutralized per character without deleting it: < before a non-space character becomes a look-alike unless it is <= or before a digit, every @ is followed by a zero-width space, :// is written as [:]//, and ]( is broken, while the plugin own panel link stays intact.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Single-file plugins without a directory are not queried and are reported as not tracked.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A component without an installed version is reported as unverified without querying it. A component whose answer has only malformed entries is reported as unverified, never as no known vulnerabilities.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Results are one stored snapshot in a single non-autoloaded option; the opt-in daily check keeps its recipients and bounded alerted set in a second non-autoloaded option, a failed alert write marker in a third, and a lock option prevents overlapping runs, all removed on uninstall. Results are not refreshed until the next check. Nothing is installed, updated, deleted or changed.', 'cerrojo-security-toolkit') . '</li>';
        echo '</ul>';
        echo '<p class="description"><a href="' . \esc_url(KnownVulnerabilityReport::SOURCE_INFO_URL) . '" rel="noopener noreferrer" target="_blank">' . \esc_html__('About WPVulnerability', 'cerrojo-security-toolkit') . '</a> · <a href="' . \esc_url(KnownVulnerabilityReport::SOURCE_LEGAL_URL) . '" rel="noopener noreferrer" target="_blank">' . \esc_html__('WPVulnerability operator legal page', 'cerrojo-security-toolkit') . '</a></p>';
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
            'busy' => \__('Another known-vulnerability check is already running, so this check did not run and made no change. Wait for the running check to finish and try again; if the daily check is enabled, its next scheduled run continues on its normal schedule.', 'cerrojo-security-toolkit'),
            'enabled' => \__('The daily known-vulnerability check was enabled and scheduled. Re-enabling clears the alerted set, so the first run sends one fresh summary with everything currently applicable.', 'cerrojo-security-toolkit'),
            'enabled_not_scheduled' => \sprintf(\__('The daily known-vulnerability check was enabled, but WordPress did not confirm the daily WP-Cron schedule. The setting is saved; save these settings again to retry scheduling, check that scheduled events are allowed on this site, or call the hook %1$s directly from a real cron.', 'cerrojo-security-toolkit'), KnownVulnerabilityAlertPolicy::CRON_HOOK),
            'unchanged_not_scheduled' => \sprintf(\__('The daily known-vulnerability check settings were already in the requested state, but WordPress did not confirm the daily WP-Cron schedule. The setting is saved; save these settings again to retry scheduling, check that scheduled events are allowed on this site, or call the hook %1$s directly from a real cron.', 'cerrojo-security-toolkit'), KnownVulnerabilityAlertPolicy::CRON_HOOK),
            'disabled' => \__('The daily known-vulnerability check was disabled. Configured recipients were preserved and the scheduled daily check was cleared.', 'cerrojo-security-toolkit'),
            'unchanged' => \__('The daily known-vulnerability check settings were already in the requested state.', 'cerrojo-security-toolkit'),
            'invalid_recipients' => \__('Every recipient must be a valid email address. No change was made.', 'cerrojo-security-toolkit'),
            'recipients_required' => \__('Add at least one valid recipient before enabling the daily known-vulnerability check.', 'cerrojo-security-toolkit'),
            'write_failed' => \__('WordPress could not save the daily known-vulnerability check settings. The prior state may remain. Save again to retry; if this repeats, check that WordPress can write to the options table.', 'cerrojo-security-toolkit'),
            'alert_write_failed' => \__('The alert was sent, but WordPress could not save the alerted findings. The finding stays unrecorded, so the next check will try to alert again and may repeat the same findings; if this repeats, check that WordPress can write to the options table.', 'cerrojo-security-toolkit'),
            'alert_not_saved' => \__('The check ran, but WordPress could not save the alert bookkeeping and no alert was sent. The next check will try again. If this repeats, check that WordPress can write to the options table.', 'cerrojo-security-toolkit'),
            'alert_read_failed' => \__('The check ran, but WordPress could not read the saved alert settings, so no alert was sent. Nothing was changed; the next check will try again. If this repeats, check database read access for the options table.', 'cerrojo-security-toolkit'),
            'alert_bookkeeping_unknown' => \__('The check ran, but WordPress could not save the alert bookkeeping, and whether an alert was sent could not be determined. Review the site\'s mail logs or recipients before the next check, which will try again.', 'cerrojo-security-toolkit'),
            'accepted' => \__('Test email: the mail transport accepted the message. Acceptance is not proof that the message reached its destination.', 'cerrojo-security-toolkit'),
            'not_accepted' => \__('Test email: the mail transport did not accept the message. Check the site\'s mail configuration.', 'cerrojo-security-toolkit'),
            'error' => \__('Test email: the mail transport raised an error while sending the message.', 'cerrojo-security-toolkit'),
            'no_recipients' => \__('No recipient is saved, so no test email was sent. Add and save at least one valid recipient first.', 'cerrojo-security-toolkit'),
            default => null,
        };

        if ($message === null) {
            return;
        }

        $severity = match ($notice) {
            'checked', 'enabled', 'disabled', 'accepted' => 'success',
            'unchanged' => 'info',
            'partial', 'unavailable', 'busy', 'enabled_not_scheduled', 'unchanged_not_scheduled', 'invalid_recipients', 'recipients_required', 'not_accepted', 'no_recipients' => 'warning',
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
