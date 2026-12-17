<?php

declare(strict_types=1);

namespace BastionSecurityWP\Admin;

use BastionSecurityWP\FileIntegrityBaseline;
use BastionSecurityWP\FileIntegrityScanner;
use BastionSecurityWP\Security\FileIntegrityAlertPolicy;
use Closure;

/**
 * Admin panel section of the file change tripwire on the integrity tab.
 *
 * Rendering is read-only: it reads only `state()` and `lastResult()`, never
 * scans, and never writes or deletes an option. The six commands (save,
 * check, baseline, acknowledge, forget, test) are capability gated and verified
 * against a command-bound nonce before any mutation, then follow the
 * admin-post and redirect shape of the other mutating panels.
 *
 * This is a tripwire, not an integrity guarantee: the copy never claims the
 * site is secure, that nothing else changed, that a change is safe or proof
 * of a compromise, or that mail reached its destination when the stored
 * status says the delivery failed.
 */
final class FileIntegrityAdmin
{
    public const POST_ACTION = 'bastion_security_wp_file_integrity_tools';
    public const TARGET = 'file_integrity';
    public const CRON_HOOK = 'bastion_security_wp_file_integrity_check';
    public const NOTICE_QUERY = 'bastion_file_integrity_notice';
    public const OVERDUE_AFTER = 129600;
    private const CAPABILITY = 'manage_options';

    /** @var list<string> */
    private const COMMANDS = ['save', 'check', 'baseline', 'acknowledge', 'forget', 'test'];

    private Closure $scan;
    private Closure $currentUserCan;
    private Closure $verifyNonce;
    private Closure $nonceField;
    private Closure $adminUrl;
    private Closure $safeRedirect;
    private Closure $terminate;
    private Closure $cronClear;
    private Closure $requestMethod;
    private Closure $formatDate;
    private Closure $now;

    public function __construct(
        private readonly FileIntegrityAlertPolicy $policy,
        private readonly FileIntegrityBaseline $baseline,
        ?callable $scan = null,
        ?callable $currentUserCan = null,
        ?callable $verifyNonce = null,
        ?callable $nonceField = null,
        ?callable $adminUrl = null,
        ?callable $requestMethod = null,
        ?callable $safeRedirect = null,
        ?callable $terminate = null,
        ?callable $cronClear = null,
        ?callable $formatDate = null,
        ?callable $now = null,
    ) {
        $this->scan = Closure::fromCallable($scan ?? fn (?string $cursor = null, ?array $surfaces = null): array => (new FileIntegrityScanner())->scan($cursor, $surfaces ?? $this->policy->surfaces()));
        $this->currentUserCan = Closure::fromCallable($currentUserCan ?? static fn (string $capability): bool => \current_user_can($capability));
        $this->verifyNonce = Closure::fromCallable($verifyNonce ?? static fn (string $nonce, string $action): bool => (bool) \wp_verify_nonce($nonce, $action));
        $this->nonceField = Closure::fromCallable($nonceField ?? static fn (string $action): string => (string) \wp_nonce_field($action, '_wpnonce', true, false));
        $this->adminUrl = Closure::fromCallable($adminUrl ?? static fn (string $path): string => \admin_url($path));
        $this->requestMethod = Closure::fromCallable($requestMethod ?? static fn (): string => is_string($_SERVER['REQUEST_METHOD'] ?? null)
            ? \sanitize_text_field(\wp_unslash($_SERVER['REQUEST_METHOD']))
            : '');
        $this->safeRedirect = Closure::fromCallable($safeRedirect ?? static fn (string $url): bool => \wp_safe_redirect($url));
        $this->terminate = Closure::fromCallable($terminate ?? static function (): never { exit; });
        $this->cronClear = Closure::fromCallable($cronClear ?? static fn (string $hook): mixed => \function_exists('wp_clear_scheduled_hook') ? \wp_clear_scheduled_hook($hook) : false);
        $this->formatDate = Closure::fromCallable($formatDate ?? static fn (int $timestamp): string => (string) \wp_date('Y-m-d H:i', $timestamp));
        $this->now = Closure::fromCallable($now ?? static fn (): int => \time());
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
            $this->redirect($this->policy->sendTestEmail());

            return;
        }

        if ($command === 'save') {
            $this->handleSave($post);

            return;
        }

        if ($command === 'check') {
            $this->policy->check();
            $this->redirect('check_recorded');

            return;
        }

        if ($command === 'baseline') {
            $this->handleBaseline();

            return;
        }

        if ($command === 'acknowledge') {
            $this->redirect($this->policy->acknowledge($this->listedFindings()));

            return;
        }

        $this->redirect($this->policy->clearAcknowledgements());
    }

    public function handleRequest(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- handle() verifies capability, target, command, and the operation-bound nonce before mutation.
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

        $state = $this->policy->state();
        $result = $this->policy->lastResult();
        $surfaces = $this->policy->surfaces();

        echo '<section id="bastion-file-integrity" class="bastion-tools bastion-file-integrity">';
        echo '<div class="bastion-card bastion-card--tool">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-media-code"></span></span><h2>' . \esc_html__('File change tripwire', 'cerrojo-security-toolkit') . '</h2><span class="bastion-pill bastion-pill--' . ($state['enabled'] ? 'good' : 'neutral') . '">' . ($state['enabled'] ? \esc_html__('Enabled', 'cerrojo-security-toolkit') : \esc_html__('Disabled', 'cerrojo-security-toolkit')) . '</span></div>';
        $this->renderNotice($notice);
        echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(\__('Cerrojo scans the watched code files under %1$s, keeps that list as a baseline, and reports files that are added, changed or removed since the baseline. One alert is attempted per change until the change is acknowledged. Cerrojo never writes, moves, deletes or repairs a watched file, and it never uploads content.', 'cerrojo-security-toolkit'), \implode(', ', $surfaces))) . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('This is a tripwire, not an integrity guarantee: a change is not proof of a compromise, and a comparison that reports nothing is not proof that the site is clean. Uploads is watched only when its surface is checked, and then only for files with a watched executable extension: non-executable uploads files are not watched. WordPress core files are not watched by this tripwire, and a bounded scan can leave coverage incomplete.', 'cerrojo-security-toolkit') . '</p>';
        $this->renderStatus($state);
        echo '</div>';
        $this->renderLastCycle($result);
        $this->renderScheduleWarning($state['enabled'], $result);
        $this->renderForms($state, $surfaces);
        echo '</section>';
    }

    /** @param array<string, mixed> $post */
    private function handleSave(array $post): void
    {
        $enabledValue = $post['enabled'] ?? null;
        $recipients = $post['recipients'] ?? null;
        if (($enabledValue !== null && $enabledValue !== '1') || ! is_string($recipients)) {
            $this->redirect('invalid_request');

            return;
        }

        // The watched surfaces are validated before anything is written, so a
        // save that would enable alerting without a surface (an absent checkbox
        // group included) is refused wholesale, exactly like a save without a
        // usable recipient. Disabling is never blocked by the selection: a save
        // that clears the enable checkbox and every surface still turns alerting
        // off, keeping the stored selection it cannot replace.
        $surfaces = FileIntegrityScanner::normalizeSurfaces($post['surfaces'] ?? null);
        if ($surfaces === null && $enabledValue === '1') {
            $this->redirect('surfaces_required');

            return;
        }

        $result = $this->policy->setConfiguration($enabledValue === '1', $recipients);
        if ($result === 'disabled') {
            // The scheduled daily check exists only while alerting is enabled.
            ($this->cronClear)(self::CRON_HOOK);
        }

        if ($surfaces !== null && in_array($result, ['enabled', 'disabled', 'unchanged'], true)) {
            // The configuration was accepted; store the selection alongside it.
            // When the selection did not change, the configuration's own status
            // stays the record of this save.
            $surfacesResult = $this->policy->setSurfaces($post['surfaces'] ?? null);
            $result = $surfacesResult === 'unchanged' ? $result : $surfacesResult;
        }

        $this->redirect($result);
    }

    private function handleBaseline(): void
    {
        // The rotation cursor belongs to the stored manifest: the fresh capture
        // continues where the last cycle stopped instead of re-hashing from the
        // start. Without a usable baseline the pass starts from the first key.
        // The scan and the capture are scoped to the stored selection, so the
        // deselected surfaces' manifest entries stay frozen.
        $surfaces = $this->policy->surfaces();
        $previous = $this->baseline->read();
        try {
            $scan = ($this->scan)(is_array($previous) && is_string($previous['cursor'] ?? null) ? $previous['cursor'] : null, $surfaces);
        } catch (\Throwable) {
            $scan = null;
        }

        $files = is_array($scan) ? ($scan['files'] ?? null) : null;
        $paths = (is_array($scan) && is_array($scan['paths'] ?? null)) ? $scan['paths'] : null;
        if (! is_array($files) || $paths === null) {
            $this->redirect('scan_unavailable');

            return;
        }

        $cursor = is_array($scan) && is_string($scan['next_cursor'] ?? null) ? $scan['next_cursor'] : null;
        $this->redirect($this->baseline->capture($files, $paths, $cursor, null, $surfaces) ? 'baseline_captured' : 'baseline_failed');
    }

    /** @return array<string, string> */
    private function listedFindings(): array
    {
        $result = $this->policy->lastResult();
        if ($result === null) {
            return [];
        }

        $findings = $result['findings'];
        if (! is_array($findings)) {
            return [];
        }

        $map = [];
        foreach ($findings as $finding) {
            if (is_array($finding) && is_string($finding['path'] ?? null) && is_string($finding['hash'] ?? null)) {
                $map[$finding['path']] = $finding['hash'];
            }
        }

        return $map;
    }

    /** @param array{enabled: bool, recipients: list<string>, known: int} $state */
    private function renderStatus(array $state): void
    {
        if ($state['recipients'] === []) {
            echo '<p>' . \esc_html__('No recipient is configured. Enabling requires at least one valid recipient; a cycle without a recipient cannot send any alert.', 'cerrojo-security-toolkit') . '</p>';

            return;
        }

        echo '<p>' . \esc_html__('Recipients:', 'cerrojo-security-toolkit') . ' ' . \esc_html(implode(', ', $state['recipients'])) . '</p>';
        echo '<p>' . \esc_html(\sprintf(\__('%d change(s) are currently marked known.', 'cerrojo-security-toolkit'), $state['known'])) . '</p>';
    }

    /** @param array<string, mixed>|null $result */
    private function renderLastCycle(?array $result): void
    {
        echo '<div class="bastion-card bastion-card--cycle">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-update"></span></span><h3>' . \esc_html__('Last check cycle', 'cerrojo-security-toolkit') . '</h3></div>';

        // The age of the stored baseline is not a property of the last cycle: it
        // is the only visible trace of a manifest that was deleted and re-seeded
        // before any cycle ran, so it is stated even when there is no result yet.
        $this->renderBaselineAge();

        if ($result === null) {
            echo '<div class="bastion-empty"><span class="dashicons dashicons-clock" aria-hidden="true"></span><p>' . \esc_html__('No check cycle has run yet, so there is no comparison to show. That does not mean the site is clean.', 'cerrojo-security-toolkit') . '</p></div>';
            echo '</div>';

            return;
        }

        $at = $result['checked_at'];
        $status = is_string($result['status'] ?? null) ? $result['status'] : '';
        echo '<p><strong>' . \esc_html__('Status:', 'cerrojo-security-toolkit') . '</strong> <span class="bastion-pill bastion-pill--code bastion-pill--' . \esc_attr($this->statusTone($status)) . '">' . \esc_html((string) $result['status']) . '</span>' . (is_int($at) && $at > 0 ? ' — ' . \esc_html(\__('recorded', 'cerrojo-security-toolkit')) . ' ' . \esc_html(($this->formatDate)($at)) : '') . '</p>';
        echo '<div class="bastion-stats">';
        $this->renderStatTile(\esc_html__('Added', 'cerrojo-security-toolkit'), (int) $result['added'], 'warn');
        $this->renderStatTile(\esc_html__('Changed', 'cerrojo-security-toolkit'), (int) $result['changed'], 'warn');
        $this->renderStatTile(\esc_html__('Removed', 'cerrojo-security-toolkit'), (int) $result['removed'], 'critical');
        $this->renderStatTile(\esc_html__('Alerted about', 'cerrojo-security-toolkit'), (int) $result['notified'], 'info');
        $this->renderStatTile(\esc_html__('Suppressed', 'cerrojo-security-toolkit'), (int) $result['suppressed'], 'neutral');
        echo '</div>';
        $this->renderCycleStatus($result);
        $this->renderCoverage($result);
        $this->renderPassProgress($result);
        $this->renderFindings($result);
        echo '</div>';
    }

    private function renderStatTile(string $label, int $value, string $tone): void
    {
        echo '<div class="bastion-stat bastion-stat--' . \esc_attr($tone) . ($value === 0 ? ' bastion-stat--zero' : '') . '"><span>' . \esc_html($label) . '</span><strong>' . \esc_html((string) $value) . '</strong></div>';
    }

    /**
     * Tone of a stored cycle status for the status pill and its callout: a
     * completed comparison is good, a refused or failed cycle is a warning or
     * a critical refusal, and the remaining states are informational.
     */
    private function statusTone(string $status): string
    {
        return match ($status) {
            'checked' => 'good',
            'baseline_created' => 'info',
            'baseline_unsigned', 'mail_failed', 'no_recipients' => 'warn',
            'baseline_tampered', 'baseline_unavailable', 'scan_unavailable' => 'critical',
            default => 'neutral',
        };
    }

    /**
     * State the scheduling honesty limit where the last cycle is shown: the
     * daily check is scheduled through WP-Cron, which only runs on site
     * traffic unless a real cron is configured. The warning names the hook and
     * the two ways to run a cycle now; it never claims the site is unprotected.
     * A disabled tripwire has no schedule to describe, and a stored result with
     * no usable timestamp has no age to state.
     *
     * @param array<string, mixed>|null $result
     */
    private function renderScheduleWarning(bool $enabled, ?array $result): void
    {
        if (! $enabled) {
            return;
        }

        if ($result === null) {
            echo '<div class="notice notice-warning inline bastion-notice bastion-callout bastion-callout--warn"><p>' . \esc_html(\sprintf(
                \__('No check cycle has been recorded yet. The daily schedule depends on WP-Cron, which only runs when the site receives traffic unless a real cron is configured. A real cron can run the hook %1$s, the command "wp cron event run %1$s" runs it on demand, and the "%2$s" button runs a cycle immediately.', 'cerrojo-security-toolkit'),
                self::CRON_HOOK,
                \__('Run a check now', 'cerrojo-security-toolkit'),
            )) . '</p></div>';

            return;
        }

        $at = $result['checked_at'];
        if (! is_int($at) || $at < 1) {
            return;
        }

        $age = ($this->now)() - $at;
        // "Older than 36 hours": a cycle recorded exactly 36 hours ago is not
        // overdue yet.
        if ($age <= self::OVERDUE_AFTER) {
            return;
        }

        echo '<div class="notice notice-warning inline bastion-notice bastion-callout bastion-callout--warn"><p>' . \esc_html(\sprintf(
            \__('The last recorded check cycle happened %1$d hour(s) ago, recorded on %2$s. The daily schedule depends on WP-Cron, which only runs when the site receives traffic unless a real cron is configured. A real cron can run the hook %3$s, the command "wp cron event run %3$s" runs it on demand, and the "%4$s" button runs a cycle immediately.', 'cerrojo-security-toolkit'),
            intdiv($age, 3600),
            ($this->formatDate)($at),
            self::CRON_HOOK,
            \__('Run a check now', 'cerrojo-security-toolkit'),
        )) . '</p></div>';
    }

    /**
     * State when the stored baseline was captured.
     *
     * This is the only visible consequence of a deleted manifest: nothing can
     * distinguish a deletion from a first install, so the age of the baseline is
     * what a human can read — a baseline captured minutes ago on a site that has
     * run for months is the signal, and the panel would otherwise state it
     * nowhere.
     */
    private function renderBaselineAge(): void
    {
        try {
            $manifest = $this->baseline->read();
        } catch (\Throwable) {
            return;
        }

        if (! is_array($manifest) || $manifest['trust'] !== 'signed') {
            return;
        }

        $capturedAt = $manifest['captured_at'];
        if (! is_int($capturedAt) || $capturedAt < 1) {
            return;
        }

        echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(
            \__('Baseline captured on %s, holding %d watched path(s).', 'cerrojo-security-toolkit'),
            ($this->formatDate)($capturedAt),
            count($manifest['files']),
        )) . '</p>';
    }

    /** @param array<string, mixed> $result */
    private function renderCycleStatus(array $result): void
    {
        $status = $result['status'];
        $notified = is_int($result['notified']) ? $result['notified'] : 0;
        $pending = is_array($result['pending'] ?? null) ? count($result['pending']) : 0;
        $message = match ($status) {
            'checked' => $notified > 0
                ? \__('The mail transport accepted one alert for the changes reported here. Acceptance is not proof that the message reached its destination.', 'cerrojo-security-toolkit')
                : \__('The cycle ran and compared the watched files with the stored baseline. There are no changes that still demand an alert in this record; that alone is not proof that the site remains clean.', 'cerrojo-security-toolkit'),
            'mail_failed' => \sprintf(\__('The cycle found changes and tried to send one alert email, but the mail transport failed. %1$d undelivered finding(s) are kept waiting and are attempted again on the next cycle; no alert went out. Each cycle still hashes its next rotation slice, so the outage does not freeze the rotation.', 'cerrojo-security-toolkit'), $pending),
            'no_recipients' => \sprintf(\__('Alerting is enabled, but no valid recipient is configured, so the cycle could not send any alert. %1$d undelivered finding(s) are kept waiting for a configured recipient. Each cycle still hashes its next rotation slice.', 'cerrojo-security-toolkit'), $pending),
            'baseline_created' => \__('No baseline existed, so this cycle created one from the current scan. No files were compared and nothing was concluded.', 'cerrojo-security-toolkit'),
            'baseline_unsigned' => \__('The stored baseline was written before Cerrojo signed it, so this cycle refused to compare and did not overwrite it. Its hashes are not reused: capture a new baseline to restore the comparison, and expect the next hashing pass to re-hash every watched file.', 'cerrojo-security-toolkit'),
            'baseline_tampered' => \__('The stored baseline failed its signature check, so this cycle refused to compare and did not overwrite it. This happens when the site salts in wp-config.php change, and also when the baseline was rewritten outside Cerrojo. Review what changed, then capture a new baseline.', 'cerrojo-security-toolkit'),
            'baseline_unavailable' => \__('The cycle could not store a baseline, so no comparison happened.', 'cerrojo-security-toolkit'),
            'scan_unavailable' => self::scanUnavailableMessage($result),
            default => '',
        };
        if ($message === '') {
            return;
        }

        $tone = $this->statusTone(is_string($status) ? $status : '');
        echo '<div class="bastion-callout bastion-callout--' . \esc_attr($tone === 'neutral' ? 'info' : $tone) . '"><p>' . \esc_html($message) . '</p></div>';
    }

    /**
     * The `scan_unavailable` sentence: names the stored refusal reason and, when
     * present, the surfaces involved; falls back to the generic sentence when
     * the stored result predates or names no cause.
     *
     * @param array<string, mixed> $result
     */
    private static function scanUnavailableMessage(array $result): string
    {
        $cause = is_string($result['cause'] ?? null) ? $result['cause'] : '';
        $reason = FileIntegrityAlertPolicy::causeLabel($cause);
        if ($reason === '') {
            return \__('The scan could not run, so no comparison happened.', 'cerrojo-security-toolkit');
        }

        $selected = [];
        if (is_array($result['cause_surfaces'] ?? null)) {
            foreach ($result['cause_surfaces'] as $surface) {
                if (is_string($surface) && in_array($surface, FileIntegrityScanner::SURFACES, true)) {
                    $selected[$surface] = true;
                }
            }
        }

        $surfaces = array_values(array_filter(
            FileIntegrityScanner::SURFACES,
            static fn (string $surface): bool => isset($selected[$surface]),
        ));

        if ($surfaces === []) {
            return \sprintf(\__('The scan could not run, so no comparison happened: %s.', 'cerrojo-security-toolkit'), $reason);
        }

        return \sprintf(
            \__('The scan could not run, so no comparison happened: %1$s (%2$s).', 'cerrojo-security-toolkit'),
            $reason,
            implode(', ', $surfaces),
        );
    }

    /**
     * State the rotation schedule of the last cycle: how much of the watched set
     * was hashed, how much is left before a full pass, and the honest limit that
     * a content change is compared only at a turn whose baseline already holds
     * the file's stored content hash, since the first turn only records it. A
     * cycle with no comparison has no schedule to state.
     *
     * @param array<string, mixed> $result
     */
    private function renderPassProgress(array $result): void
    {
        $status = is_string($result['status'] ?? null) ? $result['status'] : '';
        if ($status === 'scan_unavailable' || $status === 'baseline_unavailable' || $status === 'baseline_created'
            || $status === 'baseline_unsigned' || $status === 'baseline_tampered') {
            return;
        }

        $hashed = is_int($result['hashed'] ?? null) ? $result['hashed'] : 0;
        $remaining = is_int($result['remaining'] ?? null) ? $result['remaining'] : 0;
        $complete = ($result['pass_complete'] ?? null) === true;
        $unreadable = is_int($result['unreadable'] ?? null) ? $result['unreadable'] : 0;
        $skipped = is_int($result['skipped'] ?? null) ? $result['skipped'] : 0;

        // A result stored before rotation carries no schedule at all; inventing
        // one from zeroed progress would claim a pass that was never measured.
        if ($hashed === 0 && $remaining === 0 && ! $complete) {
            return;
        }

        $watched = $hashed + $remaining + $unreadable + $skipped;

        if ($complete) {
            echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(\__('Hashing pass: this cycle hashed %1$d of %2$d watched files and completed a full pass.', 'cerrojo-security-toolkit'), $hashed, $watched)) . '</p>';

            return;
        }

        echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(\__('Hashing pass: this cycle hashed %1$d of %2$d watched files; %3$d remain before every watched file has had a turn. Paths that appear or vanish are reported on the cycle they change. A watched file\'s content change is detected when that file\'s turn comes and the stored baseline already holds its content hash; the turn that records a file\'s first hash only records it, and comparisons for that file start from the following turn.', 'cerrojo-security-toolkit'), $hashed, $watched, $remaining)) . '</p>';
    }

    /**
     * State the coverage of the last cycle: what the footprint guard and the
     * capture could verify, and — when every watched surface existed and
     * enumerated nothing — that the removals below report a wipe of the watched
     * set rather than a clean capture.
     *
     * @param array<string, mixed> $result
     */
    private function renderCoverage(array $result): void
    {
        $status = is_string($result['status'] ?? null) ? $result['status'] : '';

        // A cycle that could not scan, or one that only stored a baseline, has no
        // comparison to describe. Claiming complete coverage here would be the exact
        // lie this feature exists to avoid.
        if ($status === 'scan_unavailable' || $status === 'baseline_unavailable') {
            echo '<div class="bastion-callout bastion-callout--warn"><p>' . \esc_html__('Coverage: unknown for this cycle — the capture could not run or found no watched file, so nothing was compared.', 'cerrojo-security-toolkit') . '</p></div>';

            return;
        }

        if ($status === 'baseline_unsigned' || $status === 'baseline_tampered') {
            echo '<div class="bastion-callout bastion-callout--warn"><p>' . \esc_html__('Coverage: unknown for this cycle — the stored baseline did not verify, so nothing was compared and nothing was overwritten.', 'cerrojo-security-toolkit') . '</p></div>';

            return;
        }

        $untracked = is_int($result['untracked'] ?? null) ? $result['untracked'] : 0;
        $enumerated = is_int($result['enumerated'] ?? null) ? $result['enumerated'] : 0;
        $removed = is_int($result['removed'] ?? null) ? $result['removed'] : 0;

        if ($status === 'baseline_created') {
            echo '<div class="bastion-callout bastion-callout--info"><p>' . \esc_html__('Coverage: this cycle stored the first baseline; no comparison was made yet.', 'cerrojo-security-toolkit') . '</p>';
            if ($untracked > 0) {
                echo '<p>' . \esc_html(\sprintf(\__('%1$d watched path(s) cannot be tracked at the stored footprint bound, so movements of those paths are not compared.', 'cerrojo-security-toolkit'), $untracked)) . '</p>';
            }
            echo '</div>';

            return;
        }

        $truncated = $result['truncated'] === true;
        $unreadable = is_int($result['unreadable']) ? $result['unreadable'] : 0;
        $skipped = is_int($result['skipped']) ? $result['skipped'] : 0;
        // The wipe sentence describes a schema-3 cycle that enumerated nothing. A
        // result upgraded from an earlier schema carries no `enumerated` reading,
        // so it must never borrow that claim.
        $wiped = is_int($result['schema'] ?? null)
            && $result['schema'] === FileIntegrityAlertPolicy::RESULT_SCHEMA_VERSION
            && $enumerated === 0
            && $removed > 0
            && ($result['pass_complete'] ?? null) === true;

        if ($wiped) {
            echo '<div class="bastion-callout bastion-callout--warn"><p>' . \esc_html__('Every watched surface existed and enumerated no watched file, so every stored entry of the watched surfaces is reported as removed: this is how a total wipe of the watched set is reported.', 'cerrojo-security-toolkit') . '</p></div>';
        } elseif (! $truncated && $unreadable === 0 && $skipped === 0) {
            echo '<div class="bastion-callout bastion-callout--good"><p>' . \esc_html__('Coverage: complete for the watched surfaces in this capture.', 'cerrojo-security-toolkit') . '</p></div>';

            return;
        }

        $parts = [];
        if ($truncated) {
            // The footprint guard bounds what the manifest can hold, so a path
            // beyond it cannot be tracked — never reported added, removed or
            // changed — and the count states exactly how many.
            $parts[] = $untracked > 0
                ? \sprintf(\__('%1$d watched path(s) cannot be tracked at the stored footprint bound, so movements of those paths are not compared.', 'cerrojo-security-toolkit'), $untracked)
                : \__('the stored footprint guard bounded the capture, so some watched paths were not compared', 'cerrojo-security-toolkit');
        }

        if ($unreadable > 0) {
            // S12: a file that cannot be read is unverifiable, never treated as a match.
            $parts[] = \sprintf(\__('%d watched file(s) could not be read, so those files are unverifiable, not a match with the baseline.', 'cerrojo-security-toolkit'), $unreadable);
        }

        if ($skipped > 0) {
            $parts[] = \sprintf(\__('%d watched file(s) were skipped for exceeding the size bound.', 'cerrojo-security-toolkit'), $skipped);
        }

        // A genuine wipe has nothing incomplete to report, so the warning box only
        // renders when there is something to say.
        if ($parts !== []) {
            echo '<div class="notice notice-warning inline bastion-notice bastion-callout bastion-callout--warn"><p>' . \esc_html__('Coverage was incomplete:', 'cerrojo-security-toolkit') . ' ' . \esc_html(implode('; ', $parts)) . '</p></div>';
        }
    }

    /** @param array<string, mixed> $result */
    private function renderFindings(array $result): void
    {
        echo '<h4>' . \esc_html__('Findings from this cycle', 'cerrojo-security-toolkit') . '</h4>';
        $findings = is_array($result['findings']) ? $result['findings'] : [];
        $total = is_int($result['findings_total']) ? $result['findings_total'] : count($findings);

        if ($total === 0) {
            echo '<div class="bastion-empty"><span class="dashicons dashicons-yes-alt" aria-hidden="true"></span><p>' . \esc_html__('This cycle reported no individual findings against the baseline.', 'cerrojo-security-toolkit') . '</p></div>';

            return;
        }

        echo '<div class="bastion-table-wrap"><table class="bastion-table bastion-file-integrity-findings"><tbody>';
        foreach ($findings as $finding) {
            if (! is_array($finding) || ! is_string($finding['path'] ?? null) || ! is_string($finding['change'] ?? null) || ! is_string($finding['hash'] ?? null)) {
                continue;
            }

            $known = $this->policy->isKnown($finding['path'], $finding['hash']);
            $state = $finding['hash'] === ''
                // Promise change, not a behaviour change: the previous text
                // claimed the content is compared at the path's next turn, but
                // the previous hash is null then, so nothing can be compared.
                ? ($finding['change'] === 'removed'
                    ? \__('its content was never hashed, so this reports that the path left the watched set, not that its content changed.', 'cerrojo-security-toolkit')
                    : \__('its content has not been hashed yet; it is recorded at that file\'s first turn and compared from the turn after that.', 'cerrojo-security-toolkit'))
                : ($known
                    ? \__('already known (reported earlier or acknowledged); it will not alert again until the acknowledgements are cleared.', 'cerrojo-security-toolkit')
                    : \__('not known yet; it alerts again on the next cycle until it is acknowledged.', 'cerrojo-security-toolkit'));
            echo '<tr><td class="bastion-mono">' . \esc_html($finding['path']) . '</td><td><span class="bastion-pill bastion-pill--' . \esc_attr($this->changeTone($finding['change'])) . '">' . \esc_html($this->changeLabel($finding['change'])) . '</span></td><td>' . \esc_html($state) . $this->signalLabels($finding) . '</td></tr>';
        }
        echo '</tbody></table></div>';
        if ($total > count($findings)) {
            echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(\__('Showing %1$d of %2$d findings; the remainder is omitted for length.', 'cerrojo-security-toolkit'), count($findings), $total)) . '</p>';
        }
        echo '<p class="bastion-card-subtitle">' . \esc_html__('A finding states what differs from the stored baseline; it is not a claim that the file is safe or that the site was compromised. An absent or acknowledged finding does not assert that everything is as it should be.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Suspicious-code signals come from a bounded heuristic over a changed file\'s content: a signal is a reason to review the file, not malware detection and not proof of a compromise. When a changed file cannot be read or is larger than the size bound, its content was not verified and the finding says so instead of reading as clean.', 'cerrojo-security-toolkit') . '</p>';
    }

    /**
     * The signal labels of one finding, rendered as pills inside its existing
     * row. A finding with no signals renders nothing, so its row is exactly
     * what it was before the heuristic existed.
     *
     * @param array<string, mixed> $finding
     */
    private function signalLabels(array $finding): string
    {
        $signals = is_array($finding['signals'] ?? null) ? $finding['signals'] : [];
        $pills = [];
        foreach ($signals as $code) {
            if (! is_string($code)) {
                continue;
            }

            $tone = $code === FileIntegrityAlertPolicy::SIGNAL_CONTENT_UNVERIFIED ? 'warn' : 'info';
            $pills[] = '<span class="bastion-pill bastion-pill--code bastion-pill--' . \esc_attr($tone) . '">' . \esc_html(FileIntegrityAlertPolicy::signalLabel($code)) . '</span>';
        }

        return $pills === [] ? '' : ' ' . implode(' ', $pills);
    }

    private function changeTone(string $change): string
    {
        return match ($change) {
            'added' => 'warn',
            'removed' => 'critical',
            default => 'warn',
        };
    }

    private function changeLabel(string $change): string
    {
        return match ($change) {
            'added' => \__('Added', 'cerrojo-security-toolkit'),
            'removed' => \__('Removed', 'cerrojo-security-toolkit'),
            default => \__('Changed', 'cerrojo-security-toolkit'),
        };
    }

    /** @param array{enabled: bool, recipients: list<string>, known: int} $state
     * @param list<string> $surfaces
     */
    private function renderForms(array $state, array $surfaces): void
    {
        $action = \esc_url(($this->adminUrl)('admin-post.php'));
        echo '<div class="bastion-card bastion-form-card">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-admin-generic"></span></span><h3>' . \esc_html__('Commands', 'cerrojo-security-toolkit') . '</h3></div>';

        echo '<form method="post" action="' . $action . '" class="bastion-form-row">';
        $this->hiddenFields('save');
        echo '<fieldset><legend class="screen-reader-text">' . \esc_html__('File change tripwire settings', 'cerrojo-security-toolkit') . '</legend>';
        echo '<label class="bastion-checkbox"><input type="checkbox" name="enabled" value="1"' . ($state['enabled'] ? ' checked' : '') . '> ' . \esc_html__('Enable file change email alerts', 'cerrojo-security-toolkit') . '</label>';
        echo '<p><label for="bastion-file-integrity-recipients"><strong>' . \esc_html__('Recipients', 'cerrojo-security-toolkit') . '</strong></label></p>';
        echo '<textarea id="bastion-file-integrity-recipients" name="recipients" rows="5" class="large-text" aria-describedby="bastion-file-integrity-recipients-help">' . \esc_textarea(implode("\n", $state['recipients'])) . '</textarea>';
        echo '<p id="bastion-file-integrity-recipients-help" class="description">' . \esc_html__('Enter email addresses separated by commas or new lines. Every address must be valid. Enabling requires at least one recipient. Disabling preserves the configured recipient list and clears the scheduled daily check.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p><strong>' . \esc_html__('Watched surfaces', 'cerrojo-security-toolkit') . '</strong></p>';
        echo '<div class="bastion-checkbox-group">';
        foreach (FileIntegrityScanner::SURFACES as $surface) {
            echo '<label class="bastion-checkbox"><input type="checkbox" name="surfaces[]" value="' . \esc_attr($surface) . '"' . (in_array($surface, $surfaces, true) ? ' checked' : '') . '> ' . \esc_html($surface) . '</label>';
        }
        echo '</div>';
        echo '<p class="description">' . \esc_html__('Only the selected surfaces are enumerated, hashed and compared. A deselected surface is not watched: its changes are not detected until it is selected again. Its stored hashes are kept, so a change made while it was deselected is reported when it is turned back on. At least one surface must stay selected.', 'cerrojo-security-toolkit') . '</p>';
        \submit_button(\esc_html__('Save file change tripwire settings', 'cerrojo-security-toolkit'));
        echo '</fieldset></form>';

        echo '<div class="bastion-form-row">';
        echo '<form method="post" action="' . $action . '">';
        $this->hiddenFields('test');
        \submit_button(\esc_html__('Send test email', 'cerrojo-security-toolkit'), 'secondary');
        echo '</form>';
        echo '<p class="description">' . \esc_html__('Sends one test email to the saved recipients. It does not change the stored alert result, and acceptance by the mail transport is not proof of delivery.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';

        echo '<div class="bastion-form-row">';
        echo '<form method="post" action="' . $action . '">';
        $this->hiddenFields('check');
        \submit_button(\esc_html__('Run a check now', 'cerrojo-security-toolkit'), 'secondary');
        echo '</form>';
        echo '<p class="description">' . \esc_html__('Runs one bounded capture and compares it with the stored baseline. If no baseline exists, the cycle creates one and alerts nobody.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';

        echo '<div class="bastion-form-row">';
        echo '<form method="post" action="' . $action . '">';
        $this->hiddenFields('baseline');
        \submit_button(\esc_html__('Capture a new baseline', 'cerrojo-security-toolkit'), 'secondary');
        echo '</form>';
        echo '<p class="description">' . \esc_html__('Capturing replaces the stored baseline with the current enumeration and the next rotation slice of hashes, continuing where the last cycle\'s hashing stopped: the other watched paths are carried forward without re-hashing, so the baseline is not a freshly verified copy of every watched file. Finding reports against the replaced baseline stop. Capture deliberately, for example after you reviewed and accepted the current files.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';

        echo '<div class="bastion-form-row">';
        echo '<form method="post" action="' . $action . '">';
        $this->hiddenFields('acknowledge');
        \submit_button(\esc_html__('Acknowledge reported changes', 'cerrojo-security-toolkit'), 'secondary');
        echo '</form>';
        echo '<p class="description">' . \esc_html__('Marks every finding listed above as known, so it stops alerting until the acknowledgements are cleared. Acknowledging states that you reviewed a change and consider it expected; it is not a statement that the file is safe.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';

        // Promise change, not a behaviour change: clearing never resurrected a
        // change the rolling reference had already absorbed; the old copy
        // promised re-alerts for every current change, which was never true.
        echo '<div class="bastion-form-row">';
        echo '<p class="description">' . \esc_html__('Clears every acknowledgement, forgetting which changes were acknowledged. A file that changes again alerts again; a change that the rolling reference already absorbed is not re-reported.', 'cerrojo-security-toolkit') . '</p>';

        echo '<form method="post" action="' . $action . '">';
        $this->hiddenFields('forget');
        \submit_button(\esc_html__('Forget acknowledgements', 'cerrojo-security-toolkit'), 'secondary');
        echo '</form>';
        echo '</div>';
        echo '</div>';
    }

    private function hiddenFields(string $command): void
    {
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr(self::TARGET) . '">';
        echo '<input type="hidden" name="command" value="' . \esc_attr($command) . '">';
        echo ($this->nonceField)(self::nonceAction($command));
    }

    /** @param string $notice */
    private function renderNotice(string $notice): void
    {
        $message = match ($notice) {
            'enabled' => \__('File change tripwire alerting was enabled. A daily check is scheduled while alerting stays enabled.', 'cerrojo-security-toolkit'),
            'disabled' => \__('File change tripwire alerting was disabled. Configured recipients were preserved and the scheduled daily check was cleared.', 'cerrojo-security-toolkit'),
            'unchanged' => \__('File change tripwire settings were already in the requested state.', 'cerrojo-security-toolkit'),
            'check_recorded' => \__('A new check cycle ran and its outcome is recorded below.', 'cerrojo-security-toolkit'),
            'baseline_captured' => \__('A new baseline was captured, continuing from the stored rotation cursor.', 'cerrojo-security-toolkit'),
            'baseline_failed' => \__('The baseline could not be stored. No baseline was changed.', 'cerrojo-security-toolkit'),
            'scan_unavailable' => \__('The scan did not return a usable result or found no watched file, so no baseline was written. No change was made.', 'cerrojo-security-toolkit'),
            'acknowledged' => \__('Every listed finding from the last cycle that has a content hash was marked known; the corresponding alert stops until the acknowledgements are cleared. A listed finding without a content hash cannot be acknowledged, because there is no content hash to acknowledge.', 'cerrojo-security-toolkit'),
            'nothing_to_acknowledge' => \__('There are no valid listed findings to acknowledge. No change was made.', 'cerrojo-security-toolkit'),
            'cleared' => \__('All acknowledgements were cleared, forgetting which changes were acknowledged. A file that changes again alerts again; a change that the rolling reference already absorbed is not re-reported.', 'cerrojo-security-toolkit'),
            'invalid_recipients' => \__('Every recipient must be a valid email address. No change was made.', 'cerrojo-security-toolkit'),
            'surfaces_saved' => \__('The watched surfaces were saved. From the next cycle on, only the selected surfaces are enumerated, hashed and compared.', 'cerrojo-security-toolkit'),
            'surfaces_required' => \__('Select at least one watched surface. No change was made.', 'cerrojo-security-toolkit'),
            'recipients_required' => \__('Add at least one valid recipient before enabling alerts.', 'cerrojo-security-toolkit'),
            'write_failed' => \__('WordPress did not store every change from this save. Any setting that failed to save keeps its prior value.', 'cerrojo-security-toolkit'),
            'invalid_request' => \__('The request was malformed or did not use POST. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_nonce' => \__('The request could not be verified. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_command' => \__('The requested file integrity command is not supported. No change was made.', 'cerrojo-security-toolkit'),
            'forbidden' => \__('You are not allowed to perform this action. No change was made.', 'cerrojo-security-toolkit'),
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
            'enabled', 'disabled', 'check_recorded', 'baseline_captured', 'acknowledged', 'cleared', 'surfaces_saved', 'accepted' => 'success',
            'unchanged' => 'info',
            'invalid_recipients', 'recipients_required', 'surfaces_required', 'nothing_to_acknowledge', 'baseline_failed', 'scan_unavailable', 'not_accepted', 'no_recipients' => 'warning',
            default => 'error',
        };
        echo '<div class="notice notice-' . \esc_attr($severity) . ' bastion-notice"><p>' . \esc_html($message) . '</p></div>';
    }

    /** @param string $notice */
    private function redirect(string $notice): void
    {
        $url = ($this->adminUrl)('admin.php?page=' . FileEditorAdmin::PAGE_SLUG . '&tab=integrity&' . self::NOTICE_QUERY . '=' . rawurlencode($notice) . '#bastion-file-integrity');
        ($this->safeRedirect)($url);
        ($this->terminate)();
    }
}
