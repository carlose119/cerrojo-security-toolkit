<?php

declare(strict_types=1);

namespace BastionSecurityWP\Admin;

use BastionSecurityWP\Security\CoreChecksumVerifier;
use Closure;
use Throwable;

/**
 * Admin panel section of the WordPress core checksum verification on the
 * integrity tab.
 *
 * Rendering is read-only: it reads the verifier's stored state, never fetches
 * a manifest, never probes a file, and never writes or deletes an option. The
 * one command (`verify`) is capability gated and verified against its own
 * operation-bound nonce before the run starts, then follows the admin-post and
 * redirect shape of the other mutating panels.
 *
 * The copy states every limit the verifier has: only manifest files for the
 * exact version and the installed core package's locale are compared (never
 * the interface locale), entries under wp-content/ are excluded, the en_US
 * fallback is requested once when a non-English package's manifest is not
 * served and reports wp-includes/version.php as skipped (not verified), a full
 * pass spans several bounded runs, the manifest is fetched on every run with
 * no cache, a network failure leaves the previous progress untouched and is
 * reported as unreachable, an option-based lock with ownership stops
 * overlapping runs, and nothing is ever repaired, quarantined or deleted.
 */
final class CoreIntegrityAdmin
{
    public const POST_ACTION = 'bastion_security_wp_core_integrity';
    public const TARGET = 'core_integrity';
    public const CAPABILITY = 'manage_options';
    public const NOTICE_QUERY = 'bastion_core_integrity_notice';

    /** @var list<string> */
    private const COMMANDS = ['verify'];

    private Closure $verify;
    private Closure $currentUserCan;
    private Closure $verifyNonce;
    private Closure $nonceField;
    private Closure $adminUrl;
    private Closure $requestMethod;
    private Closure $safeRedirect;
    private Closure $terminate;
    private Closure $formatDate;

    public function __construct(
        private readonly CoreChecksumVerifier $verifier,
        ?callable $verify = null,
        ?callable $currentUserCan = null,
        ?callable $verifyNonce = null,
        ?callable $nonceField = null,
        ?callable $adminUrl = null,
        ?callable $requestMethod = null,
        ?callable $safeRedirect = null,
        ?callable $terminate = null,
        ?callable $formatDate = null,
    ) {
        $this->verify = Closure::fromCallable($verify ?? fn (): array => $this->verifier->run());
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
            $state = ($this->verify)();
        } catch (Throwable) {
            $this->redirect('verify_failed');

            return;
        }

        $status = is_array($state) ? ($state['status'] ?? null) : null;
        $this->redirect(match ($status) {
            CoreChecksumVerifier::STATUS_CHECKED => 'verified',
            CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE => 'manifest_unavailable',
            CoreChecksumVerifier::STATUS_MANIFEST_INVALID => 'manifest_invalid',
            CoreChecksumVerifier::STATUS_MANIFEST_NOT_SERVED => 'manifest_not_served',
            CoreChecksumVerifier::STATUS_BUSY => 'busy',
            default => 'verify_failed',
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

        $state = $this->verifier->read();

        echo '<section id="bastion-core-integrity" class="bastion-tools bastion-core-integrity">';
        echo '<div class="bastion-card bastion-card--tool">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-media-code"></span></span><h2>' . \esc_html__('WordPress core checksum verification', 'cerrojo-security-toolkit') . '</h2></div>';
        $this->renderNotice($notice);
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Cerrojo compares the core files installed on this site against the official WordPress.org checksum manifest for the exact WordPress version and the installed core package\'s locale (en_US unless the package declares another locale).', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';
        $this->renderLimits();
        $this->renderState($state);
        $this->renderForm();
        echo '</section>';
    }

    private function renderLimits(): void
    {
        echo '<div class="bastion-card bastion-card--limits">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-info-outline"></span></span><h3>' . \esc_html__('What this comparison covers and what it does not', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<ul class="bastion-core-integrity-limits">';
        echo '<li>' . \esc_html__('Only files listed in the official WordPress.org checksum manifest for the exact WordPress version and the installed core package\'s locale are compared. The manifest locale comes from the installed core package, never from the site\'s interface locale. Files that are not in the manifest are not reported.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('When the core package locale is not en_US and WordPress.org publishes no manifest for it, the same run requests the en_US manifest once. On that fallback, wp-includes/version.php is not compared and is reported as skipped (not verified), never as changed or a match.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Entries under wp-content/ are not compared, counted in the total or reported by this check; the file change tripwire watches their executable files instead.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A full pass covers the manifest over several runs, because each run hashes a bounded slice of at most 150 files and 8 MiB and then stops at that boundary.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Every run fetches the manifest from api.wordpress.org and nothing is cached. When the manifest cannot be reached, the previous progress and findings are left untouched and the run is reported as unreachable.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A lock option prevents two overlapping verification runs: a run that finds the lock held stops without fetching or probing anything, and the lock is released only by the run that took it.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A changed, missing or unreadable file is reported and never repaired, quarantined or deleted.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A file larger than 8 MiB is skipped as unverifiable, never as a match, and so is wp-includes/version.php on the en_US fallback; a file whose md5 cannot be computed is unreadable, also never a match.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Results accumulate during a pass and reset when a new pass starts.', 'cerrojo-security-toolkit') . '</li>';
        echo '</ul></div>';
    }

    /** @param array<string, mixed>|null $state */
    private function renderState(?array $state): void
    {
        echo '<div class="bastion-card bastion-card--state">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-shield-alt"></span></span><h3>' . \esc_html__('Last verification run', 'cerrojo-security-toolkit') . '</h3></div>';

        if ($state === null) {
            echo '<div class="bastion-empty"><span class="dashicons dashicons-clock" aria-hidden="true"></span><p>' . \esc_html__('No verification run has been recorded yet, so there is nothing to show. That is not proof that the core files are unmodified.', 'cerrojo-security-toolkit') . '</p></div>';
            echo '</div>';

            return;
        }

        $status = is_string($state['status'] ?? null) ? $state['status'] : '';
        echo '<p><strong>' . \esc_html__('Status:', 'cerrojo-security-toolkit') . '</strong> <span class="bastion-pill bastion-pill--code bastion-pill--' . \esc_attr($this->statusTone($status)) . '">' . \esc_html($status) . '</span></p>';
        $this->renderStatusMessage($status);
        echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(
            \__('Last run: %1$s — core version %2$s, locale %3$s.', 'cerrojo-security-toolkit'),
            (string) ($this->formatDate)((int) $state['last_run_at']),
            (string) $state['core_version'],
            (string) $state['locale'],
        )) . '</p>';

        $cursor = (int) $state['cursor'];
        $total = (int) $state['total'];
        echo '<div class="bastion-progress-block">';
        echo '<div class="bastion-progress-label" id="bastion-core-integrity-progress-label">' . \esc_html(\sprintf(
            \__('Pass progress: %1$d of %2$d manifest entries visited; this run hashed %3$d file(s).', 'cerrojo-security-toolkit'),
            $cursor,
            $total,
            (int) $state['hashed_this_run'],
        )) . '</div>';
        if ($total > 0) {
            $percent = (int) \floor(($cursor / $total) * 100);
            $percent = $percent < 0 ? 0 : ($percent > 100 ? 100 : $percent);
            echo '<div class="bastion-progress" role="progressbar" aria-valuemin="0" aria-valuemax="' . \esc_attr((string) $total) . '" aria-valuenow="' . \esc_attr((string) $cursor) . '" aria-labelledby="bastion-core-integrity-progress-label"><span class="bastion-progress-fill" style="width:' . \esc_attr((string) $percent) . '%"></span></div>';
        }
        echo '</div>';

        echo ($state['pass_complete'] ?? false) === true
            ? '<p class="bastion-card-subtitle">' . \esc_html__('The pass is complete. The next run starts a new pass and clears these findings.', 'cerrojo-security-toolkit') . '</p>'
            : '<p class="bastion-card-subtitle">' . \esc_html__('The pass is not complete: the next run continues after this cursor and keeps the findings listed here.', 'cerrojo-security-toolkit') . '</p>';

        echo '<h4>' . \esc_html__('Findings accumulated in this pass', 'cerrojo-security-toolkit') . '</h4>';
        echo '<div class="bastion-stats">';
        $this->renderStatTile(\esc_html__('Changed', 'cerrojo-security-toolkit'), (int) ($state['changed']['total'] ?? 0), 'warn');
        $this->renderStatTile(\esc_html__('Missing', 'cerrojo-security-toolkit'), (int) ($state['missing']['total'] ?? 0), 'critical');
        $this->renderStatTile(\esc_html__('Unreadable', 'cerrojo-security-toolkit'), (int) ($state['unreadable']['total'] ?? 0), 'warn');
        $this->renderStatTile(\esc_html__('Skipped', 'cerrojo-security-toolkit'), (int) ($state['skipped']['total'] ?? 0), 'neutral');
        echo '</div>';

        $this->renderChangedList(is_array($state['changed'] ?? null) ? $state['changed'] : []);
        $this->renderPathList(
            \esc_html__('Missing files', 'cerrojo-security-toolkit'),
            is_array($state['missing'] ?? null) ? $state['missing'] : [],
            \__('Showing %1$d of %2$d missing file(s); the remainder is omitted for length.', 'cerrojo-security-toolkit'),
        );
        $this->renderPathList(
            \esc_html__('Unreadable files', 'cerrojo-security-toolkit'),
            is_array($state['unreadable'] ?? null) ? $state['unreadable'] : [],
            \__('Showing %1$d of %2$d unreadable file(s); the remainder is omitted for length.', 'cerrojo-security-toolkit'),
        );
        $this->renderPathList(
            \esc_html__('Skipped files', 'cerrojo-security-toolkit'),
            is_array($state['skipped'] ?? null) ? $state['skipped'] : [],
            \__('Showing %1$d of %2$d skipped file(s); the remainder is omitted for length.', 'cerrojo-security-toolkit'),
        );
        echo '</div>';
    }

    private function renderStatTile(string $label, int $value, string $tone): void
    {
        echo '<div class="bastion-stat bastion-stat--' . \esc_attr($tone) . ($value === 0 ? ' bastion-stat--zero' : '') . '"><span>' . \esc_html($label) . '</span><strong>' . \esc_html((string) $value) . '</strong></div>';
    }

    private function statusTone(string $status): string
    {
        return match ($status) {
            CoreChecksumVerifier::STATUS_CHECKED => 'info',
            CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE => 'warn',
            CoreChecksumVerifier::STATUS_MANIFEST_INVALID => 'critical',
            default => 'neutral',
        };
    }

    private function renderStatusMessage(string $status): void
    {
        $message = match ($status) {
            CoreChecksumVerifier::STATUS_CHECKED => \__('The run compared a slice of the manifest with the files installed under the WordPress core directory. A matching file is not proof that the site is clean: only the files listed in the manifest are compared, and the pass covers the whole manifest only when the cursor reaches the end.', 'cerrojo-security-toolkit'),
            CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE => \__('The checksum manifest was unreachable at api.wordpress.org, so no comparison happened on this run. The previous progress and findings are untouched.', 'cerrojo-security-toolkit'),
            CoreChecksumVerifier::STATUS_MANIFEST_INVALID => \__('The response from api.wordpress.org was not a usable checksum manifest, so no comparison happened on this run and the previous progress and findings are untouched.', 'cerrojo-security-toolkit'),
            CoreChecksumVerifier::STATUS_MANIFEST_NOT_SERVED => \__('WordPress.org does not publish a usable checksum manifest for this WordPress version (including the en_US manifest), so no comparison happened on this run and the previous progress and findings are untouched.', 'cerrojo-security-toolkit'),
            default => '',
        };

        if ($message === '') {
            return;
        }

        echo '<div class="bastion-callout bastion-callout--' . \esc_attr($this->statusTone($status)) . '"><p>' . \esc_html($message) . '</p></div>';
    }

    /** @param array{total?: int, items?: list<array{path: string, expected: string, actual: string}>} $record */
    private function renderChangedList(array $record): void
    {
        $total = (int) ($record['total'] ?? 0);
        if ($total === 0) {
            return;
        }

        $items = is_array($record['items'] ?? null) ? $record['items'] : [];
        echo '<h5>' . \esc_html__('Changed files', 'cerrojo-security-toolkit') . '</h5>';
        echo '<div class="bastion-table-wrap"><table class="bastion-table bastion-core-integrity-changed"><tbody>';
        foreach ($items as $item) {
            if (! is_array($item) || ! is_string($item['path'] ?? null) || ! is_string($item['expected'] ?? null) || ! is_string($item['actual'] ?? null)) {
                continue;
            }

            echo '<tr><td class="bastion-mono">' . \esc_html($item['path']) . '</td><td class="bastion-mono">'
                . \esc_html(\sprintf(\__('expected %1$s, found %2$s', 'cerrojo-security-toolkit'), $item['expected'], $item['actual'])) . '</td></tr>';
        }
        echo '</tbody></table></div>';

        if ($total > count($items)) {
            echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(
                \__('Showing %1$d of %2$d changed file(s); the remainder is omitted for length.', 'cerrojo-security-toolkit'),
                count($items),
                $total,
            )) . '</p>';
        }
    }

    /**
     * @param array{total?: int, items?: list<string>} $record
     * @param string $truncation translated format with the shown count first and the total second
     */
    private function renderPathList(string $heading, array $record, string $truncation): void
    {
        $total = (int) ($record['total'] ?? 0);
        if ($total === 0) {
            return;
        }

        $items = is_array($record['items'] ?? null) ? $record['items'] : [];
        echo '<h5>' . \esc_html($heading) . '</h5>';
        echo '<div class="bastion-table-wrap"><table class="bastion-table bastion-core-integrity-paths"><tbody>';
        foreach ($items as $path) {
            if (! is_string($path)) {
                continue;
            }

            echo '<tr><td class="bastion-mono">' . \esc_html($path) . '</td></tr>';
        }
        echo '</tbody></table></div>';

        if ($total > count($items)) {
            echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf($truncation, count($items), $total)) . '</p>';
        }
    }

    private function renderForm(): void
    {
        echo '<div class="bastion-card bastion-form-card">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-admin-generic"></span></span><h3>' . \esc_html__('Commands', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<form class="bastion-form-row" method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr(self::TARGET) . '">';
        echo '<input type="hidden" name="command" value="' . \esc_attr('verify') . '">';
        echo ($this->nonceField)(self::nonceAction('verify'));
        \submit_button(\esc_html__('Verify core files now', 'cerrojo-security-toolkit'), 'secondary');
        echo '</form>';
        echo '<p class="description">' . \esc_html__('Runs one bounded slice of the comparison against a freshly fetched manifest. When the pass completes, the next run starts a new pass and clears the findings above.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';
    }

    private function renderNotice(string $notice): void
    {
        $message = match ($notice) {
            'verified' => \__('The verification run completed and its outcome is recorded below.', 'cerrojo-security-toolkit'),
            'manifest_unavailable' => \__('The checksum manifest was unreachable, so no comparison happened. The previous progress and findings are untouched.', 'cerrojo-security-toolkit'),
            'manifest_invalid' => \__('The checksum manifest response was not usable, so no comparison happened. The previous progress and findings are untouched.', 'cerrojo-security-toolkit'),
            'manifest_not_served' => \__('WordPress.org does not publish a usable checksum manifest for this WordPress version (including the en_US manifest), so no comparison happened. The previous progress and findings are untouched.', 'cerrojo-security-toolkit'),
            'busy' => \__('Another core verification run is already in progress. No change was made.', 'cerrojo-security-toolkit'),
            'verify_failed' => \__('The verification run did not complete and nothing was recorded. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_request' => \__('The request was malformed or did not use POST. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_nonce' => \__('The request could not be verified. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_command' => \__('The requested core integrity command is not supported. No change was made.', 'cerrojo-security-toolkit'),
            'forbidden' => \__('You are not allowed to perform this action. No change was made.', 'cerrojo-security-toolkit'),
            default => null,
        };

        if ($message === null) {
            return;
        }

        $severity = match ($notice) {
            'verified' => 'success',
            'manifest_unavailable', 'manifest_invalid', 'busy' => 'warning',
            default => 'error',
        };
        echo '<div class="notice notice-' . \esc_attr($severity) . ' bastion-notice"><p>' . \esc_html($message) . '</p></div>';
    }

    private function redirect(string $notice): void
    {
        $url = ($this->adminUrl)('admin.php?page=' . FileEditorAdmin::PAGE_SLUG . '&tab=integrity&' . self::NOTICE_QUERY . '=' . rawurlencode($notice) . '#bastion-core-integrity');
        ($this->safeRedirect)($url);
        ($this->terminate)();
    }
}
