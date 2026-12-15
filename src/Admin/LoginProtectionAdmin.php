<?php

declare(strict_types=1);

namespace BastionSecurityWP\Admin;

use BastionSecurityWP\Security\LoginProtectionPolicy;
use Closure;

final class LoginProtectionAdmin
{
    public const POST_ACTION = 'bastion_security_wp_login_protection';
    public const TARGET = 'login_protection';
    private const CAPABILITY = 'manage_options';
    private const NONCE_PREFIX = 'bastion_security_wp_login_protection_';

    private Closure $currentUserCan;
    private Closure $verifyNonce;
    private Closure $safeRedirect;
    private Closure $adminUrl;
    private Closure $terminate;
    private Closure $requestMethod;
    private Closure $formatTimestamp;

    public function __construct(
        private readonly LoginProtectionPolicy $policy,
        ?callable $currentUserCan = null,
        ?callable $verifyNonce = null,
        ?callable $safeRedirect = null,
        ?callable $adminUrl = null,
        ?callable $terminate = null,
        ?callable $requestMethod = null,
        ?callable $formatTimestamp = null,
    ) {
        $this->currentUserCan = Closure::fromCallable($currentUserCan ?? static fn (string $capability): bool => \current_user_can($capability));
        $this->verifyNonce = Closure::fromCallable($verifyNonce ?? static fn (string $nonce, string $action): bool => (bool) \wp_verify_nonce($nonce, $action));
        $this->safeRedirect = Closure::fromCallable($safeRedirect ?? static fn (string $url): bool => \wp_safe_redirect($url));
        $this->adminUrl = Closure::fromCallable($adminUrl ?? static fn (string $path): string => \admin_url($path));
        $this->terminate = Closure::fromCallable($terminate ?? static function (): never { exit; });
        $this->requestMethod = Closure::fromCallable($requestMethod ?? static fn (): string => is_string($_SERVER['REQUEST_METHOD'] ?? null)
            ? \sanitize_text_field(\wp_unslash($_SERVER['REQUEST_METHOD']))
            : '');
        $this->formatTimestamp = Closure::fromCallable($formatTimestamp ?? static fn (int $timestamp): string => \date_i18n('Y-m-d H:i:s T', $timestamp));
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

        $target = $post['target'] ?? null;
        $command = $post['command'] ?? null;
        if ($target !== self::TARGET || ! is_string($command) || ! in_array($command, ['enable', 'disable', 'reset', 'proxies'], true)) {
            $this->redirect('invalid_command');
            return;
        }

        $nonce = $post['_wpnonce'] ?? null;
        if (! is_string($nonce) || ! ($this->verifyNonce)($nonce, self::NONCE_PREFIX . $command)) {
            $this->redirect('invalid_nonce');
            return;
        }

        if ($command === 'proxies') {
            $raw = $post['trusted_proxies'] ?? null;
            if (! is_string($raw)) {
                $this->redirect('invalid_proxies');
                return;
            }
            $this->redirect($this->policy->setTrustedProxies($raw));
            return;
        }

        if ($command === 'enable' && ($post['acknowledge'] ?? null) !== '1') {
            $this->redirect('acknowledgement_required');
            return;
        }

        $result = $command === 'reset'
            ? $this->policy->resetBlocks()
            : $this->policy->setEnabled($command === 'enable');
        $this->redirect($result);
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
        $state = $this->policy->state();
        $metrics = $this->policy->metrics();
        $modeLabel = static fn (string $mode): string => match ($mode) {
            'proxied' => \__('Current mode: trusted proxy with a resolved client address.', 'cerrojo-security-toolkit'),
            'degraded' => \__('Current mode: trusted proxy without a resolvable client address. Only the identity dimension is applied.', 'cerrojo-security-toolkit'),
            default => \__('Current mode: direct peer. Forwarded headers are ignored.', 'cerrojo-security-toolkit'),
        };

        echo '<section id="bastion-login-protection" class="bastion-tools bastion-login-protection">';
        echo '<div class="bastion-card bastion-card--tool">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-lock"></span></span><h2>' . \esc_html__('Login Protection', 'cerrojo-security-toolkit') . '</h2><span class="bastion-pill bastion-pill--' . ($state['enabled'] ? 'good' : 'neutral') . '">' . ($state['enabled'] ? \esc_html__('Enabled', 'cerrojo-security-toolkit') : \esc_html__('Disabled', 'cerrojo-security-toolkit')) . '</span></div>';
        $this->renderNotice($notice);
        echo '<p class="bastion-card-subtitle">' . \esc_html__('This opt-in, per-site tool progressively delays repeated failed authentication within a 15-minute rolling window. The maximum cooldown is 15 minutes; there are no permanent locks.', 'cerrojo-security-toolkit') . '</p>';
        echo '<div class="bastion-table-wrap"><table class="bastion-table bastion-login-thresholds"><caption class="screen-reader-text">' . \esc_html__('Login Protection thresholds', 'cerrojo-security-toolkit') . '</caption><thead><tr><th scope="col">' . \esc_html__('Bucket', 'cerrojo-security-toolkit') . '</th><th scope="col">' . \esc_html__('Failure thresholds', 'cerrojo-security-toolkit') . '</th><th scope="col">' . \esc_html__('Cooldowns', 'cerrojo-security-toolkit') . '</th></tr></thead><tbody>';
        echo '<tr><th scope="row">' . \esc_html__('Normalized username or email', 'cerrojo-security-toolkit') . '</th><td><code class="bastion-mono">5 / 8 / 12</code></td><td><code class="bastion-mono">60 seconds / 5 minutes / 15 minutes</code></td></tr>';
        echo '<tr><th scope="row">' . \esc_html__('Resolved client address', 'cerrojo-security-toolkit') . '</th><td><code class="bastion-mono">50 / 100 / 200</code></td><td><code class="bastion-mono">60 seconds / 5 minutes / 15 minutes</code></td></tr></tbody></table></div>';

        echo '<h4>' . \esc_html__('Aggregate metrics', 'cerrojo-security-toolkit') . '</h4>';
        echo '<div class="bastion-stats">';
        $this->metric('Failed attempts', $metrics['failed_attempts'], $metrics['last_failed_at']);
        $this->metric('Throttled attempts', $metrics['throttled_attempts'], $metrics['last_throttled_at']);
        echo '</div><p class="bastion-card-subtitle">' . \esc_html__('Resetting temporary blocks preserves aggregate metrics.', 'cerrojo-security-toolkit') . '</p>';

        echo '<h4>' . \esc_html__('Coverage and limitations', 'cerrojo-security-toolkit') . '</h4>';
        echo '<p>' . \esc_html($modeLabel($this->policy->identityMode())) . '</p>';
        echo '<p>' . ($this->policy->peerAvailable()
            ? \esc_html__('The address dimension is applied for this request. The address itself is never displayed.', 'cerrojo-security-toolkit')
            : \esc_html__('The address dimension cannot be applied for this request, so only the identity dimension is applied.', 'cerrojo-security-toolkit')) . '</p>';
        echo '<div class="notice notice-warning inline bastion-notice bastion-callout bastion-callout--warn"><p><strong>' . \esc_html__('Proxy and shared-address warning:', 'cerrojo-security-toolkit') . '</strong> ' . \esc_html__('REMOTE_ADDR remains the direct peer address. Forwarded headers (CF-Connecting-IP and X-Forwarded-For) are honored only when REMOTE_ADDR is inside a configured trusted proxy range; from any other peer they are ignored completely. When a trusted proxy yields no valid client address, address throttling is skipped for that request instead of blocking every visitor. A shared proxy address can still cause temporary lockout for legitimate users.', 'cerrojo-security-toolkit') . '</p></div>';
        echo '<p>' . \esc_html__('Standard wp-login and flows through wp_authenticate(), including ordinary XML-RPC authentication, are covered. REST Application Password authentication is not covered.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p>' . \esc_html__('Enforcement is best-effort: transient eviction and concurrent read-modify-write races can weaken throttling, and aggregate metrics can undercount. Final authentication enforcement still allows WordPress password hashing and user lookup, so this does not provide WAF or DDoS protection or a security guarantee.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p>' . \esc_html__('Bucket keys use HMAC SHA-256 with the WordPress authentication secret. Raw usernames, email addresses, and IP addresses are not stored in these buckets or displayed.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';

        if ($state['enabled']) {
            $this->renderForm('disable');
        } else {
            $this->renderEnableForm();
        }
        $this->renderResetForm();
        $this->renderProxiesForm();
        echo '</section>';
    }

    private function renderEnableForm(): void
    {
        echo '<div class="bastion-card bastion-form-card">';
        $this->openForm('enable');
        echo '<fieldset><legend class="screen-reader-text">' . \esc_html__('Enable Login Protection', 'cerrojo-security-toolkit') . '</legend>';
        echo '<label class="bastion-checkbox"><input type="checkbox" name="acknowledge" value="1"> ' . \esc_html__('I understand that legitimate users, especially behind shared proxies, can be temporarily locked out. I can disable Login Protection from this page to stop future enforcement.', 'cerrojo-security-toolkit') . '</label>';
        echo '<div class="bastion-form-actions">';
        \submit_button(\esc_html__('Enable Login Protection', 'cerrojo-security-toolkit'));
        echo '</div></fieldset></form></div>';
    }

    private function renderForm(string $command): void
    {
        echo '<div class="bastion-card bastion-form-card">';
        $this->openForm($command);
        $label = $command === 'disable'
            ? \esc_html__('Disable Login Protection', 'cerrojo-security-toolkit')
            : \esc_html__('Enable Login Protection', 'cerrojo-security-toolkit');
        echo '<div class="bastion-form-actions">';
        \submit_button($label);
        echo '</div></form></div>';
    }

    private function renderResetForm(): void
    {
        echo '<div class="bastion-card bastion-form-card bastion-login-reset">';
        $this->openForm('reset');
        echo '<fieldset><legend><strong>' . \esc_html__('Reset temporary blocks', 'cerrojo-security-toolkit') . '</strong></legend>';
        echo '<p>' . \esc_html__('Invalidate all current Login Protection buckets while preserving the enabled state and aggregate metrics.', 'cerrojo-security-toolkit') . '</p>';
        echo '<div class="bastion-form-actions">';
        \submit_button(\esc_html__('Reset temporary blocks', 'cerrojo-security-toolkit'), 'secondary');
        echo '</div></fieldset></form></div>';
    }

    private function renderProxiesForm(): void
    {
        echo '<div class="bastion-card bastion-form-card bastion-login-proxies">';
        $this->openForm('proxies');
        echo '<fieldset><legend><strong>' . \esc_html__('Trusted proxies', 'cerrojo-security-toolkit') . '</strong></legend>';
        echo '<p>' . \esc_html__('One IPv4 address, IPv6 address, or CIDR range per line. Blank lines are ignored and at most 32 entries are accepted. Forwarded headers are honored only when the direct peer address is one of these entries; from any other peer they are ignored completely. Saved entries are counted but not displayed.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p>' . \esc_html__('Configured trusted proxy entries:', 'cerrojo-security-toolkit') . ' ' . \esc_html((string) count($this->policy->trustedProxies())) . '</p>';
        echo '<p><label for="bastion-login-trusted-proxies">' . \esc_html__('Trusted proxy addresses or ranges (one per line):', 'cerrojo-security-toolkit') . '</label></p>';
        echo '<textarea id="bastion-login-trusted-proxies" name="trusted_proxies" rows="4" cols="40"></textarea>';
        echo '<div class="bastion-form-actions">';
        \submit_button(\esc_html__('Save trusted proxies', 'cerrojo-security-toolkit'), 'secondary');
        echo '</div></fieldset></form></div>';
    }

    private function openForm(string $command): void
    {
        echo '<form class="bastion-form-row" method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr(self::TARGET) . '">';
        echo '<input type="hidden" name="command" value="' . \esc_attr($command) . '">';
        \wp_nonce_field(self::NONCE_PREFIX . $command);
    }

    private function metric(string $label, int $count, int $lastAt): void
    {
        $translatedLabel = $label === 'Failed attempts'
            ? \__('Failed attempts', 'cerrojo-security-toolkit')
            : \__('Throttled attempts', 'cerrojo-security-toolkit');
        $last = $lastAt > 0 ? ($this->formatTimestamp)($lastAt) : \__('Never', 'cerrojo-security-toolkit');
        echo '<div class="bastion-stat' . ($count === 0 ? ' bastion-stat--zero' : '') . '"><span>' . \esc_html($translatedLabel) . '</span><strong>' . \esc_html((string) $count) . '</strong><span>' . \esc_html__('last:', 'cerrojo-security-toolkit') . ' ' . \esc_html($last) . '</span></div>';
    }

    private function renderNotice(string $notice): void
    {
        $message = match ($notice) {
            'enabled' => \__('Login Protection was enabled.', 'cerrojo-security-toolkit'),
            'disabled' => \__('Login Protection was disabled and prior temporary blocks were invalidated.', 'cerrojo-security-toolkit'),
            'reset' => \__('Temporary Login Protection blocks were reset. Aggregate metrics were preserved.', 'cerrojo-security-toolkit'),
            'saved' => \__('The trusted proxy list was saved. Forwarded headers are now honored only from those peers.', 'cerrojo-security-toolkit'),
            'invalid_proxies' => \__('The trusted proxy list was rejected. Every entry must be a valid IPv4 address, IPv6 address, or CIDR range, and at most 32 entries are accepted. No change was made.', 'cerrojo-security-toolkit'),
            'unchanged' => \__('Login Protection was already in the requested state.', 'cerrojo-security-toolkit'),
            'acknowledgement_required' => \__('Acknowledge the temporary legitimate-user and shared-proxy lockout risk before enabling Login Protection.', 'cerrojo-security-toolkit'),
            'invalid_request' => \__('The request must use POST. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_nonce' => \__('The request could not be verified. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_command' => \__('The requested Login Protection target or command is not supported. No change was made.', 'cerrojo-security-toolkit'),
            'forbidden' => \__('You are not allowed to perform this action. No change was made.', 'cerrojo-security-toolkit'),
            'write_failed' => \__('WordPress could not save the Login Protection configuration. The prior state may remain.', 'cerrojo-security-toolkit'),
            default => null,
        };
        if ($message === null) {
            return;
        }

        $severity = match ($notice) {
            'enabled', 'disabled', 'reset', 'saved' => 'success',
            'unchanged' => 'info',
            'acknowledgement_required' => 'warning',
            default => 'error',
        };
        echo '<div class="notice notice-' . \esc_attr($severity) . ' bastion-notice"><p>' . \esc_html($message) . '</p></div>';
    }

    private function redirect(string $notice): void
    {
        $url = ($this->adminUrl)('admin.php?page=' . FileEditorAdmin::PAGE_SLUG . '&tab=hardening&bastion_login_notice=' . rawurlencode($notice) . '#bastion-login-protection');
        ($this->safeRedirect)($url);
        ($this->terminate)();
    }
}
