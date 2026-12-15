<?php

declare(strict_types=1);

namespace BastionSecurityWP\Admin;

use BastionSecurityWP\Security\AdministratorAccountAlertPolicy;
use Closure;

final class AdministratorAccountAlertAdmin
{
    public const POST_ACTION = 'bastion_security_wp_administrator_account_alerts';
    public const TARGET = 'administrator_account_alerts';
    public const NONCE_ACTION = 'bastion_security_wp_administrator_account_alerts_save';
    private const CAPABILITY = 'manage_options';

    private Closure $currentUserCan;
    private Closure $verifyNonce;
    private Closure $safeRedirect;
    private Closure $adminUrl;
    private Closure $terminate;
    private Closure $requestMethod;

    public function __construct(
        private readonly AdministratorAccountAlertPolicy $policy,
        ?callable $currentUserCan = null,
        ?callable $verifyNonce = null,
        ?callable $safeRedirect = null,
        ?callable $adminUrl = null,
        ?callable $terminate = null,
        ?callable $requestMethod = null,
    ) {
        $this->currentUserCan = Closure::fromCallable($currentUserCan ?? static fn (string $capability): bool => \current_user_can($capability));
        $this->verifyNonce = Closure::fromCallable($verifyNonce ?? static fn (string $nonce, string $action): bool => (bool) \wp_verify_nonce($nonce, $action));
        $this->safeRedirect = Closure::fromCallable($safeRedirect ?? static fn (string $url): bool => \wp_safe_redirect($url));
        $this->adminUrl = Closure::fromCallable($adminUrl ?? static fn (string $path): string => \admin_url($path));
        $this->terminate = Closure::fromCallable($terminate ?? static function (): never { exit; });
        $this->requestMethod = Closure::fromCallable($requestMethod ?? static fn (): string => is_string($_SERVER['REQUEST_METHOD'] ?? null)
            ? \sanitize_text_field(\wp_unslash($_SERVER['REQUEST_METHOD']))
            : '');
    }

    public static function nonceAction(string $command): string
    {
        return self::POST_ACTION . '_' . $command;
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
        $command = $post['command'] ?? null;
        if (($post['target'] ?? null) !== self::TARGET || ! is_string($command) || ! in_array($command, ['save', 'test'], true)) {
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

        $enabledValue = $post['enabled'] ?? null;
        $recipients = $post['recipients'] ?? null;
        if (($enabledValue !== null && $enabledValue !== '1') || ! is_string($recipients)) {
            $this->redirect('invalid_request');
            return;
        }

        $this->redirect($this->policy->setConfiguration($enabledValue === '1', $recipients));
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
        $recipientText = implode("\n", $state['recipients']);

        echo '<section id="bastion-administrator-account-alerts" class="bastion-tools bastion-administrator-account-alerts">';
        echo '<div class="bastion-card bastion-card--tool">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-admin-users"></span></span><h2>' . \esc_html__('Administrator account alerts', 'cerrojo-security-toolkit') . '</h2><span class="bastion-pill bastion-pill--' . ($state['enabled'] ? 'good' : 'neutral') . '">' . ($state['enabled'] ? \esc_html__('Enabled', 'cerrojo-security-toolkit') : \esc_html__('Disabled', 'cerrojo-security-toolkit')) . '</span></div>';
        $this->renderNotice($notice);
        echo '<p class="bastion-card-subtitle">' . \esc_html__('This opt-in, per-site tool observes successful WordPress lifecycle hooks for these exact events: Administrator role granted, Administrator role removed, and Administrator account deleted.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Messages contain the target user ID and bounded login, the administrator role where applicable, contextual current user ID and login, site name and URL, and WordPress-local timestamp. They exclude email addresses, display names, IP addresses, user agents, passwords, capability lists, deletion reassignment, and arbitrary metadata.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('The contextual current user may be unavailable and does not prove causality. Cerrojo sends one plain-text email per recipient so addresses are not disclosed to each other.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Only the current site context is observed. On multisite, remove_user_from_blog may bypass the role-removal hook through remove_all_caps. Cross-site fan-out, network deletion, and super-admin grants and revocations are outside this tool.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Cerrojo attempts wp_mail delivery independently for each recipient, continues after a failed send, does not retry, and does not prove delivery. The tool does not block or roll back account changes.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';

        echo '<div class="bastion-card bastion-form-card">';
        echo '<form class="bastion-form-row" method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr(self::TARGET) . '">';
        echo '<input type="hidden" name="command" value="save">';
        \wp_nonce_field(self::NONCE_ACTION);
        echo '<fieldset><legend class="screen-reader-text">' . \esc_html__('Administrator account alert settings', 'cerrojo-security-toolkit') . '</legend>';
        echo '<label class="bastion-checkbox"><input type="checkbox" name="enabled" value="1"' . ($state['enabled'] ? ' checked' : '') . '> ' . \esc_html__('Enable administrator account alerts', 'cerrojo-security-toolkit') . '</label>';
        echo '<p><label for="bastion-administrator-alert-recipients"><strong>' . \esc_html__('Recipients', 'cerrojo-security-toolkit') . '</strong></label></p>';
        echo '<textarea id="bastion-administrator-alert-recipients" name="recipients" rows="5" class="large-text" aria-describedby="bastion-administrator-alert-recipients-help">' . \esc_textarea($recipientText) . '</textarea>';
        echo '<p id="bastion-administrator-alert-recipients-help" class="description">' . \esc_html__('Enter email addresses separated by commas or new lines. Every address must be valid. Enabling requires at least one recipient.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p>' . \esc_html__('Disabling preserves the configured recipient list for a later re-enable. Delete the saved option to remove the configuration completely.', 'cerrojo-security-toolkit') . '</p>';
        $this->renderSendOutcomeLine();
        echo '<div class="bastion-form-actions">';
        \submit_button(\esc_html__('Save administrator account alert settings', 'cerrojo-security-toolkit'));
        echo '</div></fieldset></form>';
        echo '<div class="bastion-form-row">';
        echo '<form method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr(self::TARGET) . '">';
        echo '<input type="hidden" name="command" value="test">';
        \wp_nonce_field(self::nonceAction('test'));
        echo '<div class="bastion-form-actions">';
        \submit_button(\esc_html__('Send test email', 'cerrojo-security-toolkit'), 'secondary');
        echo '</div></form>';
        echo '<p class="description">' . \esc_html__('Sends one test email to the saved recipients. It does not change the stored alert result, and acceptance by the mail transport is not proof of delivery.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div></div>';
        echo '</section>';
    }

    // Informational and read-only: reading the most recent outcome must never trigger a message.
    private function renderSendOutcomeLine(): void
    {
        $outcome = $this->policy->lastSendOutcome();
        if ($outcome === null) {
            if ($this->policy->hasStoredSendOutcome()) {
                // The record exists but no longer validates against the current configuration:
                // never claim that nothing was observed when something was recorded.
                echo '<p>' . \esc_html__('Most recent alert attempt: a stored result exists, but it is not shown because it could not be validated against the current configuration.', 'cerrojo-security-toolkit') . '</p>';
                return;
            }
            echo '<p>' . \esc_html__('Most recent alert attempt: none has been observed yet.', 'cerrojo-security-toolkit') . '</p>';
            return;
        }

        $date = \date_i18n('Y-m-d H:i:s T', $outcome['at']);
        $text = match ($outcome['result']) {
            'accepted' => \sprintf(\__('Most recent alert attempt: the mail transport accepted the message (recorded %s). This is not proof that the message reached its destination.', 'cerrojo-security-toolkit'), $date),
            'refused' => \sprintf(\__("Most recent alert attempt: the mail transport did not accept the message (recorded %s). Check the site's mail configuration.", 'cerrojo-security-toolkit'), $date),
            'errored' => \sprintf(\__('Most recent alert attempt: the mail transport raised an error (recorded %s).', 'cerrojo-security-toolkit'), $date),
            default => \sprintf(\__('Most recent alert attempt: the cycle had mixed outcomes (recorded %s): %d accepted, %d refused, %d errored.', 'cerrojo-security-toolkit'), $date, $outcome['accepted'], $outcome['refused'], $outcome['errored']),
        };
        echo '<p>' . \esc_html($text) . '</p>';
    }

    private function renderNotice(string $notice): void
    {
        $message = match ($notice) {
            'updated' => \__('Administrator account alert settings were updated.', 'cerrojo-security-toolkit'),
            'unchanged' => \__('Administrator account alert settings were already in the requested state.', 'cerrojo-security-toolkit'),
            'invalid_recipients' => \__('Every recipient must be a valid email address. No change was made.', 'cerrojo-security-toolkit'),
            'recipient_required' => \__('Add at least one valid recipient before enabling alerts.', 'cerrojo-security-toolkit'),
            'invalid_request' => \__('The request was malformed or did not use POST. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_nonce' => \__('The request could not be verified. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_command' => \__('The requested administrator account alert target or command is not supported. No change was made.', 'cerrojo-security-toolkit'),
            'forbidden' => \__('You are not allowed to perform this action. No change was made.', 'cerrojo-security-toolkit'),
            'write_failed' => \__('WordPress could not save the administrator account alert settings. The prior state may remain.', 'cerrojo-security-toolkit'),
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
            'updated', 'accepted' => 'success',
            'unchanged' => 'info',
            'invalid_recipients', 'recipient_required', 'not_accepted', 'no_recipients' => 'warning',
            default => 'error',
        };
        echo '<div class="notice notice-' . \esc_attr($severity) . ' bastion-notice"><p>' . \esc_html($message) . '</p></div>';
    }

    private function redirect(string $notice): void
    {
        $url = ($this->adminUrl)('admin.php?page=' . FileEditorAdmin::PAGE_SLUG . '&tab=hardening&bastion_administrator_alert_notice=' . rawurlencode($notice) . '#bastion-administrator-account-alerts');
        ($this->safeRedirect)($url);
        ($this->terminate)();
    }
}
