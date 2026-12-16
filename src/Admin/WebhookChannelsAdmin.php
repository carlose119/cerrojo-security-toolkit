<?php

declare(strict_types=1);

namespace BastionSecurityWP\Admin;

use BastionSecurityWP\Security\WebhookChannelsPolicy;
use Closure;

/**
 * Admin panel section for outbound webhook channels.
 *
 * Three commands (save, test, clear), capability gated and verified against a
 * command-bound nonce before any mutation, following the same admin-post and
 * PRG shape as the other tools. Rendering is read-only and never echoes a
 * stored target or credential: only per-type counts, the bounded last
 * delivery record and honest limits are shown.
 */
final class WebhookChannelsAdmin
{
    public const POST_ACTION = 'bastion_security_wp_webhook_channels';
    public const TARGET = 'webhook_channels';
    public const NOTICE_QUERY = 'bastion_webhook_channels_notice';
    private const CAPABILITY = 'manage_options';

    /** @var list<string> */
    private const COMMANDS = ['save', 'test', 'clear'];

    private Closure $currentUserCan;
    private Closure $verifyNonce;
    private Closure $nonceField;
    private Closure $adminUrl;
    private Closure $requestMethod;
    private Closure $safeRedirect;
    private Closure $terminate;
    private Closure $formatDate;

    public function __construct(
        private readonly WebhookChannelsPolicy $policy,
        ?callable $currentUserCan = null,
        ?callable $verifyNonce = null,
        ?callable $nonceField = null,
        ?callable $adminUrl = null,
        ?callable $requestMethod = null,
        ?callable $safeRedirect = null,
        ?callable $terminate = null,
        ?callable $formatDate = null,
    ) {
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
        $this->formatDate = Closure::fromCallable($formatDate ?? static fn (int $timestamp): string => \function_exists('wp_date')
            ? (string) \wp_date('Y-m-d H:i', $timestamp)
            : \gmdate('Y-m-d H:i', $timestamp));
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
            $this->redirect($this->policy->sendTest());

            return;
        }

        if ($command === 'clear') {
            if (($post['acknowledgement'] ?? null) !== '1') {
                $this->redirect('acknowledgement_required');

                return;
            }

            $result = $this->policy->setConfiguration(false, '');
            $this->redirect($result === 'saved' ? 'cleared' : $result);

            return;
        }

        $enabledValue = $post['enabled'] ?? null;
        $channels = $post['channels'] ?? null;
        if (($enabledValue !== null && $enabledValue !== '1') || ! is_string($channels)) {
            $this->redirect('invalid_request');

            return;
        }

        if (self::hasNonEmptyLine($channels)) {
            $this->redirect($this->policy->setConfiguration($enabledValue === '1', $channels));

            return;
        }

        $this->redirect($this->policy->setEnabled($enabledValue === '1'));
    }

    public function handleRequest(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- handle() verifies capability, target, command, and the operation-bound nonce before mutation.
        $post = $_POST;
        if (is_string($post['_wpnonce'] ?? null)) {
            $post['_wpnonce'] = \sanitize_text_field(\wp_unslash($post['_wpnonce']));
        }
        if (is_string($post['channels'] ?? null)) {
            $post['channels'] = \wp_unslash($post['channels']);
        }

        $this->handle($post);
    }

    public function renderToolSection(string $notice = ''): void
    {
        if (! ($this->currentUserCan)(self::CAPABILITY)) {
            return;
        }

        $state = $this->policy->state();
        $counts = $this->policy->describe();
        $last = $this->policy->lastDelivery();
        $action = \esc_url(($this->adminUrl)('admin-post.php'));

        echo '<section id="bastion-webhook-channels" class="bastion-tools bastion-webhook-channels">';
        echo '<div class="bastion-card bastion-card--tool">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-admin-site-alt3"></span></span><h2>' . \esc_html__('Webhook channels', 'cerrojo-security-toolkit') . '</h2><span class="bastion-pill bastion-pill--' . ($state['enabled'] ? 'good' : 'neutral') . '">' . ($state['enabled'] ? \esc_html__('Enabled', 'cerrojo-security-toolkit') : \esc_html__('Disabled', 'cerrojo-security-toolkit')) . '</span></div>';
        $this->renderNotice($notice);
        echo '<p class="bastion-card-subtitle">' . \esc_html__('This opt-in, per-site tool delivers alert-tool events and tripwire findings to Slack, Discord, Telegram and a generic JSON endpoint you configure. No endpoint or credential is preconfigured.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Each alert makes one POST attempt per channel with a 10 s timeout and no retries. A 2xx answer means the endpoint accepted the request, not that a person read it. Payloads carry the event summary and may include file paths. Endpoints and tokens are counted per type and are never displayed. Nothing is sent while disabled.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('A single webhook run shares a 15 s total time budget across its channels: a channel that cannot start with at least one second left makes no request and is counted as failed. The recorded outcome is what this server observed at that time; nothing is retried; a 2xx answer is acceptance, not reading.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(
            \__('Configured channels: Slack: %1$d, Discord: %2$d, Telegram: %3$d, JSON: %4$d. Endpoints and tokens are counted but never displayed.', 'cerrojo-security-toolkit'),
            $counts['slack'],
            $counts['discord'],
            $counts['telegram'],
            $counts['json'],
        )) . '</p>';
        if ($last !== null) {
            echo '<p class="bastion-card-subtitle bastion-webhook-channels-last-delivery">' . \esc_html(\sprintf(
                \__('Last automatic webhook delivery: %1$s — outcome %2$s, sent %3$d, failed %4$d.', 'cerrojo-security-toolkit'),
                (string) ($this->formatDate)($last['at']),
                $last['outcome'],
                $last['sent'],
                $last['failed'],
            )) . '</p>';
        } else {
            echo '<p class="bastion-card-subtitle bastion-webhook-channels-last-delivery">' . \esc_html__('No automatic webhook delivery has been recorded yet.', 'cerrojo-security-toolkit') . '</p>';
        }
        echo '</div>';

        echo '<div class="bastion-card bastion-form-card">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-share"></span></span><h3>' . \esc_html__('Channel settings', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<form class="bastion-form-row" method="post" action="' . $action . '">';
        $this->hiddenFields('save');
        echo '<fieldset><legend class="screen-reader-text">' . \esc_html__('Webhook channel settings', 'cerrojo-security-toolkit') . '</legend>';
        echo '<label class="bastion-checkbox"><input type="checkbox" name="enabled" value="1"' . ($state['enabled'] ? ' checked' : '') . '> ' . \esc_html__('Enable webhook channels', 'cerrojo-security-toolkit') . '</label>';
        echo '<p><label for="bastion-webhook-channels-lines"><strong>' . \esc_html__('Channels', 'cerrojo-security-toolkit') . '</strong></label></p>';
        echo '<textarea id="bastion-webhook-channels-lines" name="channels" rows="6" class="large-text" aria-describedby="bastion-webhook-channels-lines-help"></textarea>';
        echo '<p id="bastion-webhook-channels-lines-help" class="description">' . \esc_html__('One channel per line: type | target | credential. Types: slack, discord, telegram, json. The credential is the Telegram bot token and is empty for the other types. Channel targets must use https. At most 8 channels; blank lines are ignored and fields are trimmed. Saving with at least one channel line replaces the whole list; leaving it empty keeps the stored channels and only applies the enable checkbox. Use the clear form to erase stored channels. Saved endpoints and tokens are never displayed here.', 'cerrojo-security-toolkit') . '</p>';
        echo '<div class="bastion-form-actions">';
        \submit_button(\esc_html__('Save webhook channel settings', 'cerrojo-security-toolkit'));
        echo '</div></fieldset></form>';

        echo '<div class="bastion-form-row">';
        echo '<form method="post" action="' . $action . '">';
        $this->hiddenFields('test');
        echo '<div class="bastion-form-actions">';
        \submit_button(\esc_html__('Send test', 'cerrojo-security-toolkit'), 'secondary');
        echo '</div></form>';
        echo '<p class="description">' . \esc_html__('Sends one test message (event test) to every saved channel and reports the outcome. It saves nothing, and nothing is sent while disabled.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';
        echo '</div>';

        echo '<div class="bastion-card bastion-form-card bastion-webhook-channels-clear">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-trash"></span></span><h3>' . \esc_html__('Clear stored webhook channels', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<p class="description">' . \esc_html__('Clearing removes every stored channel and disables webhook delivery. Stored endpoints and tokens are not displayed and cannot be recovered after clearing.', 'cerrojo-security-toolkit') . '</p>';
        echo '<form class="bastion-form-row" method="post" action="' . $action . '">';
        $this->hiddenFields('clear');
        echo '<label class="bastion-checkbox"><input type="checkbox" name="acknowledgement" value="1"> ' . \esc_html__('I understand that clearing removes every stored webhook channel and disables webhook delivery.', 'cerrojo-security-toolkit') . '</label>';
        echo '<div class="bastion-form-actions">';
        \submit_button(\esc_html__('Clear stored webhook channels', 'cerrojo-security-toolkit'), 'secondary');
        echo '</div></form>';
        echo '</div>';
        echo '</section>';
    }

    private static function hasNonEmptyLine(string $lines): bool
    {
        $parts = preg_split('/\r\n|\r|\n/', $lines);
        if (! is_array($parts)) {
            return false;
        }

        foreach ($parts as $line) {
            if (trim($line) !== '') {
                return true;
            }
        }

        return false;
    }

    private function hiddenFields(string $command): void
    {
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr(self::TARGET) . '">';
        echo '<input type="hidden" name="command" value="' . \esc_attr($command) . '">';
        echo ($this->nonceField)(self::nonceAction($command));
    }

    private function renderNotice(string $notice): void
    {
        $message = match ($notice) {
            'saved' => \__('Webhook channel settings were saved. The stored channel list was replaced; configured endpoints and tokens are counted per type and are never displayed.', 'cerrojo-security-toolkit'),
            'updated' => \__('Webhook channel settings were updated. The stored channel list was kept because the channels textarea was empty.', 'cerrojo-security-toolkit'),
            'cleared' => \__('Webhook channels were cleared and delivery was disabled. No stored endpoint or token remains.', 'cerrojo-security-toolkit'),
            'unchanged' => \__('Webhook channel settings were already in the requested state.', 'cerrojo-security-toolkit'),
            'acknowledgement_required' => \__('Confirm the acknowledgement before clearing the webhook channels. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_channels' => \__('Every webhook channel line must be valid (type | target | credential). No change was made.', 'cerrojo-security-toolkit'),
            'write_failed' => \__('WordPress could not save the webhook channel settings. The prior state may remain.', 'cerrojo-security-toolkit'),
            'disabled' => \__('Webhook channels are disabled, so no test message was sent. Nothing is sent while disabled.', 'cerrojo-security-toolkit'),
            'no_channels' => \__('No webhook channel is saved, so no test message was sent. Add and save at least one valid channel first.', 'cerrojo-security-toolkit'),
            'sent' => \__('Test webhook: every configured channel answered with a 2xx status. A 2xx answer means the endpoint accepted the request, not that a person read it.', 'cerrojo-security-toolkit'),
            'partial' => \__('Test webhook: some configured channels answered with a 2xx status and others failed. A 2xx answer means the endpoint accepted the request, not that a person read it.', 'cerrojo-security-toolkit'),
            'failed' => \__('Test webhook: no configured channel answered with a 2xx status. The request was not accepted; no retry is attempted.', 'cerrojo-security-toolkit'),
            'invalid_request' => \__('The request was malformed or did not use POST. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_nonce' => \__('The request could not be verified. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_command' => \__('The requested webhook channel target or command is not supported. No change was made.', 'cerrojo-security-toolkit'),
            'forbidden' => \__('You are not allowed to perform this action. No change was made.', 'cerrojo-security-toolkit'),
            default => null,
        };
        if ($message === null) {
            return;
        }

        $severity = match ($notice) {
            'saved', 'updated', 'cleared', 'sent' => 'success',
            'unchanged', 'disabled' => 'info',
            'acknowledgement_required', 'invalid_channels', 'partial', 'no_channels' => 'warning',
            default => 'error',
        };
        echo '<div class="notice notice-' . \esc_attr($severity) . ' bastion-notice"><p>' . \esc_html($message) . '</p></div>';
    }

    private function redirect(string $notice): void
    {
        $url = ($this->adminUrl)('admin.php?page=' . FileEditorAdmin::PAGE_SLUG . '&tab=hardening&' . self::NOTICE_QUERY . '=' . rawurlencode($notice) . '#bastion-webhook-channels');
        ($this->safeRedirect)($url);
        ($this->terminate)();
    }
}
