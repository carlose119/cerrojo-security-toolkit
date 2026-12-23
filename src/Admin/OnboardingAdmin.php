<?php

declare(strict_types=1);

namespace BastionSecurityWP\Admin;

use BastionSecurityWP\Security\OnboardingPolicy;
use Closure;

/**
 * Admin panel section of the onboarding quick setup on the overview tab.
 *
 * Rendering is read-only: it reads the suggested set's current state and never
 * writes or deletes an option. The two commands (`apply`, `rollback`) are
 * capability gated, require the exact target, a command allowlist and an
 * operation-bound nonce, and rollback additionally requires the acknowledgement
 * checkbox, then follow the admin-post and redirect shape of the other mutating
 * panels.
 *
 * The copy states what the suggested set does and does not include, and what
 * the global rollback keeps, so nothing is claimed beyond what the policies do.
 */
final class OnboardingAdmin
{
    public const POST_ACTION = 'bastion_security_wp_onboarding';
    public const TARGET = 'onboarding';
    public const CAPABILITY = 'manage_options';
    public const NOTICE_QUERY = 'bastion_onboarding_notice';

    /** @var list<string> */
    private const COMMANDS = ['apply', 'rollback'];

    /** @var list<string> */
    private const APPLY_KEYS = ['file_editor_lock', 'login_protection', 'xmlrpc_pingback', 'security_headers_baseline'];

    /** @var list<string> */
    private const ROLLBACK_KEYS = [
        'file_editor_lock',
        'login_protection',
        'xmlrpc_pingback',
        'security_headers_baseline',
        'security_header_groups',
        'rest_route_controls',
        'administrator_account_alerts',
        'critical_settings_alerts',
        'plugin_activity_alerts',
        'file_integrity_alerts',
        'known_vulnerability_alerts',
        'webhook_channels',
    ];

    private Closure $currentUserCan;
    private Closure $verifyNonce;
    private Closure $nonceField;
    private Closure $adminUrl;
    private Closure $requestMethod;
    private Closure $safeRedirect;
    private Closure $terminate;

    public function __construct(
        private readonly OnboardingPolicy $policy,
        ?callable $currentUserCan = null,
        ?callable $verifyNonce = null,
        ?callable $nonceField = null,
        ?callable $adminUrl = null,
        ?callable $requestMethod = null,
        ?callable $safeRedirect = null,
        ?callable $terminate = null,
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

        if ($command === 'apply') {
            $this->redirectToken('apply', 'applied', $this->policy->applySuggested());

            return;
        }

        if (($post['acknowledgement'] ?? null) !== '1') {
            $this->redirect('acknowledgement_required');

            return;
        }

        $this->redirectToken('rollback', 'changed', $this->policy->rollbackAll());
    }

    /** @param array<string, mixed> $result */
    private function redirectToken(string $command, string $changedKey, array $result): void
    {
        $failed = (int) ($result['failed'] ?? 0);
        $token = \sprintf(
            '%s_%d_%d_%d',
            $command,
            (int) ($result[$changedKey] ?? 0),
            (int) ($result['unchanged'] ?? 0),
            $failed,
        );
        $failedKeys = self::failedKeys($result, $command);
        if ($failed > 0 && $failedKeys !== []) {
            $token .= '_' . implode('-', $failedKeys);
        }

        $this->redirect($token);
    }

    /**
     * The keys of the operations the run reports as failed. Apply validates
     * its keys against the suggested set; rollback against every control the
     * plugin owns. The success classification comes from the policy's shared
     * closed map of known success codes, so an unknown code is a failure in
     * both layers.
     *
     * @param array<string, mixed> $result
     * @param string $command
     * @return list<string>
     */
    private static function failedKeys(array $result, string $command): array
    {
        $allowedKeys = $command === 'apply' ? self::APPLY_KEYS : self::ROLLBACK_KEYS;
        $results = is_array($result['results'] ?? null) ? $result['results'] : [];
        $failed = [];
        foreach ($results as $key => $code) {
            if (! is_string($key) || ! is_string($code)) {
                continue;
            }
            if (isset(OnboardingPolicy::SUCCESS_CODES[$code])) {
                continue;
            }
            if (! in_array($key, $allowedKeys, true)) {
                continue;
            }
            $failed[] = $key;
        }

        return $failed;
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

        $action = ($this->adminUrl)('admin-post.php');

        echo '<section id="bastion-onboarding" class="bastion-tools bastion-onboarding">';
        echo '<div class="bastion-card bastion-card--tool">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-admin-generic"></span></span><h2>' . \esc_html__('Quick setup', 'cerrojo-security-toolkit') . '</h2></div>';
        $this->renderNotice($notice);
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Diagnostics come first: review the Cerrojo diagnostics below before changing anything, and only turn on a control you understand.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('The suggested safe configuration only turns on reversible controls: the WordPress file editor lock, Login Protection, XML-RPC Pingback Protection and the HTTP security header baseline. Each one can be turned off again from its own panel or with the global rollback. Alert delivery tools, webhook channels, REST route blocking, the file change tripwire and the known-vulnerability daily check are left to the administrator: they need recipients, endpoints or rules only you can decide.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';

        $this->renderSuggestedList();
        $this->renderApplyForm($action);
        $this->renderRollbackForm($action);
        echo '</section>';
    }

    private function renderSuggestedList(): void
    {
        $suggested = $this->policy->suggested();

        echo '<div class="bastion-card bastion-onboarding-suggested">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-shield-alt"></span></span><h3>' . \esc_html__('Suggested safe configuration', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<div class="bastion-table-wrap"><table class="bastion-table bastion-onboarding-suggested-table"><thead><tr><th scope="col">' . \esc_html__('Control', 'cerrojo-security-toolkit') . '</th><th scope="col">' . \esc_html__('Current state', 'cerrojo-security-toolkit') . '</th></tr></thead><tbody>';
        foreach ($suggested as $item) {
            if (! is_array($item)) {
                continue;
            }
            $key = is_string($item['key'] ?? null) ? $item['key'] : '';
            $label = is_string($item['label'] ?? null) ? $item['label'] : '';
            $enabled = ($item['enabled'] ?? false) === true;
            echo '<tr data-control="' . \esc_attr($key) . '"><th scope="row">' . \esc_html($label) . '</th><td>' . $this->pill($enabled) . '</td></tr>';
        }
        echo '</tbody></table></div>';
        echo '</div>';
    }

    private function renderApplyForm(string $action): void
    {
        echo '<div class="bastion-card bastion-form-card bastion-onboarding-apply">';
        echo '<h3>' . \esc_html__('Apply suggested safe configuration', 'cerrojo-security-toolkit') . '</h3>';
        echo '<p class="description">' . \esc_html__('Turns on only the suggested controls above that are still disabled; controls that are already enabled are left as they are. Nothing outside the suggested set is changed.', 'cerrojo-security-toolkit') . '</p>';
        echo '<form class="bastion-form-row" method="post" action="' . \esc_url($action) . '">';
        $this->hiddenFields('apply');
        \submit_button(\esc_html__('Apply suggested safe configuration', 'cerrojo-security-toolkit'), 'primary');
        echo '</form>';
        echo '</div>';
    }

    private function renderRollbackForm(string $action): void
    {
        echo '<div class="bastion-card bastion-form-card bastion-onboarding-rollback">';
        echo '<h3>' . \esc_html__('Roll back all Cerrojo controls', 'cerrojo-security-toolkit') . '</h3>';
        echo '<p class="description">' . \esc_html__('Rollback disables every Cerrojo control on this site: the file editor lock, Login Protection, XML-RPC Pingback Protection, the security headers baseline and every optional header group, REST route blocks, the alert delivery tools, the file change tripwire, the known-vulnerability daily check and its scheduled event, and webhook channels. Recipients, watched surfaces, baselines, stored results and metrics are kept, and no option is deleted. It never touches WordPress core, other files or other plugins.', 'cerrojo-security-toolkit') . '</p>';
        echo '<form class="bastion-form-row" method="post" action="' . \esc_url($action) . '">';
        $this->hiddenFields('rollback');
        echo '<label class="bastion-checkbox"><input type="checkbox" name="acknowledgement" value="1"> ' . \esc_html__('I understand that rolling back disables every Cerrojo control on this site, including controls I enabled myself, while recipients, baselines and stored results are kept.', 'cerrojo-security-toolkit') . '</label>';
        \submit_button(\esc_html__('Roll back all Cerrojo controls', 'cerrojo-security-toolkit'), 'secondary');
        echo '</form>';
        echo '</div>';
    }

    private function hiddenFields(string $command): void
    {
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr(self::TARGET) . '">';
        echo '<input type="hidden" name="command" value="' . \esc_attr($command) . '">';
        echo ($this->nonceField)(self::nonceAction($command));
    }

    private function pill(bool $enabled): string
    {
        return '<span class="bastion-pill bastion-pill--' . ($enabled ? 'good' : 'neutral') . '">'
            . ($enabled ? \esc_html__('Enabled', 'cerrojo-security-toolkit') : \esc_html__('Disabled', 'cerrojo-security-toolkit'))
            . '</span>';
    }

    private function renderNotice(string $notice): void
    {
        $resolved = $this->notice($notice);
        if ($resolved === null) {
            return;
        }

        echo '<div class="notice notice-' . \esc_attr($resolved['severity']) . ' bastion-notice"><p>' . \esc_html($resolved['message']) . '</p></div>';
    }

    /** @return array{message: string, severity: string}|null */
    private function notice(string $notice): ?array
    {
        if (preg_match('/^(apply|rollback)_([0-9]{1,6})_([0-9]{1,6})_([0-9]{1,6})(?:_([a-z0-9_\-]+))?$/D', $notice, $matches) === 1) {
            $command = $matches[1];
            $first = (int) $matches[2];
            $second = (int) $matches[3];
            $failed = (int) $matches[4];
            $failedKeys = [];
            if (isset($matches[5]) && $matches[5] !== '') {
                if ($failed === 0) {
                    return null;
                }
                $allowedKeys = $command === 'apply' ? self::APPLY_KEYS : self::ROLLBACK_KEYS;
                foreach (explode('-', $matches[5]) as $key) {
                    if (! in_array($key, $allowedKeys, true)) {
                        return null;
                    }
                    $failedKeys[] = $key;
                }
            }
            $severity = $failed > 0 ? 'warning' : 'success';

            if ($command === 'apply') {
                $message = \sprintf(
                    \__('Suggested configuration: %1$d of %2$d controls applied, %3$d unchanged, %4$d failed. Nothing outside the suggested set was changed; a control that failed keeps its prior state.', 'cerrojo-security-toolkit'),
                    $first,
                    $first + $second + $failed,
                    $second,
                    $failed,
                );
            } else {
                $message = \sprintf(
                    \__('Rollback: %1$d changed, %2$d unchanged, %3$d failed. Recipients, watched surfaces, baselines, stored results and every stored option were kept; a control that failed keeps its prior state.', 'cerrojo-security-toolkit'),
                    $first,
                    $second,
                    $failed,
                );
            }

            if ($failedKeys !== []) {
                $labels = [];
                foreach ($failedKeys as $key) {
                    $label = self::controlLabel($key);
                    if ($label !== null) {
                        $labels[] = $label;
                    }
                }
                if ($labels !== []) {
                    $message .= ' ' . \sprintf(
                        \__('Failed controls: %s.', 'cerrojo-security-toolkit'),
                        implode(', ', $labels),
                    );
                }
            }

            return ['message' => $message, 'severity' => $severity];
        }

        $message = match ($notice) {
            'acknowledgement_required' => \__('Confirm the acknowledgement before rolling back. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_request' => \__('The request was malformed or did not use POST. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_nonce' => \__('The request could not be verified. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_command' => \__('The requested onboarding command is not supported. No change was made.', 'cerrojo-security-toolkit'),
            'forbidden' => \__('You are not allowed to perform this action. No change was made.', 'cerrojo-security-toolkit'),
            default => null,
        };
        if ($message === null) {
            return null;
        }

        return [
            'message' => $message,
            'severity' => $notice === 'acknowledgement_required' ? 'warning' : 'error',
        ];
    }

    private static function controlLabel(string $key): ?string
    {
        return match ($key) {
            'file_editor_lock' => \__('WordPress file editor lock', 'cerrojo-security-toolkit'),
            'login_protection' => \__('Login Protection', 'cerrojo-security-toolkit'),
            'xmlrpc_pingback' => \__('XML-RPC Pingback Protection', 'cerrojo-security-toolkit'),
            'security_headers_baseline' => \__('HTTP security header baseline', 'cerrojo-security-toolkit'),
            'security_header_groups' => \__('Optional HTTP security header groups', 'cerrojo-security-toolkit'),
            'rest_route_controls' => \__('REST Route Controls', 'cerrojo-security-toolkit'),
            'administrator_account_alerts' => \__('Administrator account alerts', 'cerrojo-security-toolkit'),
            'critical_settings_alerts' => \__('URL Change Alerts', 'cerrojo-security-toolkit'),
            'plugin_activity_alerts' => \__('Plugin activity email alerts', 'cerrojo-security-toolkit'),
            'file_integrity_alerts' => \__('File change tripwire', 'cerrojo-security-toolkit'),
            'known_vulnerability_alerts' => \__('Known vulnerability alerts', 'cerrojo-security-toolkit'),
            'webhook_channels' => \__('Webhook channels', 'cerrojo-security-toolkit'),
            default => null,
        };
    }

    private function redirect(string $notice): void
    {
        $url = ($this->adminUrl)('admin.php?page=' . FileEditorAdmin::PAGE_SLUG . '&tab=overview&' . self::NOTICE_QUERY . '=' . rawurlencode($notice) . '#bastion-onboarding');
        ($this->safeRedirect)($url);
        ($this->terminate)();
    }
}
