<?php

declare(strict_types=1);

namespace BastionSecurityWP\Admin;

use BastionSecurityWP\Security\HeaderResponseVerifier;
use BastionSecurityWP\Security\HeaderSnippetExporter;
use BastionSecurityWP\Security\SecurityHeadersPolicy;
use Closure;
use Throwable;

final class SecurityHeadersAdmin
{
    public const NONCE_ACTION = 'bastion_security_wp_security_headers';
    public const SELECTED_NONCE_ACTION = 'bastion_security_wp_security_headers_selected';
    public const DISABLE_ALL_NONCE_ACTION = 'bastion_security_wp_security_headers_disable_all';
    public const VERIFY_NONCE_ACTION = 'bastion_security_wp_security_headers_verify';
    public const POST_ACTION = 'bastion_security_wp_security_headers';
    public const NOTICE_QUERY = 'bastion_notice';
    public const LAST_VERIFICATION_OPTION = 'bastion_security_wp_security_headers_last_verification';
    private const CAPABILITY = 'manage_options';

    /** @var list<string> */
    private const HIGH_IMPACT_GROUPS = [
        'framing',
        'browser_capabilities',
        'mixed_content_upgrade',
        'hsts_trial',
        'opener_isolation',
        'resource_isolation',
    ];

    /** @var array<string, list<string>> */
    private const POLICY_SECTIONS = [
        'Conservative baseline' => ['baseline'],
        'Compatibility restrictions' => ['framing', 'browser_capabilities', 'legacy_cross_domain'],
        'Transport/content upgrade' => ['mixed_content_upgrade', 'hsts_trial'],
        'Cross-origin isolation' => ['opener_isolation', 'resource_isolation'],
    ];

    private Closure $currentUserCan;
    private Closure $verifyNonce;
    private Closure $safeRedirect;
    private Closure $adminUrl;
    private Closure $terminate;
    private Closure $hstsReady;
    private HeaderResponseVerifier $verifier;
    private Closure $readLastVerification;
    private Closure $writeLastVerification;
    private Closure $formatDate;

    public function __construct(
        private readonly SecurityHeadersPolicy $policy,
        ?callable $currentUserCan = null,
        ?callable $verifyNonce = null,
        ?callable $safeRedirect = null,
        ?callable $adminUrl = null,
        ?callable $terminate = null,
        ?callable $hstsReady = null,
        ?callable $readLastVerification = null,
        ?callable $writeLastVerification = null,
        ?callable $formatDate = null,
        ?HeaderResponseVerifier $verifier = null,
    ) {
        $this->currentUserCan = Closure::fromCallable($currentUserCan ?? static fn (string $capability): bool => \current_user_can($capability));
        $this->verifyNonce = Closure::fromCallable($verifyNonce ?? static fn (string $nonce, string $action): bool => (bool) \wp_verify_nonce($nonce, $action));
        $this->safeRedirect = Closure::fromCallable($safeRedirect ?? static fn (string $url): bool => \wp_safe_redirect($url));
        $this->adminUrl = Closure::fromCallable($adminUrl ?? static fn (string $path): string => \admin_url($path));
        $this->terminate = Closure::fromCallable($terminate ?? static function (): never {
            exit;
        });
        $this->hstsReady = Closure::fromCallable($hstsReady ?? self::observeHstsReadiness(...));
        $this->verifier = $verifier ?? new HeaderResponseVerifier();
        $this->readLastVerification = Closure::fromCallable($readLastVerification ?? static fn (): mixed => \get_option(self::LAST_VERIFICATION_OPTION, null));
        $this->writeLastVerification = Closure::fromCallable($writeLastVerification ?? static fn (array $record): bool => \update_option(self::LAST_VERIFICATION_OPTION, $record));
        $this->formatDate = Closure::fromCallable($formatDate ?? static fn (int $timestamp): string => (string) \wp_date('Y-m-d H:i', $timestamp));
    }

    /** @param array<string, mixed> $post */
    public function handle(array $post): void
    {
        if (! ($this->currentUserCan)(self::CAPABILITY)) {
            $this->redirect('forbidden');

            return;
        }

        $command = $post['command'] ?? null;

        if (! is_string($command) || ! in_array($command, ['enable', 'disable', 'enable_selected', 'disable_selected', 'disable_all', 'verify'], true)) {
            $this->redirect('invalid_command');

            return;
        }

        if ($command === 'verify') {
            $this->handleVerify($post);

            return;
        }

        if (in_array($command, ['enable_selected', 'disable_selected'], true)) {
            $this->handleSelected($post, $command === 'enable_selected');

            return;
        }

        if ($command === 'disable_all') {
            if (! $this->hasValidNonce($post, self::DISABLE_ALL_NONCE_ACTION)) {
                $this->redirect('invalid_nonce');

                return;
            }

            $groupsResult = $this->policy->disableAllGroups();
            $baselineResult = $this->policy->setEnabled(false);
            $this->redirect($this->combineResults([$groupsResult, $baselineResult]));

            return;
        }

        $target = $post['target'] ?? 'baseline';

        if (! is_string($target) || ! in_array($target, ['baseline', 'group'], true)) {
            $this->redirect('invalid_target');

            return;
        }

        $group = null;
        $nonceAction = self::NONCE_ACTION;

        if ($target === 'group') {
            $candidate = $post['group'] ?? null;
            if (! is_string($candidate) || ! array_key_exists($candidate, SecurityHeadersPolicy::groupDefinitions())) {
                $this->redirect('invalid_group');

                return;
            }

            $group = $candidate;
            $nonceAction = self::NONCE_ACTION . ':group:' . $group;
        }

        if (! $this->hasValidNonce($post, $nonceAction)) {
            $this->redirect('invalid_nonce');

            return;
        }

        $enable = $command === 'enable';

        if ($target === 'baseline') {
            $this->redirect($this->policy->setEnabled($enable));

            return;
        }

        if ($enable && in_array($group, self::HIGH_IMPACT_GROUPS, true) && ($post['acknowledgement'] ?? null) !== '1') {
            $this->redirect('acknowledgement_required');

            return;
        }

        if ($enable && $group === 'hsts_trial' && ! $this->isHstsReady()) {
            $this->redirect('hsts_not_ready');

            return;
        }

        $this->redirect($this->policy->setGroupEnabled((string) $group, $enable));
    }

    public function handleRequest(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- handle() verifies capability and the command-, target-, or selection-bound nonce before mutation.
        $post = $_POST;
        if (is_string($post['_wpnonce'] ?? null)) {
            $post['_wpnonce'] = \sanitize_text_field(\wp_unslash($post['_wpnonce']));
        }

        $this->handle($post);
    }

    public function renderToolSection(string $notice = ''): void
    {
        $baselineEnabled = $this->policy->isEnabled();
        $states = $this->policy->groupStates();

        echo '<section id="bastion-header-actions" class="bastion-tools bastion-header-tool">';
        echo '<div class="bastion-card bastion-card--tool">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-lock"></span></span><h2>' . \esc_html__('HTTP security header policies', 'cerrojo-security-toolkit') . '</h2></div>';
        $this->renderNotice($notice);
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Choose only the policies you intend to change, review their exact values and risks, then apply one selected action.', 'cerrojo-security-toolkit') . '</p>';
        echo '<div class="notice notice-warning inline bastion-notice bastion-callout bastion-callout--warn"><p><strong>' . \esc_html__('High-impact policies can break embedding, browser features, resources, transport, or', 'cerrojo-security-toolkit') . ' ' . \esc_html('cross-origin') . ' ' . \esc_html__('workflows.', 'cerrojo-security-toolkit') . '</strong> ' . \esc_html__('Enabling any high-impact selection requires the aggregate acknowledgement below.', 'cerrojo-security-toolkit') . '</p></div>';
        echo '</div>';
        $this->renderServerSnippets();
        $this->renderVerificationSection();
        $this->renderBatchForm($baselineEnabled, $states);

        echo '<h3>' . \esc_html__('Individual controls', 'cerrojo-security-toolkit') . '</h3>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Use these controls when you want to change and verify one policy at a time.', 'cerrojo-security-toolkit') . '</p>';
        $this->renderIndividualBaseline($baselineEnabled);

        foreach (SecurityHeadersPolicy::groupDefinitions() as $group => $definition) {
            $this->renderIndividualGroup($group, $definition, $states[$group]);
        }

        echo '<div class="bastion-card bastion-header-omissions">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-visibility"></span></span><h3>' . \esc_html__('Coverage and intentional omissions', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('This is a safe-intent policy set, not byte-for-byte parity with the reference plugin. Cerrojo follows safe intent rather than byte parity.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Cerrojo only adds missing header names on eligible front-end responses. Existing names are matched case-insensitively; external spelling, values, and order remain unchanged.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p>' . \esc_html__('Coverage is limited to the', 'cerrojo-security-toolkit') . ' <code>' . \esc_html('wp_headers') . '</code> ' . \esc_html__('path used by standard front-end responses. Verify wp-admin, wp-login, REST, redirects, static files, cache responses, and every CDN or proxy edge separately.', 'cerrojo-security-toolkit') . '</p>';
        echo '<ul>';
        echo '<li>' . \esc_html__('No global', 'cerrojo-security-toolkit') . ' <code>' . \esc_html('Access-Control-Allow-*') . '</code> ' . \esc_html__('headers without an explicit allowed-origin contract.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('No COOP', 'cerrojo-security-toolkit') . ' <code>' . \esc_html('unsafe-none') . '</code> ' . \esc_html__('or CORP', 'cerrojo-security-toolkit') . ' <code>' . \esc_html('cross-origin') . '</code> ' . \esc_html__('values because they add no meaningful isolation.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('No HSTS', 'cerrojo-security-toolkit') . ' <code>' . \esc_html('includeSubDomains') . '</code> ' . \esc_html__('or', 'cerrojo-security-toolkit') . ' <code>' . \esc_html('preload') . '</code> ' . \esc_html__('directives in trial mode.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('No CSP', 'cerrojo-security-toolkit') . ' <code>' . \esc_html('Report-Only') . '</code> ' . \esc_html__('policy without a configured reporting endpoint.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('No deprecated headers.', 'cerrojo-security-toolkit') . '</li>';
        echo '</ul></div>';
        $this->renderDisableAllForm();
        echo '</section>';
    }

    /** @param array<string, bool> $states */
    private function renderBatchForm(bool $baselineEnabled, array $states): void
    {
        echo '<form class="bastion-header-batch" method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';

        echo '<div class="bastion-policy-grid">';
        foreach (self::POLICY_SECTIONS as $legend => $policyIds) {
            echo '<fieldset class="bastion-card bastion-policy-card"><legend>' . \wp_kses_post($this->translatedSectionLegend($legend)) . '</legend>';
            foreach ($policyIds as $policyId) {
                if ($policyId === 'baseline') {
                    $this->renderPolicyCheckbox(
                        'baseline',
                        \esc_html__('Baseline', 'cerrojo-security-toolkit'),
                        $baselineEnabled,
                        \esc_html('X-Content-Type-Options') . ': ' . \esc_html('nosniff') . '; ' . \esc_html('Referrer-Policy') . ': ' . \esc_html('strict-origin-when-cross-origin'),
                        \esc_html__('Low-risk defaults, but final delivery still depends on the serving path.', 'cerrojo-security-toolkit'),
                    );
                    continue;
                }

                $definition = SecurityHeadersPolicy::groupDefinitions()[$policyId];
                $this->renderPolicyCheckbox(
                    $policyId,
                    $this->translatedGroupLabel($policyId),
                    $states[$policyId],
                    \esc_html($definition['header']) . ': ' . \esc_html($definition['value']),
                    $this->translatedGroupRisk($policyId),
                );
            }
            echo '</fieldset>';
        }
        echo '</div>';

        echo '<label class="bastion-header-acknowledgement bastion-checkbox"><input type="checkbox" name="acknowledgement" value="1"> ' . \esc_html__('I acknowledge that selected high-impact policies can break site behavior and I have validated a rollback path.', 'cerrojo-security-toolkit') . '</label>';
        \wp_nonce_field(self::SELECTED_NONCE_ACTION);
        echo '<div class="bastion-header-batch-bar">';
        echo '<button type="submit" class="button button-primary" name="command" value="enable_selected">' . \esc_html__('Enable selected', 'cerrojo-security-toolkit') . '</button> ';
        echo '<button type="submit" class="button" name="command" value="disable_selected">' . \esc_html__('Disable selected', 'cerrojo-security-toolkit') . '</button>';
        echo '</div></form>';
    }

    private function renderPolicyCheckbox(string $id, string $label, bool $enabled, string $policy, string $risk): void
    {
        echo '<label class="bastion-header-choice"><input type="checkbox" name="groups[]" value="' . \esc_attr($id) . '"> ';
        echo '<span><strong>' . \wp_kses_post($label) . '</strong> <span class="bastion-header-state bastion-pill bastion-pill--' . ($enabled ? 'good' : 'neutral') . '">' . ($enabled ? \esc_html__('Enabled', 'cerrojo-security-toolkit') : \esc_html__('Disabled', 'cerrojo-security-toolkit')) . '</span>';
        echo '<code class="bastion-mono">' . \wp_kses_post($policy) . '</code><span>' . \wp_kses_post($risk) . '</span></span></label>';
    }

    private function renderIndividualBaseline(bool $enabled): void
    {
        echo '<div class="bastion-card bastion-header-group">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-shield"></span></span><h4>' . \esc_html__('Conservative baseline', 'cerrojo-security-toolkit') . '</h4></div>';
        echo '<p><code class="bastion-mono">' . \esc_html('X-Content-Type-Options') . ': ' . \esc_html('nosniff') . '</code><br><code class="bastion-mono">' . \esc_html('Referrer-Policy') . ': ' . \esc_html('strict-origin-when-cross-origin') . '</code></p>';
        echo '<p><strong>' . \esc_html__('Status:', 'cerrojo-security-toolkit') . '</strong> <span class="bastion-pill bastion-pill--' . ($enabled ? 'good' : 'neutral') . '">' . ($enabled ? \esc_html__('Enabled', 'cerrojo-security-toolkit') : \esc_html__('Disabled', 'cerrojo-security-toolkit')) . '</span></p>';
        $this->renderForm('baseline', null, $enabled ? 'disable' : 'enable', $enabled ? \esc_html__('Disable security header baseline', 'cerrojo-security-toolkit') : \esc_html__('Enable security header baseline', 'cerrojo-security-toolkit'), false);
        echo '</div>';
    }

    /** @param array{header: string, value: string} $definition */
    private function renderIndividualGroup(string $group, array $definition, bool $enabled): void
    {
        echo '<div class="bastion-card bastion-header-group">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-shield"></span></span><h4>' . \wp_kses_post($this->translatedGroupLabel($group)) . '</h4></div>';
        echo '<p><strong>' . \esc_html__('Status:', 'cerrojo-security-toolkit') . '</strong> <span class="bastion-pill bastion-pill--' . ($enabled ? 'good' : 'neutral') . '">' . ($enabled ? \esc_html__('Enabled', 'cerrojo-security-toolkit') : \esc_html__('Disabled', 'cerrojo-security-toolkit')) . '</span></p>';
        echo '<p><code class="bastion-mono">' . \esc_html($definition['header']) . ': ' . \esc_html($definition['value']) . '</code></p>';
        echo '<p>' . \wp_kses_post($this->translatedGroupRisk($group)) . '</p>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Coverage: this group is emitted only on eligible wp_headers front-end responses; verify the final response at every serving edge.', 'cerrojo-security-toolkit') . '</p>';
        if ($group === 'hsts_trial') {
            echo '<p class="bastion-card-subtitle">' . \esc_html__('Before enabling, the current request, home URL, and site URL must all use HTTPS. Disabling stops future emission, but browsers may retain the 24-hour policy until it expires.', 'cerrojo-security-toolkit') . '</p>';
        }
        $this->renderForm('group', $group, $enabled ? 'disable' : 'enable', $this->translatedGroupSubmitLabel($group, $enabled ? 'disable' : 'enable'), ! $enabled && in_array($group, self::HIGH_IMPACT_GROUPS, true));
        echo '</div>';
    }

    private function renderDisableAllForm(): void
    {
        echo '<div class="bastion-card bastion-header-danger">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-warning"></span></span><h3>' . \esc_html__('Emergency rollback', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<p>' . \esc_html__('Disable every Cerrojo-managed header preference. Optional groups are disabled before the baseline; a two-option write can partially fail, and the resulting state will be shown after redirect.', 'cerrojo-security-toolkit') . '</p>';
        echo '<form method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="command" value="disable_all">';
        \wp_nonce_field(self::DISABLE_ALL_NONCE_ACTION);
        \submit_button(\esc_html__('Disable all Cerrojo headers', 'cerrojo-security-toolkit'));
        echo '</form></div>';
    }

    private function renderServerSnippets(): void
    {
        $snippets = HeaderSnippetExporter::export(
            $this->policy->isEnabled(),
            $this->policy->enabledGroupIds(),
            $this->isHstsReady(),
        );

        echo '<details class="bastion-header-snippets bastion-details"><summary>' . \esc_html__('Server-level snippets (.htaccess and nginx)', 'cerrojo-security-toolkit') . '</summary>';
        echo '<p>' . \esc_html__('These server lines cover responses served without PHP, such as a page cache or CDN edge.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p>' . \esc_html__('The PHP policy only adds headers that are absent and never overwrites an existing one.', 'cerrojo-security-toolkit') . '</p>';
        echo '<p>' . \esc_html__('The Apache snippet requires mod_headers to be enabled.', 'cerrojo-security-toolkit') . '</p>';
        echo '<h4>' . \esc_html__('Apache (.htaccess)', 'cerrojo-security-toolkit') . '</h4>';
        echo '<pre><code>' . \esc_html($snippets['apache']) . '</code></pre>';
        echo '<h4>' . \esc_html__('nginx', 'cerrojo-security-toolkit') . '</h4>';
        echo '<pre><code>' . \esc_html($snippets['nginx']) . '</code></pre>';
        echo '</details>';
    }

    private function renderVerificationSection(): void
    {
        echo '<div class="bastion-card bastion-header-verify">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-admin-site-alt3"></span></span><h3>' . \esc_html__('Verify what the site actually sends', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Cerrojo makes one HTTP request from this server to the site home URL and reports which expected headers actually come back.', 'cerrojo-security-toolkit') . '</p>';
        echo '<ul>';
        echo '<li>' . \esc_html__('This is one request made by this server, not by a browser.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A page cache or CDN may answer instead of the origin.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('PHP-set headers do not reach HTML served by a page cache, which is what the server snippet above is for.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A header missing here is what a visitor receives unless another edge adds it.', 'cerrojo-security-toolkit') . '</li>';
        echo '</ul>';
        echo '<form class="bastion-form-row" method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="command" value="verify">';
        \wp_nonce_field(self::VERIFY_NONCE_ACTION);
        \submit_button(\esc_html__('Verify headers', 'cerrojo-security-toolkit'));
        echo '</form>';
        $this->renderLastVerification();
        echo '</div>';
    }

    private function renderLastVerification(): void
    {
        $state = $this->lastVerificationState();

        if ($state['status'] === 'none') {
            echo '<div class="bastion-empty"><span class="dashicons dashicons-admin-site-alt3" aria-hidden="true"></span><p>' . \esc_html__('No verification has been recorded yet.', 'cerrojo-security-toolkit') . '</p></div>';

            return;
        }

        if ($state['status'] !== 'ok' || $state['record'] === null) {
            echo '<div class="bastion-callout bastion-callout--warn"><p>' . \esc_html__('No verification result can be shown: the stored record could not be read or validated.', 'cerrojo-security-toolkit') . '</p></div>';

            return;
        }

        $record = $state['record'];
        $checkedAt = ($this->formatDate)($record['checked_at']);

        echo '<h4>' . \esc_html__('Last verification', 'cerrojo-security-toolkit') . '</h4>';

        if ($record['reachable']) {
            echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(
                \__('Last verification: reached %1$s with HTTP status %2$d (checked %3$s).', 'cerrojo-security-toolkit'),
                $record['url'],
                $record['status'],
                $checkedAt,
            )) . '</p>';
        } else {
            echo '<div class="bastion-callout bastion-callout--warn"><p>' . \esc_html(\sprintf(
                \__('Last verification: the request to %1$s did not complete (checked %2$s).', 'cerrojo-security-toolkit'),
                $record['url'],
                $checkedAt,
            )) . '</p>';
            echo '<p>' . \esc_html(\sprintf(
                \__('Transport error: %s', 'cerrojo-security-toolkit'),
                $record['error'],
            )) . '</p></div>';
        }

        echo '<div class="bastion-table-wrap"><table class="bastion-table bastion-header-verify-table"><thead><tr>';
        echo '<th>' . \esc_html__('Header', 'cerrojo-security-toolkit') . '</th>';
        echo '<th>' . \esc_html__('State', 'cerrojo-security-toolkit') . '</th>';
        echo '<th>' . \esc_html__('Observed value', 'cerrojo-security-toolkit') . '</th>';
        echo '</tr></thead><tbody>';

        foreach ($record['headers'] as $name => $entry) {
            $tone = match ($entry['state']) {
                HeaderResponseVerifier::MATCHES => 'good',
                HeaderResponseVerifier::DIFFERENT => 'warn',
                default => 'critical',
            };
            $stateLabel = match ($entry['state']) {
                HeaderResponseVerifier::MATCHES => \esc_html__('Matches', 'cerrojo-security-toolkit'),
                HeaderResponseVerifier::DIFFERENT => \esc_html__('Different', 'cerrojo-security-toolkit'),
                default => \esc_html__('Missing', 'cerrojo-security-toolkit'),
            };
            $observed = $entry['observed'] === ''
                ? \esc_html__('Not sent', 'cerrojo-security-toolkit')
                : \esc_html($entry['observed']);

            echo '<tr><td><code class="bastion-mono">' . \esc_html($name) . '</code></td><td><span class="bastion-pill bastion-pill--' . $tone . '">' . $stateLabel . '</span></td><td class="bastion-mono">' . $observed . '</td></tr>';
        }

        echo '</tbody></table></div>';
    }

    /** @return array{status: string, record: array<string, mixed>|null} */
    private function lastVerificationState(): array
    {
        try {
            $stored = ($this->readLastVerification)();
        } catch (Throwable) {
            return ['status' => 'unreadable', 'record' => null];
        }

        if ($stored === null) {
            return ['status' => 'none', 'record' => null];
        }

        $record = $this->normalizeVerification($stored);

        return $record === null
            ? ['status' => 'unreadable', 'record' => null]
            : ['status' => 'ok', 'record' => $record];
    }

    /** @return array<string, string> */
    private function expectedHeaders(): array
    {
        return SecurityHeadersPolicy::resolveHeaders(
            $this->policy->isEnabled(),
            $this->policy->enabledGroupIds(),
            $this->isHstsReady(),
        );
    }

    /** @param array<string, mixed> $post */
    private function handleVerify(array $post): void
    {
        if (! $this->hasValidNonce($post, self::VERIFY_NONCE_ACTION)) {
            $this->redirect('invalid_nonce');

            return;
        }

        $expected = $this->expectedHeaders();

        if ($expected === []) {
            $this->redirect('nothing_to_verify');

            return;
        }

        $result = $this->verifier->verify($expected);

        if (! $this->recordLastVerification($result)) {
            $this->redirect('verify_write_failed');

            return;
        }

        $this->redirect($result['reachable'] ? 'verify_reached' : 'verify_unreachable');
    }

    /** @param array<string, mixed> $result */
    private function recordLastVerification(array $result): bool
    {
        $record = $this->normalizeVerification($result);

        if ($record === null) {
            return false;
        }

        try {
            return (bool) ($this->writeLastVerification)($record);
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Keeps only the bounded fields of a verification result.
     *
     * @return array{reachable: bool, status: int, error: string, url: string, checked_at: int, headers: array<string, array{expected: string, observed: string, state: string}>}|null
     */
    private function normalizeVerification(mixed $stored): ?array
    {
        if (! is_array($stored)) {
            return null;
        }

        $keys = array_keys($stored);
        sort($keys);
        if ($keys !== ['checked_at', 'error', 'headers', 'reachable', 'status', 'url']) {
            return null;
        }

        if (
            ! is_bool($stored['reachable'])
            || ! is_int($stored['status'])
            || $stored['status'] < 0
            || ! is_string($stored['error'])
            || ! is_string($stored['url'])
            || ! is_int($stored['checked_at'])
            || $stored['checked_at'] <= 0
            || ! is_array($stored['headers'])
        ) {
            return null;
        }

        $headers = [];

        foreach ($stored['headers'] as $name => $entry) {
            if (count($headers) >= HeaderResponseVerifier::MAX_HEADER_ENTRIES) {
                return null;
            }

            if (! is_string($name) || $name === '' || ! is_array($entry)) {
                return null;
            }

            $expected = $entry['expected'] ?? null;
            $observed = $entry['observed'] ?? null;
            $state = $entry['state'] ?? null;

            if (! is_string($expected) || ! is_string($observed) || ! is_string($state)) {
                return null;
            }

            if (! in_array($state, [
                HeaderResponseVerifier::MATCHES,
                HeaderResponseVerifier::DIFFERENT,
                HeaderResponseVerifier::MISSING,
            ], true)) {
                return null;
            }

            $headers[$name] = [
                'expected' => $expected,
                'observed' => $observed,
                'state' => $state,
            ];
        }

        return [
            'reachable' => $stored['reachable'],
            'status' => $stored['status'],
            'error' => $stored['error'],
            'url' => $stored['url'],
            'checked_at' => $stored['checked_at'],
            'headers' => $headers,
        ];
    }

    /** @param array<string, mixed> $post */
    private function handleSelected(array $post, bool $enable): void
    {
        $selection = $post['groups'] ?? null;
        $allowed = array_merge(['baseline'], array_keys(SecurityHeadersPolicy::groupDefinitions()));

        if (! is_array($selection) || ! array_is_list($selection) || $selection === []) {
            $this->redirect('invalid_selection');

            return;
        }

        foreach ($selection as $id) {
            if (! is_string($id) || ! in_array($id, $allowed, true)) {
                $this->redirect('invalid_selection');

                return;
            }
        }

        if (count($selection) !== count(array_unique($selection))) {
            $this->redirect('invalid_selection');

            return;
        }

        if (! $this->hasValidNonce($post, self::SELECTED_NONCE_ACTION)) {
            $this->redirect('invalid_nonce');

            return;
        }

        $selected = array_values(array_filter($allowed, static fn (string $id): bool => in_array($id, $selection, true)));
        $selectedGroups = array_values(array_filter($selected, static fn (string $id): bool => $id !== 'baseline'));

        if ($enable && array_intersect($selectedGroups, self::HIGH_IMPACT_GROUPS) !== [] && ($post['acknowledgement'] ?? null) !== '1') {
            $this->redirect('acknowledgement_required');

            return;
        }

        if ($enable && in_array('hsts_trial', $selectedGroups, true) && ! $this->isHstsReady()) {
            $this->redirect('hsts_not_ready');

            return;
        }

        $results = [];
        if ($selectedGroups !== []) {
            $results[] = $this->policy->setGroupsEnabled($selectedGroups, $enable);
        }
        if (in_array('baseline', $selected, true)) {
            $results[] = $this->policy->setEnabled($enable);
        }

        $this->redirect($this->combineResults($results));
    }

    /** @param array<string, mixed> $post */
    private function hasValidNonce(array $post, string $action): bool
    {
        $nonce = $post['_wpnonce'] ?? null;

        return is_string($nonce) && ($this->verifyNonce)($nonce, $action);
    }

    /** @param list<string> $results */
    private function combineResults(array $results): string
    {
        $updated = in_array('updated', $results, true);
        $failed = in_array('write_failed', $results, true);

        if ($updated && $failed) {
            return 'partial_failure';
        }
        if ($failed) {
            return 'write_failed';
        }

        return $updated ? 'updated' : 'unchanged';
    }

    private function translatedSectionLegend(string $section): string
    {
        return match ($section) {
            'Conservative baseline' => \esc_html__('Conservative baseline', 'cerrojo-security-toolkit'),
            'Compatibility restrictions' => \esc_html__('Compatibility restrictions', 'cerrojo-security-toolkit'),
            'Transport/content upgrade' => \esc_html__('Transport/content upgrade', 'cerrojo-security-toolkit'),
            'Cross-origin isolation' => \esc_html('Cross-origin') . ' ' . \esc_html__('isolation', 'cerrojo-security-toolkit'),
        };
    }

    private function translatedGroupLabel(string $group): string
    {
        return match ($group) {
            'framing' => \esc_html__('Same-origin framing', 'cerrojo-security-toolkit'),
            'browser_capabilities' => \esc_html__('Browser capability restrictions', 'cerrojo-security-toolkit'),
            'legacy_cross_domain' => \esc_html__('Legacy cross-domain policy denial', 'cerrojo-security-toolkit'),
            'mixed_content_upgrade' => \esc_html__('Mixed-content upgrade', 'cerrojo-security-toolkit'),
            'hsts_trial' => \esc_html__('HSTS 24-hour trial', 'cerrojo-security-toolkit'),
            'opener_isolation' => \esc_html__('Opener isolation', 'cerrojo-security-toolkit'),
            'resource_isolation' => \esc_html__('Same-site resource isolation', 'cerrojo-security-toolkit'),
        };
    }

    private function translatedGroupRisk(string $group): string
    {
        return match ($group) {
            'framing' => \esc_html__('Can break legitimate', 'cerrojo-security-toolkit') . ' <code>' . \esc_html('cross-origin') . '</code> ' . \esc_html__('iframe embedding. Validate every intended embedding flow.', 'cerrojo-security-toolkit'),
            'browser_capabilities' => \esc_html__('Disables camera, microphone, and geolocation for this response, including embedded features that rely on them.', 'cerrojo-security-toolkit'),
            'legacy_cross_domain' => \esc_html__('Blocks legacy Adobe cross-domain policy discovery; validate any remaining legacy client dependency.', 'cerrojo-security-toolkit'),
            'mixed_content_upgrade' => \esc_html__('Requests insecure subresources over HTTPS instead and can expose broken resources without an HTTPS endpoint.', 'cerrojo-security-toolkit'),
            'hsts_trial' => \esc_html__('Forces future browser requests to HTTPS for 24 hours. A broken HTTPS deployment can make the site unreachable to returning browsers.', 'cerrojo-security-toolkit'),
            'opener_isolation' => \esc_html__('Can change popup and opener relationships. Validate authentication, payment, and integration popup flows.', 'cerrojo-security-toolkit'),
            'resource_isolation' => \esc_html__('Can block other sites from loading this site\'s resources. Validate every intentional cross-site consumer.', 'cerrojo-security-toolkit'),
        };
    }

    private function translatedGroupSubmitLabel(string $group, string $command): string
    {
        return match ($command . ':' . $group) {
            'enable:framing' => \esc_html__('Enable Same-origin framing', 'cerrojo-security-toolkit'),
            'disable:framing' => \esc_html__('Disable Same-origin framing', 'cerrojo-security-toolkit'),
            'enable:browser_capabilities' => \esc_html__('Enable Browser capability restrictions', 'cerrojo-security-toolkit'),
            'disable:browser_capabilities' => \esc_html__('Disable Browser capability restrictions', 'cerrojo-security-toolkit'),
            'enable:legacy_cross_domain' => \esc_html__('Enable Legacy cross-domain policy denial', 'cerrojo-security-toolkit'),
            'disable:legacy_cross_domain' => \esc_html__('Disable Legacy cross-domain policy denial', 'cerrojo-security-toolkit'),
            'enable:mixed_content_upgrade' => \esc_html__('Enable Mixed-content upgrade', 'cerrojo-security-toolkit'),
            'disable:mixed_content_upgrade' => \esc_html__('Disable Mixed-content upgrade', 'cerrojo-security-toolkit'),
            'enable:hsts_trial' => \esc_html__('Enable HSTS 24-hour trial', 'cerrojo-security-toolkit'),
            'disable:hsts_trial' => \esc_html__('Disable HSTS 24-hour trial', 'cerrojo-security-toolkit'),
            'enable:opener_isolation' => \esc_html__('Enable Opener isolation', 'cerrojo-security-toolkit'),
            'disable:opener_isolation' => \esc_html__('Disable Opener isolation', 'cerrojo-security-toolkit'),
            'enable:resource_isolation' => \esc_html__('Enable Same-site resource isolation', 'cerrojo-security-toolkit'),
            'disable:resource_isolation' => \esc_html__('Disable Same-site resource isolation', 'cerrojo-security-toolkit'),
        };
    }

    private function renderForm(string $target, ?string $group, string $command, string $label, bool $acknowledgement): void
    {
        echo '<form class="bastion-form-row" method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr($target) . '">';
        echo '<input type="hidden" name="command" value="' . \esc_attr($command) . '">';
        if ($group !== null) {
            echo '<input type="hidden" name="group" value="' . \esc_attr($group) . '">';
        }
        if ($acknowledgement) {
            echo '<label class="bastion-checkbox"><input type="checkbox" name="acknowledgement" value="1" required> ' . \esc_html__('I acknowledge this policy can break site behavior and have validated a rollback path.', 'cerrojo-security-toolkit') . '</label>';
        }
        \wp_nonce_field($group === null ? self::NONCE_ACTION : self::NONCE_ACTION . ':group:' . $group);
        \submit_button($label);
        echo '</form>';
    }

    private function renderNotice(string $notice): void
    {
        $message = match ($notice) {
            'updated' => \esc_html__('The selected Cerrojo security-header preferences were updated. The current states are shown below.', 'cerrojo-security-toolkit'),
            'unchanged' => \esc_html__('The selected Cerrojo security-header preferences were already in the requested states.', 'cerrojo-security-toolkit'),
            'partial_failure' => \esc_html__('Only part of the requested header change was saved. Review the resulting states below before retrying.', 'cerrojo-security-toolkit'),
            'write_failed' => \esc_html__('WordPress could not save the Cerrojo security-header preference.', 'cerrojo-security-toolkit'),
            'invalid_nonce' => \esc_html__('The request could not be verified. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_command' => \esc_html__('The requested command is not supported. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_target' => \esc_html__('The requested security-header target is not supported. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_group' => \esc_html__('The requested security-header group is not supported. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_selection' => \esc_html__('Select one or more unique supported policies. No change was made.', 'cerrojo-security-toolkit'),
            'acknowledgement_required' => \esc_html__('A risk acknowledgement is required before enabling the selected high-impact policies. No change was made.', 'cerrojo-security-toolkit'),
            'hsts_not_ready' => \esc_html__('Cerrojo could not confirm HSTS readiness, so no selected policy was changed. Use an HTTPS admin request and configure both the WordPress Address and Site Address with HTTPS, then retry.', 'cerrojo-security-toolkit'),
            'verify_reached' => \esc_html__('The verification request completed and the site answered. Compare the observed values below with the expected headers.', 'cerrojo-security-toolkit'),
            'verify_unreachable' => \esc_html__('The verification request did not reach the site. The transport error is shown below and no header could be observed.', 'cerrojo-security-toolkit'),
            'nothing_to_verify' => \esc_html__('No Cerrojo security header is currently emitted for this site, so no request was made and nothing was verified.', 'cerrojo-security-toolkit'),
            'verify_write_failed' => \esc_html__('The verification request ran, but WordPress could not store the result. No verification result is shown below.', 'cerrojo-security-toolkit'),
            'forbidden' => \esc_html__('You are not allowed to perform this action. No change was made.', 'cerrojo-security-toolkit'),
            default => null,
        };

        if ($message === null) {
            return;
        }

        $severity = match ($notice) {
            'updated' => 'success',
            'unchanged', 'verify_reached', 'nothing_to_verify' => 'info',
            'partial_failure', 'acknowledgement_required', 'hsts_not_ready', 'verify_unreachable' => 'warning',
            default => 'error',
        };
        echo '<div class="notice notice-' . \esc_attr($severity) . ' bastion-notice"><p>' . \wp_kses_post($message) . '</p></div>';
    }

    private function isHstsReady(): bool
    {
        try {
            return (bool) ($this->hstsReady)();
        } catch (Throwable) {
            return false;
        }
    }

    private static function observeHstsReadiness(): bool
    {
        if (! \is_ssl()) {
            return false;
        }

        $home = \get_option('home', '');
        $site = \get_option('siteurl', '');

        return is_string($home) && is_string($site)
            && str_starts_with(strtolower($home), 'https://')
            && str_starts_with(strtolower($site), 'https://');
    }

    private function redirect(string $notice): void
    {
        $url = ($this->adminUrl)('admin.php?page=' . FileEditorAdmin::PAGE_SLUG . '&tab=headers&' . self::NOTICE_QUERY . '=' . rawurlencode($notice) . '#bastion-header-actions');
        ($this->safeRedirect)($url);
        ($this->terminate)();
    }
}
