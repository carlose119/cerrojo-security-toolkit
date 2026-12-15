<?php

declare(strict_types=1);

namespace {
    if (! function_exists('esc_html__')) {
        function esc_html__(string $value, string $domain): string
        {
            return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
        }
    }

    if (! function_exists('esc_html')) {
        function esc_html(string $value): string
        {
            return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
        }
    }

    if (! function_exists('esc_attr')) {
        function esc_attr(string $value): string
        {
            return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
        }
    }

    if (! function_exists('esc_url')) {
        function esc_url(string $value): string
        {
            return htmlspecialchars($value, ENT_QUOTES, 'UTF-8');
        }
    }

    if (! function_exists('wp_nonce_field')) {
        function wp_nonce_field(string $action): void
        {
            echo '<input type="hidden" name="_wpnonce" value="nonce-for-' . esc_attr($action) . '">';
        }
    }

    if (! function_exists('wp_kses_post')) {
        function wp_kses_post(string $html): string
        {
            return strip_tags($html, '<code>');
        }
    }

    if (! function_exists('submit_button')) {
        function submit_button(string $label): void
        {
            echo '<button type="submit">' . htmlspecialchars($label, ENT_QUOTES, 'UTF-8') . '</button>';
        }
    }
    if (! function_exists('wp_unslash')) {
        function wp_unslash(string $value): string { return stripslashes($value); }
    }
    if (! function_exists('sanitize_text_field')) {
        function sanitize_text_field(string $value): string { return trim(strip_tags($value)); }
    }
}

namespace BastionSecurityWP\Tests\Unit {
    use BastionSecurityWP\Admin\SecurityHeadersAdmin;
    use BastionSecurityWP\Security\HeaderResponseVerifier;
    use BastionSecurityWP\Security\HeaderSnippetExporter;
    use BastionSecurityWP\Security\SecurityHeadersPolicy;
    use PHPUnit\Framework\TestCase;

    final class SecurityHeadersAdminTest extends TestCase
    {
        public function testLegacyBaselineFormRemainsBackwardCompatible(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects);

            $admin->handle(['command' => 'enable', '_wpnonce' => 'valid']);
            self::assertTrue($baseline);
            self::assertStringContainsString('bastion_notice=updated', $redirects[0]);

            $admin->handle(['command' => 'disable', '_wpnonce' => 'valid']);
            self::assertFalse($baseline);
        }

        public function testRedirectPreservesHeadersTabSharedNoticeAndFragment(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $this->admin($baseline, $groups, $redirects)->handle([
                'command' => 'enable',
                '_wpnonce' => 'valid',
            ]);

            self::assertSame(
                'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=headers&bastion_notice=updated#bastion-header-actions',
                $redirects[0],
            );
        }

        public function testGroupTargetUsesStrictAllowlistsAndTargetBoundNonce(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $verifiedActions = [];
            $admin = $this->admin($baseline, $groups, $redirects, verifiedActions: $verifiedActions);

            $admin->handle($this->groupPost('legacy_cross_domain', 'enable'));
            self::assertSame(['legacy_cross_domain'], $groups);
            self::assertSame(SecurityHeadersAdmin::NONCE_ACTION . ':group:legacy_cross_domain', $verifiedActions[0]);

            $admin->handle(['target' => 'other', 'group' => 'framing', 'command' => 'enable', '_wpnonce' => 'valid']);
            $admin->handle($this->groupPost('unknown', 'enable'));
            $admin->handle(['target' => 'group', 'group' => 'framing', 'command' => 'toggle', '_wpnonce' => 'valid']);

            self::assertSame(['legacy_cross_domain'], $groups);
            self::assertStringContainsString('invalid_target', $redirects[1]);
            self::assertStringContainsString('invalid_group', $redirects[2]);
            self::assertStringContainsString('invalid_command', $redirects[3]);
        }

        public function testRequestBoundaryNormalizesStringNoncesAndRejectsMalformedNonceTypesWithoutMutation(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $_POST = ['command' => 'enable', '_wpnonce' => 'valid\\<ignored>'];
            $this->admin($baseline, $groups, $redirects)->handleRequest();
            self::assertTrue($baseline);

            $baseline = false;
            $groups = [];
            $redirects = [];
            $verifiedActions = [];
            $_POST = ['command' => 'enable', '_wpnonce' => ['valid']];
            $this->admin($baseline, $groups, $redirects, verifiedActions: $verifiedActions)->handleRequest();
            self::assertFalse($baseline);
            self::assertSame([], $groups);
            self::assertSame([], $verifiedActions);
            self::assertStringContainsString('invalid_nonce', $redirects[0]);
            unset($_POST);
        }

        public function testCapabilityAndNonceFailuresNeverMutate(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];

            $this->admin($baseline, $groups, $redirects, authorized: false)->handle($this->groupPost('legacy_cross_domain', 'enable'));
            $this->admin($baseline, $groups, $redirects, authorized: false)->handle($this->selectedPost('enable_selected', ['baseline']));
            $this->admin($baseline, $groups, $redirects, nonceValid: false)->handle($this->groupPost('legacy_cross_domain', 'enable'));

            self::assertFalse($baseline);
            self::assertSame([], $groups);
            self::assertStringContainsString('forbidden', $redirects[0]);
            self::assertStringContainsString('forbidden', $redirects[1]);
            self::assertStringContainsString('invalid_nonce', $redirects[2]);
        }

        public function testAcknowledgementIsRequiredOnlyWhenEnablingHighImpactGroups(): void
        {
            $baseline = false;
            $groups = ['framing'];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects);

            $admin->handle($this->groupPost('framing', 'disable'));
            self::assertSame([], $groups);

            $admin->handle($this->groupPost('legacy_cross_domain', 'enable'));
            self::assertSame(['legacy_cross_domain'], $groups);

            $admin->handle($this->groupPost('browser_capabilities', 'enable'));
            self::assertSame(['legacy_cross_domain'], $groups);
            self::assertStringContainsString('acknowledgement_required', $redirects[2]);

            $admin->handle($this->groupPost('browser_capabilities', 'enable', true));
            self::assertSame(['browser_capabilities', 'legacy_cross_domain'], $groups);
        }

        public function testEveryHighImpactGroupRequiresAcknowledgementWhileLegacyGroupDoesNot(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects);

            foreach (['framing', 'browser_capabilities', 'mixed_content_upgrade', 'hsts_trial', 'opener_isolation', 'resource_isolation'] as $group) {
                $admin->handle($this->groupPost($group, 'enable'));
            }

            self::assertSame([], $groups);
            foreach (array_slice($redirects, 0, 6) as $redirect) {
                self::assertStringContainsString('acknowledgement_required', $redirect);
            }

            $admin->handle($this->groupPost('legacy_cross_domain', 'enable'));
            self::assertSame(['legacy_cross_domain'], $groups);
        }

        public function testHstsReadinessBlocksEnableButNeverBlocksDisable(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects, hstsReady: false);

            $admin->handle($this->groupPost('hsts_trial', 'enable', true));
            self::assertSame([], $groups);
            self::assertStringContainsString('hsts_not_ready', $redirects[0]);

            $groups = ['hsts_trial'];
            $admin->handle($this->groupPost('hsts_trial', 'disable'));
            self::assertSame([], $groups);
        }

        public function testHstsReadinessAllowsAcknowledgedEnableWhenTheInjectedCheckPasses(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects, hstsReady: true);

            $admin->handle($this->groupPost('hsts_trial', 'enable', true));

            self::assertSame(['hsts_trial'], $groups);
            self::assertStringContainsString('updated', $redirects[0]);
        }

        public function testGroupWritesAreIdempotentAndFailuresAreReported(): void
        {
            $baseline = false;
            $groups = ['legacy_cross_domain'];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects);

            $admin->handle($this->groupPost('legacy_cross_domain', 'enable'));
            self::assertStringContainsString('unchanged', $redirects[0]);

            $failing = $this->admin($baseline, $groups, $redirects, writeSucceeds: false);
            $failing->handle($this->groupPost('resource_isolation', 'enable', true));
            self::assertSame(['legacy_cross_domain'], $groups);
            self::assertStringContainsString('write_failed', $redirects[1]);
        }

        public function testSelectedBatchRejectsMalformedEmptyUnknownAndDuplicateSelectionsBeforeWrites(): void
        {
            foreach ([null, 'baseline', [], ['unknown'], ['framing', 'framing'], ['framing' => 'framing'], [['framing']]] as $selection) {
                $baseline = false;
                $groups = [];
                $redirects = [];
                $admin = $this->admin($baseline, $groups, $redirects);
                $post = $this->selectedPost('enable_selected', $selection);

                $admin->handle($post);

                self::assertFalse($baseline);
                self::assertSame([], $groups);
                self::assertStringContainsString('invalid_selection', $redirects[0]);
            }
        }

        public function testSelectedBatchUsesFamilyNonceCanonicalizesAndRequiresOneAggregateAcknowledgement(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $verifiedActions = [];
            $admin = $this->admin($baseline, $groups, $redirects, verifiedActions: $verifiedActions);

            $admin->handle($this->selectedPost('enable_selected', ['resource_isolation', 'baseline', 'legacy_cross_domain']));
            self::assertFalse($baseline);
            self::assertSame([], $groups);
            self::assertStringContainsString('acknowledgement_required', $redirects[0]);

            $admin->handle($this->selectedPost('enable_selected', ['resource_isolation', 'baseline', 'legacy_cross_domain'], true));
            self::assertTrue($baseline);
            self::assertSame(['legacy_cross_domain', 'resource_isolation'], $groups);
            self::assertSame([
                SecurityHeadersAdmin::SELECTED_NONCE_ACTION,
                SecurityHeadersAdmin::SELECTED_NONCE_ACTION,
            ], $verifiedActions);
        }

        public function testSelectedBaselineAndLowImpactGroupDoNotRequireAcknowledgement(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects);

            $admin->handle($this->selectedPost('enable_selected', ['legacy_cross_domain', 'baseline']));

            self::assertTrue($baseline);
            self::assertSame(['legacy_cross_domain'], $groups);
            self::assertStringContainsString('updated', $redirects[0]);
        }

        public function testSelectedHstsPreflightBlocksEntireBatchBeforeAnyWrite(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects, hstsReady: false);

            $admin->handle($this->selectedPost('enable_selected', ['baseline', 'legacy_cross_domain', 'hsts_trial'], true));

            self::assertFalse($baseline);
            self::assertSame([], $groups);
            self::assertStringContainsString('hsts_not_ready', $redirects[0]);
        }

        public function testDisableSelectedBypassesAcknowledgementAndHstsReadiness(): void
        {
            $baseline = true;
            $groups = ['framing', 'hsts_trial', 'resource_isolation'];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects, hstsReady: false);

            $admin->handle($this->selectedPost('disable_selected', ['baseline', 'hsts_trial', 'framing']));

            self::assertFalse($baseline);
            self::assertSame(['resource_isolation'], $groups);
            self::assertStringContainsString('updated', $redirects[0]);
        }

        public function testDisableAllUsesSeparateNonceGroupsFirstAndReportsPartialFailure(): void
        {
            $baseline = true;
            $groups = ['framing'];
            $redirects = [];
            $verifiedActions = [];
            $writeOrder = [];
            $admin = $this->admin(
                $baseline,
                $groups,
                $redirects,
                baselineWriteSucceeds: false,
                groupsWriteSucceeds: true,
                verifiedActions: $verifiedActions,
                writeOrder: $writeOrder,
            );

            $admin->handle([
                'command' => 'disable_all',
                '_wpnonce' => 'valid',
            ]);

            self::assertTrue($baseline);
            self::assertSame([], $groups);
            self::assertSame(['groups', 'baseline'], $writeOrder);
            self::assertSame([SecurityHeadersAdmin::DISABLE_ALL_NONCE_ACTION], $verifiedActions);
            self::assertStringContainsString('partial_failure', $redirects[0]);
        }

        public function testSelectedMixedWriteReportsPartialFailureAndResultingState(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $admin = $this->admin(
                $baseline,
                $groups,
                $redirects,
                baselineWriteSucceeds: false,
                groupsWriteSucceeds: true,
            );

            $admin->handle($this->selectedPost('enable_selected', ['baseline', 'legacy_cross_domain']));

            self::assertFalse($baseline);
            self::assertSame(['legacy_cross_domain'], $groups);
            self::assertStringContainsString('partial_failure', $redirects[0]);
        }

        public function testDisableAllReportsUnchangedAndCompleteWriteFailure(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $this->admin($baseline, $groups, $redirects)->handle(['command' => 'disable_all', '_wpnonce' => 'valid']);
            self::assertStringContainsString('unchanged', $redirects[0]);

            $baseline = true;
            $groups = ['framing'];
            $failing = $this->admin($baseline, $groups, $redirects, writeSucceeds: false);
            $failing->handle(['command' => 'disable_all', '_wpnonce' => 'valid']);
            self::assertTrue($baseline);
            self::assertSame(['framing'], $groups);
            self::assertStringContainsString('write_failed', $redirects[1]);
        }

        public function testSelectedAndDisableAllCommandsRequireTheirOwnOperationNonce(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $verifiedActions = [];
            $admin = $this->admin($baseline, $groups, $redirects, nonceValid: false, verifiedActions: $verifiedActions);

            $admin->handle($this->selectedPost('enable_selected', ['baseline']));
            $admin->handle(['command' => 'disable_all', '_wpnonce' => 'invalid']);

            self::assertSame([
                SecurityHeadersAdmin::SELECTED_NONCE_ACTION,
                SecurityHeadersAdmin::DISABLE_ALL_NONCE_ACTION,
            ], $verifiedActions);
            self::assertFalse($baseline);
            self::assertSame([], $groups);
        }

        public function testSectionRendersExactValuesStatesRisksCoverageFormsAndNotices(): void
        {
            $baseline = false;
            $groups = ['legacy_cross_domain', 'hsts_trial'];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects);

            ob_start();
            $admin->renderToolSection('hsts_not_ready');
            $html = (string) ob_get_clean();

            foreach ([
                'X-Content-Type-Options: nosniff',
                'Referrer-Policy: strict-origin-when-cross-origin',
                'X-Frame-Options: SAMEORIGIN',
                'Permissions-Policy: camera=(), microphone=(), geolocation=()',
                'X-Permitted-Cross-Domain-Policies: none',
                'Content-Security-Policy: upgrade-insecure-requests;',
                'Strict-Transport-Security: max-age=86400',
                'Cross-Origin-Opener-Policy: same-origin-allow-popups',
                'Cross-Origin-Resource-Policy: same-site',
            ] as $policy) {
                self::assertStringContainsString($policy, $html);
            }
            self::assertSame(8, substr_count($html, 'name="target"'));
            self::assertSame(7, substr_count($html, 'name="group"'));
            self::assertStringContainsString('nonce-for-' . SecurityHeadersAdmin::NONCE_ACTION . ':group:framing', $html);
            self::assertStringContainsString('Enabled', $html);
            self::assertStringContainsString('Disabled', $html);
            self::assertSame(6, substr_count($html, 'name="acknowledgement"'));
            self::assertStringContainsString('current request, home URL, and site URL must all use HTTPS', $html);
            self::assertStringContainsString('browsers may retain the 24-hour policy until it expires', $html);
            self::assertStringContainsString('safe-intent policy set', $html);
            self::assertStringContainsString('not byte-for-byte parity', $html);
            self::assertSame(7, substr_count($html, 'Coverage: this group is emitted only on eligible wp_headers front-end responses'));
            self::assertStringContainsString('standard front-end responses', $html);
            self::assertStringContainsString('wp-admin', $html);
            self::assertStringContainsString('CDN', $html);
            self::assertStringContainsString('could not confirm HSTS readiness', $html);

            $visibleText = strip_tags($html);
            foreach ([
                'Access-Control-Allow-*',
                'explicit allowed-origin contract',
                'unsafe-none',
                'cross-origin',
                'no meaningful isolation',
                'includeSubDomains',
                'preload',
                'trial mode',
                'Report-Only',
                'configured reporting endpoint',
                'deprecated headers',
                'safe intent rather than byte parity',
            ] as $omissionDisclosure) {
                self::assertStringContainsString($omissionDisclosure, $visibleText);
            }
        }

        public function testSectionUsesAccessibleGroupedBatchControlsWithoutEnableAllOrJavaScript(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            ob_start();
            $this->admin($baseline, $groups, $redirects)->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('<fieldset', $html);
            self::assertStringContainsString('class="bastion-policy-grid"', $html, 'The batch policy groups are laid out in the policy grid.');
            self::assertSame(substr_count($html, '<div'), substr_count($html, '</div>'), 'The card wrappers are balanced.');
            foreach ([
                'Conservative baseline',
                'Compatibility restrictions',
                'Transport/content upgrade',
                'Cross-origin isolation',
            ] as $legend) {
                self::assertStringContainsString('<legend>' . $legend . '</legend>', $html);
            }
            self::assertStringContainsString('name="groups[]" value="baseline"', $html);
            self::assertSame(8, substr_count($html, 'name="groups[]"'));
            self::assertStringContainsString('name="command" value="enable_selected"', $html);
            self::assertStringContainsString('name="command" value="disable_selected"', $html);
            self::assertStringContainsString('name="command" value="disable_all"', $html);
            self::assertStringContainsString('name="acknowledgement" value="1"', $html);
            self::assertStringNotContainsString('Enable all', $html);
            self::assertStringNotContainsString('<script', $html);
            self::assertStringNotContainsString('<style', $html);
            $styles = (string) file_get_contents(__DIR__ . '/../../assets/css/admin.css');
            self::assertStringContainsString('@media (max-width: 782px)', $styles);
            self::assertStringContainsString('position: sticky', $styles);
        }

        public function testHeaderNoticesUseAccurateNativeSeverities(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects);

            foreach ([
                'updated' => 'success',
                'unchanged' => 'info',
                'acknowledgement_required' => 'warning',
                'hsts_not_ready' => 'warning',
                'partial_failure' => 'warning',
                'invalid_selection' => 'error',
                'forbidden' => 'error',
                'write_failed' => 'error',
            ] as $notice => $severity) {
                ob_start();
                $admin->renderToolSection($notice);
                $html = (string) ob_get_clean();
                self::assertStringContainsString('notice notice-' . $severity, $html, $notice);
            }
        }

        public function testTechnicalTokensAreEscapedSeparatelyFromLiteralTranslationSourceStrings(): void
        {
            $source = file_get_contents(__DIR__ . '/../../src/Admin/SecurityHeadersAdmin.php');
            self::assertIsString($source);

            $translationCallWithDynamicSource = '/\\\\(?:__|_e|esc_html__|esc_attr__|esc_html_e|esc_attr_e)\\s*\\(\\s*+([^\'\"])/';
            self::assertSame(
                0,
                preg_match_all($translationCallWithDynamicSource, $source, $matches),
                'Translation function source strings must be static literals; found: ' . implode(', ', $matches[0] ?? []),
            );
        }

        public function testTechnicalTokensAreNotEmbeddedInTranslationStringsAndAreEscapedSeparately(): void
        {
            $source = (string) file_get_contents(__DIR__ . '/../../src/Admin/SecurityHeadersAdmin.php');

            foreach ([
                'X-Content-Type-Options',
                'nosniff',
                'Referrer-Policy',
                'strict-origin-when-cross-origin',
                'Access-Control-Allow-*',
                'unsafe-none',
                'cross-origin',
                'includeSubDomains',
                'preload',
                'Report-Only',
            ] as $technicalToken) {
                self::assertStringContainsString(
                    "\\esc_html('" . $technicalToken . "')",
                    $source,
                    $technicalToken . ' must be escaped independently.',
                );
                self::assertDoesNotMatchRegularExpression(
                    '/\\\\(?:__|esc_html__)\\(\'[^\']*' . preg_quote($technicalToken, '/') . '/',
                    $source,
                    $technicalToken . ' must not be embedded in a translation source string.',
                );
            }

            self::assertStringContainsString("\\esc_html(\$definition['header']) . ': ' . \\esc_html(\$definition['value'])", $source);
            self::assertStringNotContainsString('<code>X-Content-Type-Options: nosniff</code>', $source);
            self::assertStringNotContainsString('<style>', $source);
        }

        public function testLastVerificationOptionConstantNamesTheStoredResultOption(): void
        {
            self::assertSame(
                'bastion_security_wp_security_headers_last_verification',
                SecurityHeadersAdmin::LAST_VERIFICATION_OPTION,
            );
        }

        public function testVerifyRequiresCapabilityAndOperationNonceWithoutRequestOrWrite(): void
        {
            $baseline = true;
            $groups = ['framing'];
            $redirects = [];
            $requests = [];
            $stored = null;
            $verifiedActions = [];

            $this->admin(
                $baseline,
                $groups,
                $redirects,
                authorized: false,
                verifiedActions: $verifiedActions,
                lastVerification: $stored,
                verifyRequests: $requests,
            )->handle(['command' => 'verify', '_wpnonce' => 'valid']);

            $this->admin(
                $baseline,
                $groups,
                $redirects,
                nonceValid: false,
                verifiedActions: $verifiedActions,
                lastVerification: $stored,
                verifyRequests: $requests,
            )->handle(['command' => 'verify', '_wpnonce' => 'invalid']);

            self::assertStringContainsString('forbidden', $redirects[0]);
            self::assertStringContainsString('invalid_nonce', $redirects[1]);
            self::assertSame([SecurityHeadersAdmin::VERIFY_NONCE_ACTION], $verifiedActions);
            self::assertSame([], $requests);
            self::assertNull($stored);
        }

        public function testVerifyRefusesWithZeroRequestsAndNoWriteWhenNoHeaderIsEmitted(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $requests = [];
            $stored = null;

            $this->admin($baseline, $groups, $redirects, lastVerification: $stored, verifyRequests: $requests)
                ->handle(['command' => 'verify', '_wpnonce' => 'valid']);

            self::assertStringContainsString('nothing_to_verify', $redirects[0]);
            self::assertSame([], $requests);
            self::assertNull($stored);

            $groups = ['hsts_trial'];
            $redirects = [];
            $stored = null;

            $this->admin($baseline, $groups, $redirects, hstsReady: false, lastVerification: $stored, verifyRequests: $requests)
                ->handle(['command' => 'verify', '_wpnonce' => 'valid']);

            self::assertStringContainsString('nothing_to_verify', $redirects[0]);
            self::assertSame([], $requests);
            self::assertNull($stored);
        }

        public function testVerifyMakesOneRequestStoresTheBoundedResultAndRedirectsReached(): void
        {
            $baseline = true;
            $groups = ['framing'];
            $redirects = [];
            $requests = [];
            $stored = null;

            $this->admin(
                $baseline,
                $groups,
                $redirects,
                lastVerification: $stored,
                verifyRequests: $requests,
                httpResponse: [
                    'response' => ['code' => 200],
                    'headers' => ['x-content-type-options' => 'nosniff', 'X-Frame-Options' => 'DENY'],
                ],
            )->handle(['command' => 'verify', '_wpnonce' => 'valid']);

            self::assertStringContainsString('verify_reached', $redirects[0]);
            self::assertCount(1, $requests);
            self::assertSame('https://example.test/', $requests[0]['url']);
            self::assertSame(10, $requests[0]['args']['timeout']);
            self::assertSame(0, $requests[0]['args']['redirection']);
            self::assertTrue($requests[0]['args']['sslverify']);

            self::assertIsArray($stored);
            self::assertSame(['reachable', 'status', 'error', 'url', 'checked_at', 'headers'], array_keys($stored));
            self::assertTrue($stored['reachable']);
            self::assertSame(200, $stored['status']);
            self::assertSame('', $stored['error']);
            self::assertSame('https://example.test/', $stored['url']);
            self::assertSame(1_700_000_000, $stored['checked_at']);
            self::assertSame([
                'X-Content-Type-Options' => ['expected' => 'nosniff', 'observed' => 'nosniff', 'state' => 'matches'],
                'Referrer-Policy' => ['expected' => 'strict-origin-when-cross-origin', 'observed' => '', 'state' => 'missing'],
                'X-Frame-Options' => ['expected' => 'SAMEORIGIN', 'observed' => 'DENY', 'state' => 'different'],
            ], $stored['headers']);
        }

        public function testVerifyRedirectsUnreachableSeparatelyAndStoresTheSanitizedError(): void
        {
            $baseline = true;
            $groups = [];
            $redirects = [];
            $requests = [];
            $stored = null;
            $error = new class {
                public function get_error_message(): string
                {
                    return "cURL error 28: Operation timed out\n<b>detail</b>";
                }
            };

            $this->admin(
                $baseline,
                $groups,
                $redirects,
                lastVerification: $stored,
                verifyRequests: $requests,
                httpResponse: $error,
            )->handle(['command' => 'verify', '_wpnonce' => 'valid']);

            self::assertStringContainsString('verify_unreachable', $redirects[0]);
            self::assertCount(1, $requests);
            self::assertIsArray($stored);
            self::assertFalse($stored['reachable']);
            self::assertSame(0, $stored['status']);
            self::assertStringContainsString('Operation timed out', $stored['error']);
            self::assertStringNotContainsString("\n", $stored['error']);
            self::assertStringNotContainsString('<b>', $stored['error']);
            self::assertNotSame([], $stored['headers']);
            foreach ($stored['headers'] as $entry) {
                self::assertSame('missing', $entry['state']);
                self::assertSame('', $entry['observed']);
            }
        }

        public function testVerifyReportsStorageFailureWithoutClaimingTheResultIsShown(): void
        {
            $baseline = true;
            $groups = [];
            $redirects = [];
            $requests = [];
            $stored = null;

            $this->admin(
                $baseline,
                $groups,
                $redirects,
                lastVerification: $stored,
                verifyRequests: $requests,
                lastVerificationWriteSucceeds: false,
            )->handle(['command' => 'verify', '_wpnonce' => 'valid']);

            self::assertStringContainsString('verify_write_failed', $redirects[0]);
            self::assertCount(1, $requests);
            self::assertNull($stored);
        }

        public function testSectionRendersCollapsedEscapedSnippetsWithHonestCopy(): void
        {
            $baseline = true;
            $groups = ['framing'];
            $redirects = [];

            ob_start();
            $this->admin($baseline, $groups, $redirects)->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertSame(1, substr_count($html, '<details'));
            self::assertStringNotContainsString('<details open', $html);
            self::assertStringContainsString('<summary>Server-level snippets (.htaccess and nginx)</summary>', $html);
            self::assertStringContainsString('&lt;IfModule mod_headers.c&gt;', $html);
            self::assertStringNotContainsString('<IfModule mod_headers.c>', $html);
            self::assertStringContainsString('Header always set X-Content-Type-Options &quot;nosniff&quot;', $html);
            self::assertStringContainsString('Header always set X-Frame-Options &quot;SAMEORIGIN&quot;', $html);
            self::assertStringContainsString('add_header Referrer-Policy &quot;strict-origin-when-cross-origin&quot; always;', $html);

            foreach ([
                'These server lines cover responses served without PHP, such as a page cache or CDN edge.',
                'The PHP policy only adds headers that are absent and never overwrites an existing one.',
                'The Apache snippet requires mod_headers to be enabled.',
            ] as $copy) {
                self::assertStringContainsString($copy, $html);
            }
        }

        public function testSectionRendersTheExplicitEmptySnippetMarkerWhenNothingIsConfigured(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];

            ob_start();
            $this->admin($baseline, $groups, $redirects)->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertSame(2, substr_count($html, HeaderSnippetExporter::EMPTY_MARKER));
            self::assertStringNotContainsString('Header always set ', $html);
            self::assertStringNotContainsString('add_header ', $html);
        }

        public function testSectionRendersTheLastVerificationEscapedWithItsLimits(): void
        {
            $baseline = true;
            $groups = [];
            $redirects = [];
            $stored = [
                'reachable' => true,
                'status' => 200,
                'error' => '',
                'url' => 'https://example.test/?<b>x</b>',
                'checked_at' => 1_700_000_000,
                'headers' => [
                    'X-Content-Type-Options' => ['expected' => 'nosniff', 'observed' => 'nosniff', 'state' => 'matches'],
                    'Referrer-Policy' => ['expected' => 'strict-origin-when-cross-origin', 'observed' => '<script>alert(1)</script>', 'state' => 'different'],
                    'X-Frame-Options' => ['expected' => 'SAMEORIGIN', 'observed' => '', 'state' => 'missing'],
                ],
            ];

            ob_start();
            $this->admin(
                $baseline,
                $groups,
                $redirects,
                lastVerification: $stored,
                formatDate: static fn (int $timestamp): string => 'FIXED-' . $timestamp,
            )->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString(
                'Last verification: reached https://example.test/?&lt;b&gt;x&lt;/b&gt; with HTTP status 200 (checked FIXED-1700000000).',
                $html,
            );
            self::assertStringContainsString('<table class="bastion-table', $html, 'The verification result renders as a table.');
            self::assertStringContainsString('<span class="bastion-pill bastion-pill--good">Matches</span>', $html, 'A matching header is a good-tone pill.');
            self::assertStringContainsString('<span class="bastion-pill bastion-pill--warn">Different</span>', $html, 'A different header is a warn-tone pill.');
            self::assertStringContainsString('<span class="bastion-pill bastion-pill--critical">Missing</span>', $html, 'A missing header is a critical-tone pill.');
            self::assertStringContainsString('Matches', $html);
            self::assertStringContainsString('Different', $html);
            self::assertStringContainsString('Missing', $html);
            self::assertStringContainsString('&lt;script&gt;alert(1)&lt;/script&gt;', $html);
            self::assertStringNotContainsString('<script', $html);
            self::assertStringContainsString('Not sent', $html);
            self::assertStringContainsString('nonce-for-' . SecurityHeadersAdmin::VERIFY_NONCE_ACTION, $html);
            self::assertStringContainsString('name="command" value="verify"', $html);

            foreach ([
                'This is one request made by this server, not by a browser.',
                'A page cache or CDN may answer instead of the origin.',
                'PHP-set headers do not reach HTML served by a page cache, which is what the server snippet above is for.',
                'A header missing here is what a visitor receives unless another edge adds it.',
            ] as $limit) {
                self::assertStringContainsString($limit, $html);
            }
        }

        public function testSectionRendersAnUnreachableVerificationWithTheTransportErrorEscaped(): void
        {
            $baseline = true;
            $groups = [];
            $redirects = [];
            $stored = [
                'reachable' => false,
                'status' => 0,
                'error' => '<em>timeout</em>',
                'url' => 'https://example.test/',
                'checked_at' => 1_700_000_000,
                'headers' => [
                    'X-Frame-Options' => ['expected' => 'SAMEORIGIN', 'observed' => '', 'state' => 'missing'],
                ],
            ];

            ob_start();
            $this->admin(
                $baseline,
                $groups,
                $redirects,
                lastVerification: $stored,
                formatDate: static fn (int $timestamp): string => 'FIXED-' . $timestamp,
            )->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString(
                'Last verification: the request to https://example.test/ did not complete (checked FIXED-1700000000).',
                $html,
            );
            self::assertStringContainsString('Transport error: &lt;em&gt;timeout&lt;/em&gt;', $html);
            self::assertStringNotContainsString('<em>', $html);
        }

        public function testSectionStatesWhenNoVerificationWasRecordedOrTheRecordCannotBeValidated(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $stored = null;

            ob_start();
            $this->admin($baseline, $groups, $redirects, lastVerification: $stored)->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('No verification has been recorded yet.', $html);

            $stored = ['reachable' => true, 'status' => 'not-an-int'];

            ob_start();
            $this->admin($baseline, $groups, $redirects, lastVerification: $stored)->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('the stored record could not be read or validated', $html);
            self::assertStringNotContainsString('Last verification', $html);

            $stored = null;

            ob_start();
            $this->admin(
                $baseline,
                $groups,
                $redirects,
                lastVerification: $stored,
                lastVerificationReadable: false,
            )->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('the stored record could not be read or validated', $html);
        }

        public function testVerifyNoticesUseAccurateNativeSeverities(): void
        {
            $baseline = false;
            $groups = [];
            $redirects = [];
            $admin = $this->admin($baseline, $groups, $redirects);

            foreach ([
                'verify_reached' => 'info',
                'verify_unreachable' => 'warning',
                'nothing_to_verify' => 'info',
                'verify_write_failed' => 'error',
            ] as $notice => $severity) {
                ob_start();
                $admin->renderToolSection($notice);
                $html = (string) ob_get_clean();
                self::assertStringContainsString('notice notice-' . $severity, $html, $notice);
            }

            ob_start();
            $admin->renderToolSection('verify_reached');
            $reached = (string) ob_get_clean();

            ob_start();
            $admin->renderToolSection('verify_unreachable');
            $unreachable = (string) ob_get_clean();

            self::assertStringContainsString('the site answered', $reached);
            self::assertStringContainsString('did not reach the site', $unreachable);
            self::assertStringContainsString('no request was made and nothing was verified', (string) $this->renderedNotice($admin, 'nothing_to_verify'));
            self::assertStringContainsString('could not store the result', (string) $this->renderedNotice($admin, 'verify_write_failed'));
        }

        private function renderedNotice(SecurityHeadersAdmin $admin, string $notice): string
        {
            ob_start();
            $admin->renderToolSection($notice);

            return (string) ob_get_clean();
        }

        /** @return array<string, mixed> */
        private function selectedPost(string $command, mixed $selection, bool $acknowledge = false): array
        {
            $post = [
                'command' => $command,
                'groups' => $selection,
                '_wpnonce' => 'valid',
            ];
            if ($acknowledge) {
                $post['acknowledgement'] = '1';
            }

            return $post;
        }

        /** @return array<string, string> */
        private function groupPost(string $group, string $command, bool $acknowledge = false): array
        {
            $post = [
                'target' => 'group',
                'group' => $group,
                'command' => $command,
                '_wpnonce' => 'valid',
            ];
            if ($acknowledge) {
                $post['acknowledgement'] = '1';
            }

            return $post;
        }

        /** @param list<string> $groups
         *  @param list<string> $redirects
         *  @param list<string> $verifiedActions
         */
        private function admin(
            bool &$baseline,
            array &$groups,
            array &$redirects,
            bool $authorized = true,
            bool $nonceValid = true,
            bool $writeSucceeds = true,
            bool $hstsReady = true,
            array &$verifiedActions = [],
            ?bool $baselineWriteSucceeds = null,
            ?bool $groupsWriteSucceeds = null,
            array &$writeOrder = [],
            mixed &$lastVerification = null,
            array &$verifyRequests = [],
            mixed $httpResponse = ['response' => ['code' => 200], 'headers' => []],
            bool $lastVerificationReadable = true,
            bool $lastVerificationWriteSucceeds = true,
            ?callable $formatDate = null,
            ?HeaderResponseVerifier $verifier = null,
        ): SecurityHeadersAdmin {
            $baselineWriteSucceeds ??= $writeSucceeds;
            $groupsWriteSucceeds ??= $writeSucceeds;
            $policy = new SecurityHeadersPolicy(
                static function () use (&$baseline): bool {
                    return $baseline;
                },
                static function (bool $enabled) use (&$baseline, $baselineWriteSucceeds, &$writeOrder): bool {
                    $writeOrder[] = 'baseline';
                    if ($baselineWriteSucceeds) {
                        $baseline = $enabled;
                    }

                    return $baselineWriteSucceeds;
                },
                static function () use (&$groups): array {
                    return $groups;
                },
                static function (array $enabledGroups) use (&$groups, $groupsWriteSucceeds, &$writeOrder): bool {
                    $writeOrder[] = 'groups';
                    if ($groupsWriteSucceeds) {
                        $groups = $enabledGroups;
                    }

                    return $groupsWriteSucceeds;
                },
                static fn (): bool => true,
            );

            $verifier ??= new HeaderResponseVerifier(
                static function (string $url, array $args) use (&$verifyRequests, $httpResponse): mixed {
                    $verifyRequests[] = ['url' => $url, 'args' => $args];

                    return $httpResponse;
                },
                static fn (): string => 'https://example.test/',
                static fn (): int => 1_700_000_000,
                static fn (): string => '9.9.9',
            );

            $readLastVerification = static function () use (&$lastVerification, $lastVerificationReadable): mixed {
                if (! $lastVerificationReadable) {
                    throw new \RuntimeException('unreadable');
                }

                return $lastVerification;
            };
            $writeLastVerification = static function (array $record) use (&$lastVerification, $lastVerificationWriteSucceeds): bool {
                if (! $lastVerificationWriteSucceeds) {
                    return false;
                }

                $lastVerification = $record;

                return true;
            };

            return new SecurityHeadersAdmin(
                $policy,
                static fn (string $capability): bool => $authorized && $capability === 'manage_options',
                static function (string $nonce, string $action) use ($nonceValid, &$verifiedActions): bool {
                    $verifiedActions[] = $action;

                    return $nonceValid && $nonce === 'valid';
                },
                static function (string $url) use (&$redirects): bool {
                    $redirects[] = $url;

                    return true;
                },
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static function (): void {},
                static fn (): bool => $hstsReady,
                $readLastVerification,
                $writeLastVerification,
                $formatDate ?? static fn (int $timestamp): string => 'DATE-' . $timestamp,
                $verifier,
            );
        }
    }
}
