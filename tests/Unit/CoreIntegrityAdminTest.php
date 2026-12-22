<?php

declare(strict_types=1);

namespace {
    if (! function_exists('__')) {
        function __(string $text, string $domain = 'default'): string { return $text; }
    }
    if (! function_exists('esc_html')) {
        function esc_html(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('esc_html__')) {
        function esc_html__(string $value, string $domain): string { return esc_html($value); }
    }
    if (! function_exists('esc_attr')) {
        function esc_attr(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('esc_url')) {
        function esc_url(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('esc_textarea')) {
        function esc_textarea(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
    }
    if (! function_exists('wp_nonce_field')) {
        function wp_nonce_field(string $action): void { echo '<input type="hidden" name="_wpnonce" value="nonce-for-' . esc_attr($action) . '">'; }
    }
    if (! function_exists('submit_button')) {
        function submit_button(string $label, string $type = 'primary'): void { echo '<button type="submit" class="button">' . esc_html($label) . '</button>'; }
    }
    if (! function_exists('wp_unslash')) {
        function wp_unslash(string $value): string { return stripslashes($value); }
    }
    if (! function_exists('sanitize_text_field')) {
        function sanitize_text_field(string $value): string { return trim(strip_tags($value)); }
    }
}

namespace BastionSecurityWP\Tests\Unit {
    use BastionSecurityWP\Admin\CoreIntegrityAdmin;
    use BastionSecurityWP\Security\CoreChecksumVerifier;
    use PHPUnit\Framework\TestCase;

    /**
     * The core checksum panel: one command behind its own operation-bound
     * nonce and the capability, a rendering that only reads the stored state
     * (it never fetches a manifest, probes a file, or writes an option), and
     * copy that states every limit the verifier has.
     */
    final class CoreIntegrityAdminTest extends TestCase
    {
        private const MD5_A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        private const MD5_B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        private const MD5_C = 'cccccccccccccccccccccccccccccccc';

        /** @var array<string, mixed> */
        private array $store = [];

        public function testCapabilityRefusedRendersNothingAndPerformsNoVerify(): void
        {
            $h = $this->admin(authorized: false);

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertSame('', $html, 'A user without the capability must see nothing.');

            $before = $this->store;
            $h['admin']->handle($this->payload('verify'));

            self::assertSame($before, $this->store, 'A refused capability must not write the state option.');
            self::assertSame(0, $h['calls']['http'], 'A refused capability must never fetch the manifest.');
            self::assertSame(0, $h['calls']['exists'], 'A refused capability must never probe a file.');
            self::assertStringContainsString('forbidden', $h['redirects'][0]);
            self::assertSame(1, $h['terminations']);
        }

        public function testTheCommandIsRefusedWithoutPostTheTargetTheAllowlistAndItsOwnNonce(): void
        {
            $get = $this->admin(method: 'GET');
            $get['admin']->handle($this->payload('verify'));
            self::assertStringContainsString('invalid_request', $get['redirects'][0], 'A non-POST request is refused.');

            $target = $this->admin();
            $target['admin']->handle(['_wpnonce' => 'valid', 'target' => 'other', 'command' => 'verify']);
            self::assertStringContainsString('invalid_command', $target['redirects'][0], 'A foreign target is refused.');

            $command = $this->admin();
            $command['admin']->handle($this->payload('save'));
            self::assertStringContainsString('invalid_command', $command['redirects'][0], 'A command outside the allowlist is refused.');

            $nonce = $this->admin(nonceValid: false);
            $nonce['admin']->handle($this->payload('verify'));
            self::assertStringContainsString('invalid_nonce', $nonce['redirects'][0], 'A wrong nonce is refused.');

            foreach ([$get, $target, $command, $nonce] as $refused) {
                self::assertSame(0, $refused['calls']['http'], 'A refused command must never fetch the manifest.');
                self::assertSame(0, $refused['calls']['exists'], 'A refused command must never probe a file.');
                self::assertSame(1, count($refused['redirects']));
            }
            self::assertSame([], $this->store, 'A refused command must never write the state option.');
        }

        public function testTheVerifyCommandVerifiesItsOwnNonceAndRedirectsToTheIntegrityTabSection(): void
        {
            $h = $this->admin();
            $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(['wp-includes/version.php' => self::MD5_A]);

            $h['admin']->handle($this->payload('verify'));

            self::assertSame(
                [CoreIntegrityAdmin::nonceAction('verify')],
                $h['nonceActions'],
                'The command verifies against its own operation-bound nonce action.'
            );
            self::assertSame('bastion_security_wp_core_integrity:core_integrity:verify', CoreIntegrityAdmin::nonceAction('verify'));
            self::assertSame('bastion_security_wp_core_integrity', CoreIntegrityAdmin::POST_ACTION);
            self::assertSame('core_integrity', CoreIntegrityAdmin::TARGET);
            self::assertSame('manage_options', CoreIntegrityAdmin::CAPABILITY);
            self::assertSame('bastion_core_integrity_notice', CoreIntegrityAdmin::NOTICE_QUERY);
            self::assertSame(
                'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=integrity&bastion_core_integrity_notice=verified#bastion-core-integrity',
                $h['redirects'][0],
                'The redirect returns to the integrity tab anchored at the core integrity section.'
            );
            self::assertSame(1, $h['calls']['http']);
            self::assertSame(1, $h['terminations']);
            self::assertIsArray($this->store[CoreChecksumVerifier::STATE_OPTION_NAME] ?? null, 'The run stored its state.');
        }

        public function testTheVerifyCommandRedirectsWithTheManifestOutcome(): void
        {
            $cases = [
                'verified' => [static fn (string $url, array $args): mixed => self::manifestResponse(['wp-includes/version.php' => self::MD5_A]), CoreChecksumVerifier::STATUS_CHECKED],
                'manifest_unavailable' => [static fn (string $url, array $args): mixed => null, CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE],
                'manifest_invalid' => [static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => 'not json'], CoreChecksumVerifier::STATUS_MANIFEST_INVALID],
                'manifest_not_served' => [static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => '{"checksums":false}'], CoreChecksumVerifier::STATUS_MANIFEST_NOT_SERVED],
            ];

            foreach ($cases as $notice => [$http, $status]) {
                $h = $this->admin();
                $h['control']->http = $http;

                $h['admin']->handle($this->payload('verify'));

                self::assertStringContainsString(
                    '&' . CoreIntegrityAdmin::NOTICE_QUERY . '=' . $notice . '#bastion-core-integrity',
                    $h['redirects'][0],
                    'The redirect names the outcome of the run.'
                );
                self::assertSame($status, $this->store[CoreChecksumVerifier::STATE_OPTION_NAME]['status'] ?? null);
            }
        }

        public function testRenderingNeverVerifiesAndWritesNoOption(): void
        {
            $h = $this->admin(stored: $this->state());
            $before = $this->store;

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertSame(0, $h['calls']['http'], 'Rendering must never fetch the manifest.');
            self::assertSame(0, $h['calls']['exists'], 'Rendering must never probe a file.');
            self::assertSame($before, $this->store, 'Rendering must not write or delete an option.');
            self::assertNotSame('', $html);
        }

        public function testTheRunFormCarriesTheOperationBoundNonceAndAdminPostAction(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('<section id="bastion-core-integrity"', $html);
            self::assertStringContainsString('</section>', $html);
            self::assertStringContainsString('action="https://example.test/wp-admin/admin-post.php"', $html);
            self::assertStringContainsString('name="action" value="bastion_security_wp_core_integrity"', $html);
            self::assertStringContainsString('name="target" value="core_integrity"', $html);
            self::assertStringContainsString('name="command" value="verify"', $html);
            self::assertStringContainsString('name="_wpnonce" value="nonce-for-bastion_security_wp_core_integrity:core_integrity:verify"', $html);
        }

        public function testRenderingShowsTheLastStateProgressAndCounts(): void
        {
            $h = $this->admin(stored: [
                'core_version' => '6.8.1',
                'locale' => 'es_ES',
                'cursor' => 150,
                'total' => 200,
                'hashed_this_run' => 149,
                'pass_complete' => false,
                'changed' => ['total' => 1, 'items' => [['path' => 'wp-admin/changed.php', 'expected' => self::MD5_B, 'actual' => self::MD5_C]]],
                'missing' => ['total' => 2, 'items' => ['wp-admin/a.php', 'wp-admin/b.php']],
                'unreadable' => ['total' => 1, 'items' => ['wp-content/keep.php']],
                'skipped' => ['total' => 1, 'items' => ['wp-includes/huge.php']],
                'last_run_at' => 1_700_000_000,
                'status' => CoreChecksumVerifier::STATUS_CHECKED,
            ]);

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('DATE-1700000000', $decoded, 'The last run date is shown.');
            self::assertStringContainsString('core version 6.8.1', $decoded);
            self::assertStringContainsString('locale es_ES', $decoded);
            self::assertStringContainsString('checked', $decoded, 'The stored status is shown.');
            self::assertStringContainsString('150 of 200 manifest entries visited', $decoded, 'The pass progress is shown as cursor over total.');
            self::assertStringContainsString('this run hashed 149 file(s)', $decoded);
            self::assertStringContainsString('<div class="bastion-progress" role="progressbar" aria-valuemin="0" aria-valuemax="200" aria-valuenow="150"', $decoded, 'The pass progress renders as a labelled progressbar.');
            self::assertStringContainsString('class="bastion-progress-fill" style="width:75%"', $decoded, 'The fill width comes from the stored cursor.');
            self::assertStringContainsString('The pass is not complete', $decoded);
            self::assertStringContainsString('<div class="bastion-stats">', $decoded, 'The four counts render as stat tiles.');
            self::assertStringContainsString('<span>Changed</span><strong>1</strong>', $decoded);
            self::assertStringContainsString('<span>Missing</span><strong>2</strong>', $decoded);
            self::assertStringContainsString('<span>Unreadable</span><strong>1</strong>', $decoded);
            self::assertStringContainsString('<span>Skipped</span><strong>1</strong>', $decoded);
            self::assertStringContainsString('<table class="bastion-table', $decoded, 'The four lists render as tables.');
            self::assertStringContainsString('<td class="bastion-mono">wp-admin/changed.php</td>', $decoded, 'Paths render in monospace.');
            self::assertStringContainsString('wp-admin/changed.php', $decoded);
            self::assertStringContainsString(self::MD5_B, $decoded, 'The expected md5 is shown.');
            self::assertStringContainsString(self::MD5_C, $decoded, 'The actual md5 is shown.');
            self::assertStringContainsString('wp-admin/a.php', $decoded);
            self::assertStringContainsString('wp-content/keep.php', $decoded);
            self::assertStringContainsString('wp-includes/huge.php', $decoded);
            self::assertSame(substr_count($decoded, '<div'), substr_count($decoded, '</div>'), 'The card wrappers are balanced.');
        }

        public function testACompletedPassIsStatedAsCompleteAndAnnouncesTheNextPassReset(): void
        {
            $h = $this->admin(stored: [
                'cursor' => 3,
                'total' => 3,
                'hashed_this_run' => 3,
                'pass_complete' => true,
            ]);

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('The pass is complete', $decoded);
            self::assertStringContainsString('The next run starts a new pass and clears these findings', $decoded);
            self::assertStringNotContainsString('The pass is not complete', $decoded);
        }

        public function testRenderingEscapesStoredPathsAndMd5Values(): void
        {
            $h = $this->admin(stored: [
                'changed' => ['total' => 1, 'items' => [[
                    'path' => 'wp-content/<script>alert("x")</script>&.php',
                    'expected' => self::MD5_B,
                    'actual' => self::MD5_C,
                ]]],
                'missing' => ['total' => 1, 'items' => ['wp-admin/<img src=x onerror=alert(1)>.php']],
            ]);

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringNotContainsString('<script>alert', $html, 'A stored path must never be emitted as markup.');
            self::assertStringNotContainsString('<img src=x', $html, 'A stored missing path must never be emitted as markup.');
            self::assertStringContainsString(
                'wp-content/&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;&amp;.php',
                $html,
                'The stored path is rendered HTML escaped.'
            );
            self::assertStringContainsString('wp-admin/&lt;img src=x onerror=alert(1)&gt;.php', $html);
            self::assertStringContainsString(self::MD5_B, $html);
            self::assertStringContainsString(self::MD5_C, $html);
        }

        public function testThePanelStatesTheHonestLimits(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString(
                "official WordPress.org checksum manifest for the exact WordPress version and the installed core package's locale",
                $decoded,
                'The panel states which manifest locale is used.'
            );
            self::assertStringContainsString(
                "never from the site's interface locale",
                $decoded,
                'The panel states that the interface locale does not select the manifest.'
            );
            self::assertStringContainsString(
                'Files that are not in the manifest are not reported',
                $decoded,
                'The panel states that unlisted files are outside the comparison.'
            );
            self::assertStringContainsString(
                'requests the en_US manifest once',
                $decoded,
                'The panel states the English fallback.'
            );
            self::assertStringContainsString(
                'wp-includes/version.php is not compared and is reported as skipped (not verified), never as changed or a match',
                $decoded,
                'The panel states that version.php is unverified on the fallback.'
            );
            self::assertStringContainsString(
                'Entries under wp-content/ are not compared, counted in the total or reported by this check',
                $decoded,
                'The panel states that wp-content is outside this check.'
            );
            self::assertStringContainsString(
                'the file change tripwire watches their executable files instead',
                $decoded,
                'The panel points to the tripwire for wp-content executable files.'
            );
            self::assertStringContainsString(
                'one click repeats steps of about 3 seconds until the pass completes',
                $decoded,
                'The panel states the JavaScript one-click flow.'
            );
            self::assertStringContainsString(
                'Stop ends after the current step and keeps the progress',
                $decoded,
                'The panel states what the Stop button does.'
            );
            self::assertStringContainsString(
                'the same form submits one budgeted request of about 20 seconds',
                $decoded,
                'The panel states the no-JavaScript budget.'
            );
            self::assertStringNotContainsString(
                'A full pass covers the manifest over several runs',
                $decoded,
                'The panel drops the old claim that one run is one slice.'
            );
            self::assertStringContainsString(
                'fetches the manifest from api.wordpress.org',
                $decoded,
                'The panel states that every run fetches the manifest.'
            );
            self::assertStringContainsString('nothing is cached', $decoded);
            self::assertStringContainsString(
                'the previous progress and findings are left untouched',
                $decoded,
                'The panel states what a network failure leaves behind.'
            );
            self::assertStringContainsString('unreachable', $decoded, 'The panel states the degraded mode in words.');
            self::assertStringContainsString(
                'never repaired, quarantined or deleted',
                $decoded,
                'The panel states that the comparison never repairs.'
            );
            self::assertStringContainsString(
                'Results accumulate during a pass and reset when a new pass starts',
                $decoded,
                'The panel states how findings accumulate and reset.'
            );
            self::assertStringContainsString(
                'skipped as unverifiable, never as a match',
                $decoded,
                'The panel states that an unverifiable or skipped file is never a match.'
            );
            self::assertStringContainsString(
                'so is wp-includes/version.php on the en_US fallback',
                $decoded,
                'The skipped wording covers both the size bound and the fallback version.php.'
            );
        }

        public function testTheNotServedMessageDescribesTheMissingVersionManifestWithoutBlamingTheSiteLocale(): void
        {
            $h = $this->admin(stored: [
                'locale' => 'es_ES',
                'status' => CoreChecksumVerifier::STATUS_MANIFEST_NOT_SERVED,
            ]);

            ob_start();
            $h['admin']->renderToolSection('manifest_not_served');
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString(
                'WordPress.org does not publish a usable checksum manifest for this WordPress version (including the en_US manifest), so no comparison happened on this run and the previous progress and findings are untouched.',
                $decoded,
                'The stored not-served status names the missing version manifest, including the en_US fallback.'
            );
            self::assertStringContainsString(
                'WordPress.org does not publish a usable checksum manifest for this WordPress version (including the en_US manifest), so no comparison happened. The previous progress and findings are untouched.',
                $decoded,
                'The redirect notice states the same honest cause.'
            );
            self::assertStringNotContainsString('for this exact version and locale', $decoded);
        }

        public function testRenderingWithNoStoredStateSaysSoInsteadOfShowingACleanSite(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('No verification run has been recorded yet', $decoded);
            self::assertStringContainsString('not proof that the core files are unmodified', $decoded);
        }

        public function testAMalformedStoredStateRendersAsNoResultsWithoutAFatal(): void
        {
            $h = $this->admin(stored: ['schema' => 99, 'broken' => true]);

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('No verification run has been recorded yet', $decoded);
            self::assertStringNotContainsString('The pass is complete', $decoded);
        }

        public function testAnUnreachableManifestIsReportedAsUnreachableAndKeepsTheStoredProgress(): void
        {
            $entries = [];
            for ($i = 0; $i < 200; ++$i) {
                $entries[sprintf('wp-includes/file-%03d.php', $i)] = self::MD5_A;
            }

            $h = $this->admin();
            $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(
                ['wp-includes/file-005.php' => self::MD5_B] + $entries
            );
            $h['control']->size = static fn (string $path): int|false => 100;
            $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;
            $h['control']->afterWrite = static function () use (&$h): void {
                $h['control']->now += 25;
            };

            $h['admin']->handle($this->payload('verify'));
            self::assertStringContainsString('&' . CoreIntegrityAdmin::NOTICE_QUERY . '=verified#', (string) $h['redirects'][0]);
            $storedBefore = $this->store[CoreChecksumVerifier::STATE_OPTION_NAME];

            $h['control']->http = static fn (string $url, array $args): mixed => null;
            $h['admin']->handle($this->payload('verify'));

            self::assertStringContainsString('&' . CoreIntegrityAdmin::NOTICE_QUERY . '=manifest_unavailable#', (string) $h['redirects'][1]);

            $after = $this->store[CoreChecksumVerifier::STATE_OPTION_NAME];
            self::assertSame($storedBefore['cursor'], $after['cursor'], 'A network failure leaves the stored progress untouched.');
            self::assertSame($storedBefore['changed'], $after['changed'], 'A network failure leaves the accumulated findings untouched.');

            ob_start();
            $h['admin']->renderToolSection('manifest_unavailable');
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('unreachable', $decoded, 'The panel calls an unreachable manifest what it is.');
            self::assertStringContainsString('no comparison happened', $decoded);
            self::assertStringContainsString('150 of 200 manifest entries visited', $decoded, 'The panel still shows the progress the outage did not touch.');
            self::assertStringContainsString('wp-includes/file-005.php', $decoded, 'The finding accumulated before the outage is still listed.');
        }

        public function testATruncatedListStatesHowManyAreShown(): void
        {
            $items = [];
            for ($i = 0; $i < 50; ++$i) {
                $items[] = ['path' => sprintf('wp-admin/changed-%03d.php', $i), 'expected' => self::MD5_B, 'actual' => self::MD5_A];
            }

            $h = $this->admin(stored: [
                'changed' => ['total' => 60, 'items' => $items],
                'missing' => ['total' => 55, 'items' => array_map(static fn (int $i): string => sprintf('wp-admin/gone-%03d.php', $i), range(0, 49))],
            ]);

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('<span>Changed</span><strong>60</strong>', $decoded, 'The count keeps the real total.');
            self::assertStringContainsString('Showing 50 of 60 changed file(s)', $decoded, 'The panel states that a list is bounded.');
            self::assertStringContainsString('<span>Missing</span><strong>55</strong>', $decoded);
            self::assertStringContainsString('Showing 50 of 55 missing file(s)', $decoded);
        }

        public function testTheBusyOutcomeRedirectsWithItsOwnNoticeAndNeverStoresBusy(): void
        {
            $h = $this->admin(locked: true, locked_at: 1_700_000_000);
            $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(['wp-includes/version.php' => self::MD5_A]);

            $h['admin']->handle($this->payload('verify'));

            self::assertStringContainsString(
                '&' . CoreIntegrityAdmin::NOTICE_QUERY . '=busy#bastion-core-integrity',
                $h['redirects'][0]
            );
            self::assertSame(0, $h['calls']['http'], 'A busy run fetches no manifest.');
            self::assertSame(0, $h['calls']['exists'], 'A busy run probes no file.');
            self::assertSame([], $this->store, 'Busy is never stored.');

            ob_start();
            $h['admin']->renderToolSection('busy');
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('notice notice-warning bastion-notice', $decoded, 'The busy notice is a warning.');
            self::assertStringContainsString('Another core verification run is already in progress. No change was made.', $decoded);
            self::assertStringContainsString('No verification run has been recorded yet', $decoded, 'Nothing was stored by the busy run.');
        }

        public function testAStoredBusyStatusIsNeverShownAsARunOutcome(): void
        {
            $h = $this->admin(stored: ['status' => CoreChecksumVerifier::STATUS_BUSY]);

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('No verification run has been recorded yet', $decoded, 'Busy is not a stored state, so a stored busy reads as absent.');
            self::assertStringNotContainsString('Another core verification run is already in progress', $decoded);
            self::assertStringNotContainsString('>busy</span>', $decoded);
        }

        public function testThePanelStatesTheConcurrencyLockLimit(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString(
                'A lock option prevents two overlapping verification runs: a run that finds the lock held stops without fetching or probing anything, and the lock is released only by the run that took it.',
                $decoded
            );
        }

        public function testTheAjaxStepIsPostOnlyCapabilityGatedAndUsesItsOwnNonceWithoutChangingAnything(): void
        {
            self::assertSame('bastion_security_wp_core_integrity_step', CoreIntegrityAdmin::AJAX_ACTION);
            self::assertNotSame(
                CoreIntegrityAdmin::nonceAction('verify'),
                CoreIntegrityAdmin::ajaxNonceAction(),
                'The AJAX action has its own nonce action, different from the form command nonce.'
            );
            self::assertSame('bastion_security_wp_core_integrity:core_integrity:step', CoreIntegrityAdmin::ajaxNonceAction());
            self::assertSame(3, CoreIntegrityAdmin::AJAX_BUDGET_SECONDS);
            self::assertSame(20, CoreIntegrityAdmin::FORM_BUDGET_SECONDS);

            $cases = [
                'get request' => [$this->admin(method: 'GET'), $this->ajaxPayload(), 405, 'invalid_request'],
                'missing capability' => [$this->admin(authorized: false), $this->ajaxPayload(), 403, 'forbidden'],
                'wrong nonce' => [$this->admin(nonceValid: false), $this->ajaxPayload(), 403, 'invalid_nonce'],
            ];

            foreach ($cases as $label => [$h, $payload, $expectedStatus, $expectedCode]) {
                $h['admin']->handleAjax($payload);

                self::assertCount(1, $h['responses'], $label . ' answers once.');
                self::assertSame($expectedStatus, $h['responses'][0]['status'], $label . ' answers 4xx.');
                self::assertSame($expectedCode, $h['responses'][0]['payload']['status'] ?? null, $label . ' names its refusal.');
                self::assertSame(
                    ['status', 'cursor', 'total', 'pass_complete', 'changed', 'missing', 'unreadable', 'skipped'],
                    array_keys($h['responses'][0]['payload']),
                    $label . ' carries only the documented minimal shape.'
                );
                self::assertSame(0, $h['calls']['http'], $label . ' fetches no manifest.');
                self::assertSame(0, $h['calls']['exists'], $label . ' probes no file.');
                self::assertSame([], $h['writes'], $label . ' writes no state.');
                self::assertSame([], $this->store, $label . ' changes nothing.');
                self::assertSame(1, $h['terminations']);
            }

            $nonceAdmin = $this->admin();
            $nonceAdmin['admin']->handleAjax($this->ajaxPayload());
            self::assertSame([CoreIntegrityAdmin::ajaxNonceAction()], $nonceAdmin['nonceActions'], 'Only the AJAX nonce action is verified.');
        }

        public function testTheAjaxStepRunsABudgetedPassAndAnswersOnlyTheDocumentedFields(): void
        {
            $entries = [];
            for ($i = 0; $i < 500; ++$i) {
                $entries[sprintf('wp-includes/file-%03d.php', $i)] = self::MD5_A;
            }

            $h = $this->admin();
            $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(
                ['wp-includes/file-005.php' => self::MD5_B] + $entries
            );
            $h['control']->size = static fn (string $path): int|false => 100;
            $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;
            $h['control']->afterWrite = static function () use (&$h): void {
                $h['control']->now += 4;
            };

            $h['admin']->handleAjax($this->ajaxPayload());

            self::assertCount(1, $h['responses']);
            self::assertSame(200, $h['responses'][0]['status']);
            $payload = $h['responses'][0]['payload'];
            self::assertSame(['status', 'cursor', 'total', 'pass_complete', 'changed', 'missing', 'unreadable', 'skipped'], array_keys($payload));
            self::assertSame(CoreChecksumVerifier::STATUS_CHECKED, $payload['status']);
            self::assertSame(150, $payload['cursor'], 'The AJAX request runs with its 3 s budget, checking between slices.');
            self::assertSame(500, $payload['total']);
            self::assertFalse($payload['pass_complete']);
            self::assertSame(1, $payload['changed']);
            self::assertSame(0, $payload['missing']);
            self::assertSame(0, $payload['unreadable']);
            self::assertSame(0, $payload['skipped']);
            self::assertCount(1, $h['writes'], 'The AJAX run persists its first slice before the budget stops it.');
            self::assertSame(1, $h['calls']['http'], 'The AJAX request downloads the manifest once for its slices.');
            $encoded = (string) json_encode($payload);
            self::assertStringNotContainsString('wp-includes/', $encoded, 'No path is exposed in the JSON answer.');
            self::assertStringNotContainsString(self::MD5_A, $encoded, 'No hash is exposed in the JSON answer.');
            self::assertStringNotContainsString(self::MD5_B, $encoded, 'No hash is exposed in the JSON answer.');
            self::assertStringNotContainsString('error', strtolower($encoded), 'No raw error is exposed in the JSON answer.');

            $complete = $this->admin();
            $complete['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse([
                'wp-admin/a.php' => self::MD5_A,
                'wp-admin/b.php' => self::MD5_A,
            ]);
            $complete['control']->size = static fn (string $path): int|false => 10;
            $complete['control']->md5 = static fn (string $path): string|false => self::MD5_A;

            $complete['admin']->handleAjax($this->ajaxPayload());
            $final = $complete['responses'][0]['payload'];
            self::assertSame(200, $complete['responses'][0]['status']);
            self::assertTrue($final['pass_complete']);
            self::assertSame(2, $final['cursor']);
            self::assertSame(2, $final['total']);
        }

        public function testTheAjaxStepAnswersBusyAndManifestFailuresWithTheMinimalShape(): void
        {
            $busy = $this->admin(locked: true, locked_at: 1_700_000_000);
            $busy['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse(['wp-includes/version.php' => self::MD5_A]);

            $busy['admin']->handleAjax($this->ajaxPayload());

            self::assertSame(200, $busy['responses'][0]['status']);
            self::assertSame(CoreChecksumVerifier::STATUS_BUSY, $busy['responses'][0]['payload']['status']);
            self::assertSame(['status', 'cursor', 'total', 'pass_complete', 'changed', 'missing', 'unreadable', 'skipped'], array_keys($busy['responses'][0]['payload']));
            self::assertSame(0, $busy['calls']['http']);
            self::assertSame([], $busy['writes']);

            foreach ([
                'unavailable' => [static fn (string $url, array $args): mixed => null, CoreChecksumVerifier::STATUS_MANIFEST_UNAVAILABLE],
                'invalid' => [static fn (string $url, array $args): mixed => ['response' => ['code' => 200], 'body' => 'not json'], CoreChecksumVerifier::STATUS_MANIFEST_INVALID],
            ] as $label => [$http, $expectedStatus]) {
                $h = $this->admin();
                $h['control']->http = $http;

                $h['admin']->handleAjax($this->ajaxPayload());

                self::assertSame(200, $h['responses'][0]['status'], $label . ' answers a run outcome with 200.');
                self::assertSame($expectedStatus, $h['responses'][0]['payload']['status']);
                self::assertSame(['status', 'cursor', 'total', 'pass_complete', 'changed', 'missing', 'unreadable', 'skipped'], array_keys($h['responses'][0]['payload']));
                self::assertFalse($h['responses'][0]['payload']['pass_complete']);
                self::assertStringNotContainsString('error', strtolower((string) json_encode($h['responses'][0]['payload'])));
            }
        }

        public function testTheNoJavaScriptPostFormUsesATwentySecondBudgetAndSaysHowFarAPartialPassGot(): void
        {
            $entries = [];
            for ($i = 0; $i < 400; ++$i) {
                $entries[sprintf('wp-includes/file-%03d.php', $i)] = self::MD5_A;
            }

            $h = $this->admin();
            $h['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse($entries);
            $h['control']->size = static fn (string $path): int|false => 100;
            $h['control']->md5 = static fn (string $path): string|false => self::MD5_A;
            $h['control']->afterWrite = static function () use (&$h): void {
                $h['control']->now += 10;
            };

            $h['admin']->handle($this->payload('verify'));

            self::assertStringContainsString('&' . CoreIntegrityAdmin::NOTICE_QUERY . '=verified#', $h['redirects'][0]);
            self::assertSame(2, count($h['writes']), 'The form POST runs a 20 s budget, completing two slices before its time is spent.');
            self::assertSame(1, $h['calls']['http'], 'The form POST downloads the manifest once for its slices.');
            self::assertSame(300, $this->store[CoreChecksumVerifier::STATE_OPTION_NAME]['cursor']);
            self::assertSame(400, $this->store[CoreChecksumVerifier::STATE_OPTION_NAME]['total']);
            self::assertFalse($this->store[CoreChecksumVerifier::STATE_OPTION_NAME]['pass_complete']);

            ob_start();
            $h['admin']->renderToolSection('verified');
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('stopped at 300 of 400 manifest entries', $decoded, 'The notice says how far the partial pass got.');
            self::assertStringContainsString('Another click continues the pass', $decoded, 'The notice says another click continues.');
            self::assertStringContainsString('<div class="notice notice-warning bastion-notice"><p>', $decoded, 'An unfinished pass uses warning styling, never success styling.');
            self::assertStringNotContainsString('<div class="notice notice-success bastion-notice"><p>', $decoded);

            $complete = $this->admin();
            $complete['control']->http = static fn (string $url, array $args): mixed => self::manifestResponse([
                'wp-admin/a.php' => self::MD5_A,
                'wp-admin/b.php' => self::MD5_A,
            ]);
            $complete['control']->size = static fn (string $path): int|false => 10;
            $complete['control']->md5 = static fn (string $path): string|false => self::MD5_A;
            $complete['admin']->handle($this->payload('verify'));

            ob_start();
            $complete['admin']->renderToolSection('verified');
            $completeDecoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('The verification pass completed', $completeDecoded, 'A completed pass says so in the notice.');
            self::assertStringNotContainsString('Another click continues', $completeDecoded);
            self::assertStringContainsString('<div class="notice notice-success bastion-notice"><p>', $completeDecoded, 'A completed pass keeps success styling.');
        }

        public function testTheCheckedStatusMessageDoesNotClaimTheRunComparedOnlyOneSlice(): void
        {
            $h = $this->admin(stored: ['status' => CoreChecksumVerifier::STATUS_CHECKED]);

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString(
                'The run compared the manifest with the files installed under the WordPress core directory.',
                $decoded,
                'The checked status describes the run without claiming it compared only a single slice.'
            );
            self::assertStringNotContainsString('compared a slice of the manifest', $decoded);
        }

        public function testTheScriptDataExposesTranslatedStringsAndTheAjaxConfiguration(): void
        {
            $h = $this->admin(stored: [
                'cursor' => 150,
                'total' => 200,
                'pass_complete' => false,
                'changed' => ['total' => 1, 'items' => []],
                'missing' => ['total' => 2, 'items' => []],
                'unreadable' => ['total' => 3, 'items' => []],
                'skipped' => ['total' => 4, 'items' => []],
            ]);

            $data = $h['admin']->scriptData();

            self::assertSame('https://example.test/wp-admin/admin-ajax.php', $data['ajaxUrl']);
            self::assertSame(CoreIntegrityAdmin::AJAX_ACTION, $data['action']);
            self::assertSame('ajax-nonce', $data['nonce']);
            self::assertSame([CoreIntegrityAdmin::ajaxNonceAction()], $h['noncesCreated']);
            self::assertSame(5, $data['maxRetries']);
            self::assertGreaterThan(0, $data['retryDelayMs']);
            self::assertSame(
                ['cursor' => 150, 'total' => 200, 'passComplete' => false, 'changed' => 1, 'missing' => 2, 'unreadable' => 3, 'skipped' => 4],
                $data['initial']
            );
            foreach (['progress', 'findings', 'statusRunning', 'statusRetrying', 'statusStopping', 'statusStopped', 'stop', 'manifestUnavailable', 'manifestInvalid', 'manifestNotServed', 'sessionExpired', 'permissionDenied', 'invalidResponse', 'noProgress', 'retriesExhausted', 'serverFailed'] as $key) {
                self::assertIsString($data['strings'][$key] ?? null, 'The script receives the translated string ' . $key);
                self::assertNotSame('', $data['strings'][$key], 'The script string ' . $key . ' is not empty.');
            }

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('data-bastion-core-integrity-form', $html, 'The form carries the hook the script attaches to.');
            self::assertStringNotContainsString('<progress', $html, 'The server renders no progress markup; the script creates it.');
            self::assertStringNotContainsString('<script', $html, 'The server renders no inline script.');
            self::assertDoesNotMatchRegularExpression('/\son[a-z]+\s*=/i', $html, 'No inline event handler is rendered.');
        }

        /**
         * @param array<string, mixed> $stored
         * @return array<string, mixed>
         */
        private function admin(
            bool $authorized = true,
            bool $nonceValid = true,
            string $method = 'POST',
            array $stored = [],
            bool $locked = false,
            int $locked_at = 0,
        ): array {
            $this->store = [];
            if ($stored !== []) {
                $this->store[CoreChecksumVerifier::STATE_OPTION_NAME] = $this->state($stored);
            }

            $store = &$this->store;
            $locks = [];
            if ($locked) {
                $locks[CoreChecksumVerifier::LOCK_OPTION] = 'a-token-held-by-another-run-' . max(1, $locked_at);
            }
            $control = (object) [
                'http' => static fn (string $url, array $args): mixed => null,
                'version' => '6.8.1',
                'locale' => 'es_ES',
                'exists' => static fn (string $path): bool => true,
                'size' => static fn (string $path): int|false => 100,
                'md5' => static fn (string $path): string|false => self::MD5_A,
                'now' => 1_700_000_000,
                'afterWrite' => null,
            ];
            $calls = ['http' => 0, 'exists' => 0, 'md5' => 0];
            $writes = [];
            $ui = ['redirects' => [], 'nonceActions' => [], 'noncesCreated' => [], 'responses' => [], 'terminations' => 0];

            $verifier = new CoreChecksumVerifier(
                http: static function (string $url, array $args) use (&$calls, $control): mixed {
                    ++$calls['http'];

                    return ($control->http)($url, $args);
                },
                version: static fn (): string => (string) $control->version,
                locale: static fn (): string => (string) $control->locale,
                root: static fn (): string => '/site',
                exists: static function (string $path) use (&$calls, $control): bool {
                    ++$calls['exists'];

                    return (bool) ($control->exists)($path);
                },
                sizeOf: static fn (string $path): int|false => ($control->size)($path),
                md5: static function (string $path) use (&$calls, $control): string|false {
                    ++$calls['md5'];

                    return ($control->md5)($path);
                },
                clock: static fn (): int => (int) $control->now,
                readOption: static function () use (&$store): mixed {
                    return $store[CoreChecksumVerifier::STATE_OPTION_NAME] ?? null;
                },
                writeOption: static function (array $value) use (&$store, &$writes, $control): bool {
                    $store[CoreChecksumVerifier::STATE_OPTION_NAME] = $value;
                    $writes[] = $value;
                    if (is_callable($control->afterWrite)) {
                        ($control->afterWrite)($value);
                    }

                    return true;
                },
                pluginVersion: static fn (): string => '0.6.1',
                lockRead: static function (string $name) use (&$locks): mixed {
                    return $locks[$name] ?? false;
                },
                lockAcquire: static function (string $name, string $token) use (&$locks): bool {
                    if (array_key_exists($name, $locks)) {
                        return false;
                    }
                    $locks[$name] = $token;

                    return true;
                },
                lockRelease: static function (string $name, string $token) use (&$locks): bool {
                    if (($locks[$name] ?? null) !== $token) {
                        return false;
                    }
                    unset($locks[$name]);

                    return true;
                },
            );

            $admin = new CoreIntegrityAdmin(
                $verifier,
                currentUserCan: static fn (string $capability): bool => $authorized && $capability === 'manage_options',
                verifyNonce: static function (string $nonce, string $action) use (&$ui, $nonceValid): bool {
                    $ui['nonceActions'][] = $action;

                    return $nonceValid && $nonce === 'valid';
                },
                nonceField: static fn (string $action): string => '<input type="hidden" name="_wpnonce" value="nonce-for-' . esc_attr($action) . '">',
                adminUrl: static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                requestMethod: static fn (): string => $method,
                safeRedirect: static function (string $url) use (&$ui): bool {
                    $ui['redirects'][] = $url;

                    return true;
                },
                terminate: static function () use (&$ui): void {
                    ++$ui['terminations'];
                },
                formatDate: static fn (int $timestamp): string => 'DATE-' . (string) $timestamp,
                verifyAjax: fn (): array => $verifier->runBudgeted(CoreIntegrityAdmin::AJAX_BUDGET_SECONDS),
                sendJson: static function (array $payload, int $status) use (&$ui): void {
                    $ui['responses'][] = ['status' => $status, 'payload' => $payload];
                },
                createNonce: static function (string $action) use (&$ui): string {
                    $ui['noncesCreated'][] = $action;

                    return 'ajax-nonce';
                },
            );

            $harness = ['admin' => $admin, 'control' => $control, 'writes' => &$writes];
            foreach ($calls as $key => &$value) {
                $harness['calls'][$key] = &$value;
            }
            unset($value);
            foreach ($ui as $key => &$value) {
                $harness[$key] = &$value;
            }
            unset($value);

            return $harness;
        }

        /**
         * @param array<string, mixed> $overrides
         * @return array<string, mixed>
         */
        private function state(array $overrides = []): array
        {
            return array_merge([
                'schema' => 1,
                'core_version' => '6.8.1',
                'locale' => 'es_ES',
                'cursor' => 1,
                'total' => 2,
                'hashed_this_run' => 1,
                'pass_complete' => false,
                'changed' => ['total' => 0, 'items' => []],
                'missing' => ['total' => 0, 'items' => []],
                'unreadable' => ['total' => 0, 'items' => []],
                'skipped' => ['total' => 0, 'items' => []],
                'last_run_at' => 1_700_000_000,
                'status' => CoreChecksumVerifier::STATUS_CHECKED,
            ], $overrides);
        }

        /**
         * @param array<string, string> $checksums
         * @return array<string, mixed>
         */
        private static function manifestResponse(array $checksums): array
        {
            return [
                'response' => ['code' => 200],
                'body' => (string) json_encode(['checksums' => $checksums]),
            ];
        }

        /**
         * @param array<string, string> $extra
         * @return array<string, string>
         */
        private function payload(string $command, array $extra = [], bool $nonceValid = true): array
        {
            return array_merge([
                '_wpnonce' => $nonceValid ? 'valid' : 'wrong',
                'target' => CoreIntegrityAdmin::TARGET,
                'command' => $command,
            ], $extra);
        }

        /**
         * @param array<string, string> $extra
         * @return array<string, string>
         */
        private function ajaxPayload(array $extra = []): array
        {
            return array_merge([
                'nonce' => 'valid',
                'action' => CoreIntegrityAdmin::AJAX_ACTION,
            ], $extra);
        }
    }
}
