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
        function submit_button(string $label): void { echo '<button type="submit">' . esc_html($label) . '</button>'; }
    }
    if (! function_exists('wp_unslash')) {
        function wp_unslash(string $value): string { return stripslashes($value); }
    }
    if (! function_exists('sanitize_text_field')) {
        function sanitize_text_field(string $value): string { return trim(strip_tags($value)); }
    }
}

namespace BastionSecurityWP\Tests\Unit {
    use BastionSecurityWP\Admin\FileIntegrityAdmin;
    use BastionSecurityWP\FileIntegrityBaseline;
    use BastionSecurityWP\FileIntegrityScanner;
    use BastionSecurityWP\Security\FileIntegrityAlertPolicy;
    use PHPUnit\Framework\TestCase;

    /**
     * The tripwire's panel: five commands, each behind its own nonce and the
     * capability, and a rendering that only reads stored state — it never
     * scans, never writes or deletes an option, and never claims the site is
     * secure or that mail was delivered.
     */
    final class FileIntegrityAdminTest extends TestCase
    {
        private const HASH_A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
        private const HASH_B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

        /** @var array<string, mixed> */
        private array $store = [];

        protected function tearDown(): void
        {
            unset($_POST);
        }

        public function testCapabilityRefusedRendersNothingAndPerformsNoAction(): void
        {
            $harness = $this->admin(authorized: false);

            ob_start();
            $harness['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertSame('', $html, 'A user without the capability must see nothing.');

            $before = $this->store;
            $scansBefore = $harness['scans'];
            foreach (['save', 'check', 'baseline', 'acknowledge', 'forget'] as $command) {
                $_POST = [];
                $harness['admin']->handle($this->payload($command));
            }

            self::assertSame($before, $this->store, 'A refused capability must not mutate stored state.');
            self::assertSame($scansBefore, $harness['scans'], 'A refused capability must never scan.');
            self::assertSame([], $harness['mails'], 'A refused capability must never mail.');
            self::assertSame(5, count($harness['redirects']), 'Each refused command still ends in a bounded redirect.');
        }

        public function testEachCommandRejectsAWrongNonceAndAcceptsItsOwn(): void
        {
            foreach (['save', 'check', 'baseline', 'acknowledge', 'forget'] as $command) {
                $harness = $this->admin(
                    baselineFiles: ['plugins/a.php' => self::HASH_A],
                    scanFiles: ['plugins/a.php' => self::HASH_B],
                    enabled: true,
                    nonceValid: false,
                );

                $_POST = [];
                $harness['admin']->handle($this->payload($command));

                self::assertSame(0, $harness['scans'], $command . ' must not scan before the nonce passes.');
                self::assertStringContainsString('invalid_nonce', $harness['redirects'][0], $command . ' must refuse a wrong nonce.');
                self::assertNull($harness['policy']->lastResult(), $command . ' must do nothing on a wrong nonce.');
                self::assertSame($harness['configBefore'], $harness['policy']->state(), $command . ' must not change the configuration on a wrong nonce.');
            }

            foreach (['save', 'check', 'baseline', 'acknowledge', 'forget'] as $command) {
                $harness = $this->admin(
                    baselineFiles: ['plugins/a.php' => self::HASH_A],
                    scanFiles: ['plugins/a.php' => self::HASH_B],
                    enabled: true,
                );

                $_POST = [];
                $harness['admin']->handle($this->payload($command, nonceValid: true));

                self::assertSame([FileIntegrityAdmin::nonceAction($command)], $harness['nonceActions'], $command . ' must verify against its own nonce action.');
                self::assertStringNotContainsString('invalid_nonce', $harness['redirects'][0], $command . ' must accept its own nonce.');
            }
        }

        public function testSaveEnablesAlertingAndSchedulesNothingItself(): void
        {
            $harness = $this->admin();

            $_POST = [];
            $harness['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => 'one@example.test', 'surfaces' => ['plugins', 'mu-plugins', 'themes', 'uploads']]));

            $saved = $this->store[FileIntegrityAlertPolicy::OPTION_NAME] ?? null;
            self::assertIsArray($saved);
            self::assertTrue($saved['enabled']);
            self::assertSame(['one@example.test'], $saved['recipients']);
            self::assertSame(0, $harness['cronClears'], 'The panel must never schedule or unschedule by itself.');
            self::assertStringContainsString('enabled', $harness['redirects'][0]);
        }

        public function testSaveDisablingClearsTheScheduledHookThroughTheInjectedSeam(): void
        {
            $harness = $this->admin(enabled: true);

            $_POST = [];
            $harness['admin']->handle($this->payload('save', ['recipients' => 'admin@example.test', 'surfaces' => ['plugins', 'mu-plugins', 'themes', 'uploads']]));

            $saved = $this->store[FileIntegrityAlertPolicy::OPTION_NAME] ?? null;
            self::assertIsArray($saved);
            self::assertFalse($saved['enabled'], 'An absent checkbox disables alerting.');
            self::assertSame(['admin@example.test'], $saved['recipients'], 'Disabling preserves the recipient list.');
            self::assertSame(1, $harness['cronClears'], 'Disabling clears the scheduled daily check.');
            self::assertStringContainsString('disabled', $harness['redirects'][0]);
        }

        public function testSaveHonorsThePolicyValidationOutcomes(): void
        {
            $harness = $this->admin();

            $_POST = [];
            $harness['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => 'not-an-email', 'surfaces' => ['plugins']]));
            self::assertStringContainsString('invalid_recipients', $harness['redirects'][0]);

            $harness['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => '  ', 'surfaces' => ['plugins']]));
            self::assertStringContainsString('recipients_required', $harness['redirects'][1]);

            $harness['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => 'one@example.test', 'surfaces' => ['plugins', 'mu-plugins', 'themes']]));
            $harness['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => 'one@example.test', 'surfaces' => ['plugins', 'mu-plugins', 'themes']]));
            self::assertStringContainsString('unchanged', $harness['redirects'][3]);
            self::assertIsArray($this->store[FileIntegrityAlertPolicy::OPTION_NAME] ?? null);
        }

        public function testCheckStoresAResultThroughThePolicy(): void
        {
            $harness = $this->admin(scanFiles: ['plugins/a.php' => self::HASH_A]);

            $_POST = [];
            $harness['admin']->handle($this->payload('check'));

            $result = $harness['policy']->lastResult();
            self::assertIsArray($result);
            self::assertSame('baseline_created', $result['status']);
            self::assertSame($result, $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] ?? null, 'The admin must store the cycle through the policy, never alongside it.');
            self::assertStringContainsString('check_recorded', $harness['redirects'][0]);
        }

        public function testBaselineCapturesTheScannedFiles(): void
        {
            $harness = $this->admin(scanFiles: ['themes/a.php' => self::HASH_A, 'mu-plugins/keeper.php' => self::HASH_B]);

            $_POST = [];
            $harness['admin']->handle($this->payload('baseline'));

            $baseline = $harness['baseline']->read();
            self::assertIsArray($baseline);
            self::assertSame(
                ['mu-plugins/keeper.php' => self::HASH_B, 'themes/a.php' => self::HASH_A],
                $baseline['files'],
            );
            self::assertStringContainsString('baseline_captured', $harness['redirects'][0]);
        }

        public function testBaselineCapturesTheEnumeratedPathsWithNullsForUnhashedPaths(): void
        {
            $harness = $this->admin(
                scanFiles: ['themes/a.php' => self::HASH_A],
                scanExtra: [
                    'paths' => ['mu-plugins/watched.php', 'themes/a.php'],
                    'total' => 2,
                    'hashed' => 1,
                    'remaining' => 1,
                    'pass_complete' => false,
                    'next_cursor' => 'themes/a.php',
                ],
            );

            $_POST = [];
            $harness['admin']->handle($this->payload('baseline'));

            $baseline = $harness['baseline']->read();
            self::assertIsArray($baseline);
            self::assertSame(
                ['mu-plugins/watched.php' => null, 'themes/a.php' => self::HASH_A],
                $baseline['files'],
                'The rolling manifest keeps every enumerated path; a path not hashed this cycle is watched with a null hash.'
            );
            self::assertSame('themes/a.php', $baseline['cursor'], 'The next cycle must continue after this rotation cursor.');
        }

        public function testBaselineWithoutAUsableScanWritesNothing(): void
        {
            $harness = $this->admin(scanUnavailable: true);

            $_POST = [];
            $harness['admin']->handle($this->payload('baseline'));

            self::assertNull($harness['baseline']->read(), 'No baseline is stored without a usable scan.');
            self::assertStringContainsString('scan_unavailable', $harness['redirects'][0]);
        }

        public function testAcknowledgeMarksTheListedFindingsKnown(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                scanFiles: ['plugins/a.php' => self::HASH_B],
                enabled: true,
                mailResult: false,
            );
            // One cycle with a failed mail leaves the finding unacknowledged and listed.
            $result = $harness['policy']->check();
            self::assertSame('mail_failed', $result['status']);
            self::assertFalse($harness['policy']->isKnown('plugins/a.php', self::HASH_B));

            $_POST = [];
            $harness['admin']->handle($this->payload('acknowledge'));

            self::assertTrue($harness['policy']->isKnown('plugins/a.php', self::HASH_B), 'The listed finding must be marked known.');
            self::assertSame(1, $harness['policy']->state()['known']);
            self::assertStringContainsString('acknowledged', $harness['redirects'][0]);
        }

        public function testForgetClearsTheAcknowledgements(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                scanFiles: ['plugins/a.php' => self::HASH_B],
                enabled: true,
            );
            $harness['policy']->acknowledge(['plugins/a.php' => self::HASH_B]);
            self::assertTrue($harness['policy']->isKnown('plugins/a.php', self::HASH_B));

            $_POST = [];
            $harness['admin']->handle($this->payload('forget'));

            self::assertFalse($harness['policy']->isKnown('plugins/a.php', self::HASH_B));
            self::assertSame(0, $harness['policy']->state()['known']);
            self::assertStringContainsString('cleared', $harness['redirects'][0]);

            ob_start();
            $harness['admin']->renderToolSection('cleared');
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertSame(2, substr_count($decoded, 'forgetting which changes were acknowledged'), 'The button help and the confirmation promise the same thing.');
            self::assertSame(2, substr_count($decoded, 'A file that changes again alerts again'), 'Both strings state what does alert again.');
            self::assertSame(2, substr_count($decoded, 'a change that the rolling reference already absorbed is not re-reported'), 'Both strings state what does not re-report.');
            self::assertStringNotContainsString('every current change alerts again', $decoded, 'The removed over-promise must be gone from the panel.');
        }

        public function testARemovalOfANeverHashedPathIsStatedHonestly(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/gone.php' => null, 'plugins/keep.php' => self::HASH_A],
                scanFiles: ['plugins/keep.php' => self::HASH_A],
                scanExtra: ['paths' => ['plugins/keep.php'], 'total' => 1, 'hashed' => 1, 'remaining' => 0, 'pass_complete' => true],
            );
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('plugins/gone.php', $decoded);
            self::assertStringContainsString('its content was never hashed', $decoded, 'A removal with no hash must not borrow the pending-hash sentence.');
            self::assertStringNotContainsString('it is recorded at that file', $decoded, 'Nothing will be recorded for a path that left the watched set.');
        }

        public function testRenderingNeverScansAndWritesNoOption(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                scanFiles: ['plugins/a.php' => self::HASH_B],
                enabled: true,
                mailResult: false,
            );
            $harness['policy']->check(); // a stored cycle with an unacknowledged stored finding exists
            $scansBefore = $harness['scans'];
            $before = $this->store;

            ob_start();
            $harness['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertSame($scansBefore, $harness['scans'], 'Rendering must never scan.');
            self::assertSame($before, $this->store, 'Rendering must not write or delete an option.');
            self::assertStringContainsString('plugins/a.php', $html);
            self::assertStringContainsString('Changed', $html);
            self::assertStringContainsString('not known yet', html_entity_decode($html));
        }

        public function testThePanelRendersTheCardStatusPillCountTilesAndFindingsTable(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                scanFiles: ['plugins/a.php' => self::HASH_B],
                enabled: true,
            );
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('<section id="bastion-file-integrity"', $html);
            self::assertStringContainsString('<div class="bastion-card', $html, 'The tool renders inside cards.');
            self::assertStringContainsString('<span class="bastion-pill bastion-pill--good">Enabled</span>', $html, 'The alerting state is stated once, in the header pill.');
            self::assertStringNotContainsString('<p><strong>Status:</strong> Enabled</p>', $html, 'The redundant status sentence is gone from the card body.');
            self::assertMatchesRegularExpression(
                '/<span class="bastion-pill bastion-pill--code bastion-pill--(?:good|warn|critical|info|neutral)">[a-z_]+<\/span>/',
                $html,
                'The raw cycle status is rendered as a monospace pill with a tone.'
            );
            self::assertStringContainsString('<div class="bastion-stats">', $html, 'The cycle counts are stat tiles.');
            self::assertStringContainsString('<span>Added</span><strong>0</strong>', $html);
            self::assertStringContainsString('<span>Changed</span><strong>1</strong>', $html);
            self::assertStringContainsString('<table class="bastion-table', $html, 'Findings render as a table.');
            self::assertSame(substr_count($html, '<div'), substr_count($html, '</div>'), 'The card wrappers are balanced.');

            $clean = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                scanFiles: ['plugins/a.php' => self::HASH_A],
                enabled: true,
            );
            $clean['policy']->check();

            ob_start();
            $clean['admin']->renderToolSection();
            $emptyHtml = (string) ob_get_clean();

            self::assertStringContainsString('class="bastion-empty"', $emptyHtml, 'A cycle with no findings renders the empty state.');
            self::assertStringContainsString('This cycle reported no individual findings against the baseline.', $emptyHtml);
        }

        public function testRenderingWithNoStoredResultSaysSoInsteadOfShowingZerosAsACleanSite(): void
        {
            $harness = $this->admin(enabled: true);

            ob_start();
            $harness['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('No check cycle has run yet', html_entity_decode($html));
            self::assertStringContainsString('does not mean the site is clean', html_entity_decode($html));
        }

        public function testAMailFailedResultIsShownAsAFailedDeliveryAndNeverAsSent(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                scanFiles: ['plugins/a.php' => self::HASH_B],
                enabled: true,
                mailResult: false,
            );
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            $decoded = html_entity_decode($html);
            self::assertStringContainsString('failed', $decoded);
            self::assertStringNotContainsString('was sent', $decoded);
            self::assertStringNotContainsString('delivered successfully', $decoded);
        }

        public function testAnIncompleteCaptureIsStatedWithUnverifiableWording(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                scanFiles: ['plugins/a.php' => self::HASH_B],
                enabled: true,
                scanExtra: [
                    'truncated' => true,
                    'total' => 4000,
                    'unreadable' => ['plugins/locked.php'],
                    'skipped' => ['plugins/huge.php'],
                ],
            );
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('incomplete', $decoded);
            self::assertStringContainsString('unverifiable', $decoded);
            self::assertStringNotContainsString('unchanged', $decoded, 'An unreadable file must never be described as unchanged.');
        }

        public function testAFailedScanIsNeverReportedAsCompleteCoverage(): void
        {
            $harness = $this->admin(scanUnavailable: true);
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringNotContainsString('Coverage: complete', $decoded, 'A cycle that could not scan must not claim complete coverage.');
            self::assertStringContainsString('unknown for this cycle', $decoded);
        }

        public function testThePanelStatesTheBaselineAgeEvenBeforeAnyCycleRan(): void
        {
            $harness = $this->admin(baselineFiles: ['plugins/a.php' => self::HASH_A]);

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            // The capture date is not a property of the last cycle: a manifest
            // deleted and re-seeded before any cycle ran leaves the fresh date as
            // its only trace, so it is stated even with no stored result.
            self::assertStringContainsString('No check cycle has run yet', $decoded);
            self::assertStringContainsString('Baseline captured on', $decoded);
        }

        public function testThePanelStatesWhenTheStoredBaselineWasCaptured(): void
        {
            $harness = $this->admin(baselineFiles: ['plugins/a.php' => self::HASH_A], scanFiles: ['plugins/a.php' => self::HASH_A]);
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            // The age of the baseline is the only visible consequence of a
            // deleted manifest: nothing distinguishes a deletion from a first
            // install, so the panel has to state when the baseline was captured.
            self::assertStringContainsString('Baseline captured on', $decoded);
            self::assertStringContainsString('holding 1 watched path', $decoded);
        }

        public function testTheCycleThatStoresTheFirstBaselineDoesNotClaimAComparison(): void
        {
            $harness = $this->admin(scanFiles: ['plugins/a.php' => self::HASH_A]);
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringNotContainsString('Coverage: complete', $decoded);
            self::assertStringContainsString('stored the first baseline', $decoded);
        }

        public function testAPartialPassStatesItsProgressAndItsDetectionLimit(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                scanFiles: ['plugins/a.php' => self::HASH_B],
                scanExtra: [
                    'paths' => ['plugins/a.php', 'plugins/b.php', 'plugins/c.php'],
                    'total' => 3,
                    'hashed' => 1,
                    'remaining' => 2,
                    'pass_complete' => false,
                    'next_cursor' => 'plugins/a.php',
                ],
            );
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('hashed 1 of 3 watched files', $decoded);
            self::assertStringContainsString('2 remain', $decoded);
            self::assertStringContainsString("detected when that file's turn comes and the stored baseline already holds its content hash", $decoded, 'A partial pass must state that content changes are seen at a turn of that file.');
            self::assertStringContainsString('comparisons for that file start from the following turn', $decoded, "A partial pass must state that the recording turn does not yet compare; the detection wait is one turn longer for a file whose hash was never recorded." );
        }

        public function testACompletedPassDoesNotCarryTheAgingCaveat(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                scanFiles: ['plugins/a.php' => self::HASH_B],
                scanExtra: [
                    'paths' => ['plugins/a.php', 'plugins/b.php'],
                    'total' => 2,
                    'hashed' => 2,
                    'remaining' => 0,
                    'pass_complete' => true,
                    'next_cursor' => 'plugins/b.php',
                ],
            );
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('completed a full pass', $decoded);
            self::assertStringNotContainsString('comparisons for that file start from the following turn', $decoded);
        }

        public function testAnAddedPathWithoutAHashIsSaidToBePendingNotAcknowledged(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                scanFiles: ['plugins/a.php' => self::HASH_A],
                scanExtra: [
                    'paths' => ['plugins/a.php', 'plugins/new.php'],
                    'total' => 2,
                    'hashed' => 1,
                    'remaining' => 1,
                    'pass_complete' => false,
                ],
            );
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('plugins/new.php', $decoded);
            self::assertStringContainsString('has not been hashed yet', $decoded);
            self::assertStringContainsString("recorded at that file's first turn", $decoded, 'The pending state states when the content is recorded and when it is first compared.');
            self::assertStringNotContainsString("compared at that file's next turn", $decoded, 'The pass-progress sentence says detected, not compared; the old false promise must be gone.');
            self::assertStringNotContainsString('it alerts again on the next cycle until it is acknowledged', $decoded);
        }

        public function testThePanelStatesHowManyWatchedPathsCannotBeTrackedAtTheFootprintBound(): void
        {
            $harness = $this->admin();
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = [
                'schema' => 3,
                'status' => 'checked',
                'checked_at' => 1_700_000_000,
                'baseline_files' => 2,
                'added' => 0,
                'removed' => 0,
                'changed' => 0,
                'notified' => 0,
                'suppressed' => 0,
                'hashed' => 1,
                'remaining' => 1,
                'pass_complete' => false,
                'truncated' => true,
                'unreadable' => 0,
                'skipped' => 0,
                'findings' => [],
                'findings_total' => 0,
                'pending' => [],
                'untracked' => 7,
                'enumerated' => 2,
            ];

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('7 watched path(s) cannot be tracked', $decoded, 'The panel states how many watched paths cannot be tracked at the footprint bound.');
            self::assertStringContainsString('movements of those paths are not compared', $decoded);
            self::assertStringNotContainsString('Coverage: complete', $decoded, 'A bounded capture must not read as complete.');
        }

        public function testAMailFailedResultStatesThatTheUndeliveredFindingsAreKeptWaiting(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                scanFiles: ['plugins/a.php' => self::HASH_B],
                enabled: true,
                mailResult: false,
            );
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('kept waiting', $decoded, 'A failed delivery states what is kept for the retry.');
            self::assertStringContainsString('1 undelivered finding(s)', $decoded, 'The kept count is stated.');
        }

        public function testAnEmptyEnumerationOfExistingSurfacesIsStatedAsAWipeNotAsCompleteCoverage(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/gone.php' => null, 'plugins/kept.php' => self::HASH_A],
                scanFiles: [],
                scanExtra: [
                    'paths' => [],
                    'total' => 0,
                    'hashed' => 0,
                    'remaining' => 0,
                    'pass_complete' => true,
                    'next_cursor' => null,
                    'surfaces' => ['plugins' => ['total' => 0, 'hashed' => 0, 'exists' => true]],
                ],
            );
            $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins'];
            $harness['policy']->check();

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('enumerated no watched file', $decoded, 'The panel names the wipe for what it is.');
            self::assertStringContainsString('reported as removed', $decoded);
            self::assertStringNotContainsString('Coverage: complete', $decoded, 'A cycle that reported the whole watched set as removed is not a clean capture.');
        }

        public function testSaveRefusesAnEmptySurfaceSelectionAndWritesNothing(): void
        {
            $harness = $this->admin();

            $_POST = [];
            $harness['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => 'one@example.test']));
            self::assertStringContainsString('surfaces_required', $harness['redirects'][0], 'A save that selects no surface is refused with its own status.');
            self::assertArrayNotHasKey(FileIntegrityAlertPolicy::OPTION_NAME, $this->store, 'A refused surface selection writes nothing at all.');

            $harness['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => 'one@example.test', 'surfaces' => ['bogus']]));
            self::assertStringContainsString('surfaces_required', $harness['redirects'][1], 'Unknown surface names dropped to nothing are refused too.');
            self::assertArrayNotHasKey(FileIntegrityScanner::SURFACES_OPTION_NAME, $this->store);
        }

        public function testDisablingIsNeverBlockedByAnEmptySurfaceSelection(): void
        {
            $harness = $this->admin(enabled: true);
            $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['themes'];

            $harness['admin']->handle($this->payload('save', ['recipients' => 'one@example.test']));

            self::assertStringContainsString('disabled', $harness['redirects'][0], 'Clearing the enable checkbox must turn alerting off even when every surface is unchecked too.');
            self::assertSame(['themes'], $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] ?? null, 'A save that cannot replace the selection keeps the stored one.');
            self::assertFalse($harness['policy']->isEnabled());
        }

        public function testSaveStoresTheSelectedSurfacesButWritesNothingWhenTheRecipientsAreInvalid(): void
        {
            $harness = $this->admin();

            $_POST = [];
            $harness['admin']->handle($this->payload('save', [
                'enabled' => '1',
                'recipients' => 'one@example.test',
                'surfaces' => ['themes', 'plugins', 'uploads'],
            ]));
            self::assertStringContainsString('surfaces_saved', $harness['redirects'][0]);
            self::assertSame(
                ['plugins', 'themes', 'uploads'],
                $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] ?? null,
                'Unknown names are dropped and the stored selection is the canonical subset, uploads included.',
            );
            self::assertTrue(($this->store[FileIntegrityAlertPolicy::OPTION_NAME] ?? [])['enabled'] ?? false, 'The alert configuration is still stored by the same save.');

            $fresh = $this->admin();
            $_POST = [];
            $fresh['admin']->handle($this->payload('save', [
                'enabled' => '1',
                'recipients' => 'not-an-email',
                'surfaces' => ['plugins'],
            ]));
            self::assertStringContainsString('invalid_recipients', $fresh['redirects'][0], 'A recipient refusal still refuses the whole save.');
            self::assertArrayNotHasKey(FileIntegrityScanner::SURFACES_OPTION_NAME, $this->store, 'A refused save does not store the selection either.');
        }

        public function testThePanelRendersTheFourSurfaceCheckboxesAndTheDeselectionLimit(): void
        {
            $harness = $this->admin();
            $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['plugins'];

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('name="surfaces[]" value="plugins" checked', $decoded, 'The stored selection is pre-checked.');
            self::assertStringContainsString('name="surfaces[]" value="mu-plugins"', $decoded);
            self::assertStringContainsString('name="surfaces[]" value="uploads"', $decoded, 'uploads is one of the four selectable surfaces.');
            self::assertStringNotContainsString('name="surfaces[]" value="mu-plugins" checked', $decoded, 'An unselected surface renders unchecked.');
            self::assertStringNotContainsString('name="surfaces[]" value="themes" checked', $decoded, 'An unselected surface renders unchecked.');
            self::assertStringNotContainsString('name="surfaces[]" value="uploads" checked', $decoded, 'An unselected uploads surface renders unchecked.');
            self::assertStringContainsString('Only the selected surfaces are enumerated, hashed and compared', $decoded);
            self::assertStringContainsString('its changes are not detected until it is selected again', $decoded, 'The panel states the deselection limit.');
            self::assertStringContainsString('a change made while it was deselected is reported when it is turned back on', $decoded, 'The panel states that stored hashes are kept across the deselection.');
        }

        public function testSavingUploadsStoresItAndTheCheckboxRoundTrips(): void
        {
            $harness = $this->admin();

            $_POST = [];
            $harness['admin']->handle($this->payload('save', [
                'enabled' => '1',
                'recipients' => 'one@example.test',
                'surfaces' => ['plugins', 'uploads'],
            ]));

            self::assertStringContainsString('surfaces_saved', $harness['redirects'][0]);
            self::assertSame(['plugins', 'uploads'], $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] ?? null, 'uploads is stored like any other surface.');

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('name="surfaces[]" value="uploads" checked', $decoded, 'A stored uploads selection renders checked.');
            self::assertStringContainsString('name="surfaces[]" value="plugins" checked', $decoded);
            self::assertStringNotContainsString('name="surfaces[]" value="themes" checked', $decoded);
            self::assertStringNotContainsString('name="surfaces[]" value="mu-plugins" checked', $decoded);
            self::assertStringContainsString('under plugins, uploads', $decoded, 'The introduction names uploads when it is watched.');
        }

        public function testThePanelStatesUploadsIsWatchedOnlyWhenCheckedAndOnlyForExecutableExtensions(): void
        {
            $harness = $this->admin();
            $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['uploads'];

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringNotContainsString(
                'Uploads, WordPress core files, and files outside the watched extensions are not watched',
                $decoded,
                'The sentence that uploads is never watched must be gone.',
            );
            self::assertStringContainsString('Uploads is watched only when its surface is checked', $decoded, 'The panel states uploads is watched only when its surface is checked.');
            self::assertStringContainsString('only for files with a watched executable extension', $decoded, 'The panel states only executable uploads are watched.');
            self::assertStringContainsString('non-executable uploads files are not watched', $decoded, 'The panel states non-executable uploads are outside the tripwire.');
            self::assertStringContainsString('WordPress core files are not watched by this tripwire', $decoded, 'The panel still states WordPress core files are not watched here.');
            self::assertStringContainsString('name="surfaces[]" value="uploads" checked', $decoded);
        }

        public function testTheIntroductionNamesTheSurfacesCurrentlyWatched(): void
        {
            $harness = $this->admin();
            $this->store[FileIntegrityScanner::SURFACES_OPTION_NAME] = ['themes'];

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('under themes', $decoded, 'The coverage introduction names the surfaces currently watched.');
            self::assertStringNotContainsString('plugins, mu-plugins and themes', $decoded, 'The fixed three-surface claim must be gone from the introduction.');
        }

        /**
         * @param array<string, string>|null $baselineFiles
         * @param array<string, string> $scanFiles
         * @param array<string, mixed> $scanExtra
         * @return array<string, mixed>
         */
        public function testASchemaTwoStoredResultNeverClaimsAWipeOnUpgrade(): void
        {
            $harness = $this->admin();
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = [
                'schema' => 2, 'status' => 'checked', 'checked_at' => 1_699_990_000, 'baseline_files' => 4,
                'added' => 0, 'removed' => 1, 'changed' => 0, 'notified' => 1, 'suppressed' => 0,
                'hashed' => 3, 'remaining' => 0, 'pass_complete' => true, 'truncated' => false,
                'unreadable' => 0, 'skipped' => 0,
                'findings' => [['path' => 'plugins/gone.php', 'change' => 'removed', 'hash' => self::HASH_A]],
                'findings_total' => 1,
            ];

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('plugins/gone.php', $decoded);
            self::assertStringNotContainsString('enumerated no watched file', $decoded, 'A result stored before the wipe rule existed never claims a wipe.');
            self::assertStringNotContainsString('Coverage was incomplete:', $decoded, 'A wipe never renders an empty warning box.');
        }

        /**
         * A capture that could not run must say exactly that, in both commands
         * that can refuse one. The words are pinned because the honest limit is
         * the whole message: an earlier revision claimed the scan "found no
         * watched file" on a cycle that never enumerated anything, and a
         * refused cycle must never borrow the schedule or the coverage of a
         * cycle that compared something.
         */
        public function testTheRefusedCaptureCopyStatesWhatHappenedInBothCommands(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                enabled: true,
                scanUnavailable: true,
            );

            $_POST = [];
            $harness['admin']->handle($this->payload('check'));

            self::assertStringContainsString('check_recorded', $harness['redirects'][0]);
            self::assertSame('scan_unavailable', $harness['policy']->lastResult()['status'] ?? null);

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('The scan could not run, so no comparison happened: the scan failed.', $decoded);
            self::assertStringNotContainsString('The scan could not run, so no comparison happened.</p>', $decoded, 'A refused cycle that stored its cause names the reason instead of the generic sentence.');
            self::assertStringContainsString(
                'Coverage: unknown for this cycle — the capture could not run or found no watched file, so nothing was compared.',
                $decoded,
            );
            self::assertStringNotContainsString('Coverage: complete', $decoded, 'A refused cycle has no coverage to call complete.');
            self::assertStringNotContainsString('Hashing pass:', $decoded, 'A refused cycle has no hashing schedule to state.');

            $capture = $this->admin(scanUnavailable: true);

            $_POST = [];
            $capture['admin']->handle($this->payload('baseline'));

            self::assertStringContainsString('scan_unavailable', $capture['redirects'][0]);
            self::assertNull($capture['baseline']->read(), 'A refused capture never writes a baseline.');

            ob_start();
            $capture['admin']->renderToolSection('scan_unavailable');
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString(
                'The scan did not return a usable result or found no watched file, so no baseline was written. No change was made.',
                $decoded,
            );
        }

        public function testTheScanUnavailableCopyNamesTheUnreadableSurfaces(): void
        {
            $harness = $this->admin(
                baselineFiles: ['plugins/a.php' => self::HASH_A],
                enabled: true,
                scanExtra: ['failed_surfaces' => ['themes']],
            );

            $_POST = [];
            $harness['admin']->handle($this->payload('check'));

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString(
                'The scan could not run, so no comparison happened: a watched surface could not be read (themes).',
                $decoded,
            );
        }

        public function testTestCommandRequiresPostCapabilityTargetAllowlistAndItsOwnNonceWithoutMail(): void
        {
            foreach ([
                ['GET', true, FileIntegrityAdmin::TARGET, true, 'invalid_request'],
                ['POST', false, FileIntegrityAdmin::TARGET, true, 'forbidden'],
                ['POST', true, 'wrong', true, 'invalid_command'],
                ['POST', true, FileIntegrityAdmin::TARGET, false, 'invalid_nonce'],
            ] as [$method, $authorized, $target, $nonceValid, $notice]) {
                $harness = $this->admin(
                    enabled: true,
                    authorized: $authorized,
                    nonceValid: $nonceValid,
                    method: $method,
                );
                $harness['admin']->handle([
                    'target' => $target,
                    'command' => 'test',
                    '_wpnonce' => 'valid',
                ]);

                self::assertSame([], $harness['mails']);
                self::assertStringContainsString('bastion_file_integrity_notice=' . $notice, $harness['redirects'][0]);
                if ($notice === 'invalid_nonce') {
                    self::assertSame([FileIntegrityAdmin::nonceAction('test')], $harness['nonceActions']);
                }
            }
            self::assertSame('bastion_security_wp_file_integrity_tools:file_integrity:test', FileIntegrityAdmin::nonceAction('test'));
        }

        public function testTestCommandRedirectsWithHonestOutcomeNoticesAndLeavesStoredStateUntouched(): void
        {
            foreach ([
                'no_recipients' => [false, true, false, 0],
                'accepted' => [true, true, false, 1],
                'not_accepted' => [true, false, false, 1],
                'error' => [true, true, true, 1],
            ] as $notice => [$enabled, $mailResult, $mailThrows, $expectedMailCalls]) {
                $harness = $this->admin(
                    scanFiles: ['plugins/a.php' => self::HASH_A],
                    enabled: $enabled,
                    mailResult: $mailResult,
                    mailThrows: $mailThrows,
                );
                $harness['policy']->check();
                $storeBefore = $this->store;

                $harness['admin']->handle($this->payload('test'));

                self::assertStringContainsString('bastion_file_integrity_notice=' . $notice, $harness['redirects'][0], $notice);
                self::assertSame([FileIntegrityAdmin::nonceAction('test')], $harness['nonceActions'], $notice);
                self::assertSame(1, $harness['terminations'], $notice);
                self::assertCount($expectedMailCalls, $harness['mails'], $notice);
                if ($expectedMailCalls === 1) {
                    self::assertSame(['admin@example.test'], $harness['mails'][0]['to']);
                    self::assertStringContainsString('Test email', $harness['mails'][0]['subject']);
                }
                self::assertSame($storeBefore, $this->store, $notice . ' must leave the stored result, configuration and baseline untouched.');
            }
        }

        public function testTheTestButtonAndNoticesAreRenderedHonestlyAndAllowlisted(): void
        {
            $harness = $this->admin(enabled: true);
            ob_start();
            $harness['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('Send test email', $html);
            self::assertStringContainsString('name="command" value="test"', $html);
            self::assertStringContainsString('value="nonce-for-' . esc_attr(FileIntegrityAdmin::nonceAction('test')) . '"', $html);
            self::assertStringContainsString('does not change the stored alert result', $html);

            foreach ([
                'accepted' => ['success', 'Acceptance is not proof that the message reached its destination'],
                'not_accepted' => ['warning', 'did not accept the message'],
                'error' => ['error', 'raised an error'],
                'no_recipients' => ['warning', 'Add and save at least one valid recipient first'],
            ] as $notice => [$severity, $fragment]) {
                ob_start();
                $harness['admin']->renderToolSection($notice);
                $noticeHtml = (string) ob_get_clean();

                self::assertStringContainsString('notice notice-' . $severity, $noticeHtml, $notice);
                self::assertStringContainsString($fragment, html_entity_decode($noticeHtml), $notice);
            }

            ob_start();
            $harness['admin']->renderToolSection('private-error-details');
            self::assertStringNotContainsString('private-error-details', (string) ob_get_clean());
        }

        public function testAnOverdueCycleRendersTheSchedulingWarningAt37HoursAndNotAt35Hours(): void
        {
            $checkedAt = 1_700_000_000;

            $fresh = $this->admin(enabled: true, now: $checkedAt + (35 * 3600));
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $this->storedResult($checkedAt);
            ob_start();
            $fresh['admin']->renderToolSection();
            $freshDecoded = html_entity_decode((string) ob_get_clean());

            self::assertStringNotContainsString('WP-Cron', $freshDecoded, 'A cycle 35 hours old is not overdue.');
            self::assertStringNotContainsString('hour(s) ago', $freshDecoded);
            self::assertStringNotContainsString('wp cron event run', $freshDecoded);

            $late = $this->admin(enabled: true, now: $checkedAt + (37 * 3600));
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $this->storedResult($checkedAt);
            ob_start();
            $late['admin']->renderToolSection();
            $lateDecoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('The last recorded check cycle happened 37 hour(s) ago', $lateDecoded);
            self::assertStringContainsString('recorded on DATE-' . $checkedAt, $lateDecoded, 'The warning states the recorded date.');
            self::assertStringContainsString('WP-Cron', $lateDecoded, 'The warning names the WP-Cron dependency.');
            self::assertStringContainsString('only runs when the site receives traffic unless a real cron is configured', $lateDecoded);
        }

        public function testTheOverdueBoundaryIsExactly36HoursAndIsNotYetOverdue(): void
        {
            $checkedAt = 1_700_000_000;

            $boundary = $this->admin(enabled: true, now: $checkedAt + FileIntegrityAdmin::OVERDUE_AFTER);
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $this->storedResult($checkedAt);
            ob_start();
            $boundary['admin']->renderToolSection();
            $boundaryDecoded = html_entity_decode((string) ob_get_clean());

            self::assertSame(129600, FileIntegrityAdmin::OVERDUE_AFTER, 'The threshold is 36 hours.');
            self::assertStringNotContainsString('WP-Cron', $boundaryDecoded, 'Exactly 36 hours is not older than 36 hours, so no warning.');

            $past = $this->admin(enabled: true, now: $checkedAt + FileIntegrityAdmin::OVERDUE_AFTER + 1);
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $this->storedResult($checkedAt);
            ob_start();
            $past['admin']->renderToolSection();
            $pastDecoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('The last recorded check cycle happened 36 hour(s) ago', $pastDecoded, 'One second past the threshold is overdue.');
            self::assertStringContainsString('WP-Cron', $pastDecoded);
        }

        public function testAlertingEnabledWithNoRecordedCycleStatesThereIsNoCycleInsteadOfHoursOverdue(): void
        {
            $harness = $this->admin(enabled: true, now: 1_700_000_000);

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('No check cycle has been recorded yet', $decoded);
            self::assertStringNotContainsString('hour(s) ago', $decoded, 'With no recorded cycle there are no hours to be overdue by.');
            self::assertStringContainsString('WP-Cron', $decoded);
            self::assertStringContainsString(FileIntegrityAdmin::CRON_HOOK, $decoded, 'The no-cycle-yet state names the hook.');
            self::assertStringContainsString('wp cron event run ' . FileIntegrityAdmin::CRON_HOOK, $decoded, 'The no-cycle-yet state names the on-demand command.');
            self::assertStringContainsString('"Run a check now" button', $decoded, 'The no-cycle-yet state names the run-now button.');
        }

        public function testDisabledAlertingRendersNoSchedulingWarning(): void
        {
            $checkedAt = 1_700_000_000;

            $overdue = $this->admin(enabled: false, now: $checkedAt + (48 * 3600));
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $this->storedResult($checkedAt);
            ob_start();
            $overdue['admin']->renderToolSection();
            $overdueDecoded = html_entity_decode((string) ob_get_clean());

            self::assertStringNotContainsString('WP-Cron', $overdueDecoded, 'Disabled alerting has no schedule to warn about.');
            self::assertStringNotContainsString('wp cron event run', $overdueDecoded);
            self::assertStringNotContainsString('hour(s) ago', $overdueDecoded);

            $never = $this->admin(enabled: false, now: $checkedAt);
            ob_start();
            $never['admin']->renderToolSection();
            $neverDecoded = html_entity_decode((string) ob_get_clean());

            self::assertStringNotContainsString('No check cycle has been recorded yet', $neverDecoded);
            self::assertStringNotContainsString('WP-Cron', $neverDecoded);
        }

        public function testTheSchedulingWarningNamesTheCronHookAndRunNowWaysAndEscapesTheRecordedDate(): void
        {
            $checkedAt = 1_700_000_000;
            $harness = $this->admin(
                enabled: true,
                now: $checkedAt + (37 * 3600),
                formatDate: static fn (int $timestamp): string => '<script>alert(1)</script>',
            );
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $this->storedResult($checkedAt);

            ob_start();
            $harness['admin']->renderToolSection();
            $html = (string) ob_get_clean();
            $decoded = html_entity_decode($html);

            self::assertStringNotContainsString('<script>alert(1)</script>', $html, 'The recorded date is escaped.');
            self::assertStringContainsString('&lt;script&gt;alert(1)&lt;/script&gt;', $html);
            self::assertStringContainsString(FileIntegrityAdmin::CRON_HOOK, $decoded, 'The real CRON_HOOK value is stated.');
            self::assertStringContainsString('wp cron event run ' . FileIntegrityAdmin::CRON_HOOK, $decoded, 'The on-demand command names the hook.');
            self::assertStringContainsString('"Run a check now" button', $decoded, 'The warning names the panel\'s real button label.');
            self::assertStringNotContainsString('unprotected', $decoded, 'The warning never claims the site is unprotected.');
            self::assertStringNotContainsString('not protected', $decoded);
        }

        private function admin(
            ?array $baselineFiles = null,
            array $scanFiles = [],
            bool $enabled = false,
            bool $authorized = true,
            bool $nonceValid = true,
            bool $mailResult = true,
            bool $scanUnavailable = false,
            array $scanExtra = [],
            string $method = 'POST',
            bool $mailThrows = false,
            ?int $now = null,
            ?callable $formatDate = null,
        ): array {
            $this->store = [];

            if ($enabled) {
                $this->store[FileIntegrityAlertPolicy::OPTION_NAME] = [
                    'schema' => 1,
                    'enabled' => true,
                    'recipients' => ['admin@example.test'],
                    'known' => [],
                ];
            }

            $store = &$this->store;
            $state = [
                'scans' => 0,
                'mails' => [],
                'redirects' => [],
                'nonceActions' => [],
                'cronClears' => 0,
                'terminations' => 0,
                'scanCursors' => [],
            ];

            $baseline = new FileIntegrityBaseline(
                readOption: static function () use (&$store): mixed {
                    return $store[FileIntegrityBaseline::OPTION_NAME] ?? null;
                },
                writeOption: static function (array $value) use (&$store): bool {
                    $store[FileIntegrityBaseline::OPTION_NAME] = $value;

                    return true;
                },
                salt: static fn (): string => 'test-signing-salt',
            );

            // The stored manifest must be genuinely signed: a raw stored array
            // now reads as legacy, and the policy refuses to compare against it.
            if ($baselineFiles !== null) {
                self::assertNotFalse($baseline->capture(
                    $baselineFiles,
                    array_keys($baselineFiles),
                    null,
                    1_700_000_000,
                ));
            }

            $scanExtraDefault = [
                'files' => $scanFiles,
                'paths' => array_keys($scanFiles),
                'total' => count($scanFiles),
                'hashed' => count($scanFiles),
                'remaining' => 0,
                'pass_complete' => true,
                'next_cursor' => null,
                'bytes' => 0,
                'unreadable' => [],
                'skipped' => [],
            ];
            $scan = static function (?string $cursor = null) use (&$state, $scanUnavailable, $scanExtra, $scanExtraDefault): ?array {
                ++$state['scans'];
                $state['scanCursors'][] = $cursor;

                if ($scanUnavailable) {
                    return null;
                }

                return array_merge($scanExtraDefault, $scanExtra);
            };

            $policy = new FileIntegrityAlertPolicy(
                $baseline,
                $scan,
                readOption: static function (string $name) use (&$store): mixed {
                    return $store[$name] ?? null;
                },
                writeOption: static function (string $name, array $value) use (&$store): bool {
                    $store[$name] = $value;

                    return true;
                },
                mail: static function (array $to, string $subject, string $message) use (&$state, $mailResult, $mailThrows): bool {
                    $state['mails'][] = ['to' => $to, 'subject' => $subject];
                    if ($mailThrows) {
                        throw new \RuntimeException('transport details');
                    }

                    return $mailResult;
                },
                siteName: static fn (): string => 'Example Site',
            );

            $admin = new FileIntegrityAdmin(
                $policy,
                $baseline,
                $scan,
                static fn (string $capability): bool => $authorized && $capability === 'manage_options',
                static function (string $nonce, string $action) use (&$state, $nonceValid): bool {
                    $state['nonceActions'][] = $action;

                    return $nonceValid && $nonce === 'valid';
                },
                fn (string $action): string => $this->nonceField($action),
                static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                static fn (): string => $method,
                static function (string $url) use (&$state): bool {
                    $state['redirects'][] = $url;

                    return true;
                },
                static function () use (&$state): void {
                    ++$state['terminations'];
                },
                static function (string $hook) use (&$state): void {
                    ++$state['cronClears'];
                },
                $formatDate ?? static fn (int $timestamp): string => 'DATE-' . (string) $timestamp,
                static fn (): int => $now ?? \time(),
            );

            $harness = ['admin' => $admin, 'policy' => $policy, 'baseline' => $baseline];
            foreach ($state as $key => &$value) {
                $harness[$key] = &$value;
            }
            unset($value);
            $harness['configBefore'] = $policy->state();

            return $harness;
        }

        private function nonceField(string $action): string
        {
            return '<input type="hidden" name="_wpnonce" value="nonce-for-' . esc_attr($action) . '">';
        }

        /** @return array<string, mixed> */
        private function storedResult(int $checkedAt): array
        {
            return [
                'schema' => 3,
                'status' => 'checked',
                'checked_at' => $checkedAt,
                'baseline_files' => 1,
                'added' => 0,
                'removed' => 0,
                'changed' => 0,
                'notified' => 0,
                'suppressed' => 0,
                'hashed' => 1,
                'remaining' => 0,
                'pass_complete' => true,
                'truncated' => false,
                'unreadable' => 0,
                'skipped' => 0,
                'findings' => [],
                'findings_total' => 0,
                'pending' => [],
                'untracked' => 0,
                'enumerated' => 1,
            ];
        }

        public function testAFindingWithSignalsRendersReadableLabelsAndTheHonestHeuristicNote(): void
        {
            $harness = $this->admin();
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $this->storedResultWithSignals(['base64_decode', 'eval']);

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('plugins/a.php', $decoded);
            self::assertStringContainsString('base64_decode()', $decoded, 'A signal renders as a readable label.');
            self::assertStringContainsString('eval()', $decoded);
            self::assertStringContainsString('bastion-pill--code', $decoded, 'The signal labels use the existing pill styling.');
            self::assertStringNotContainsString('content not verified', $decoded, 'A scanned finding carries no unverified marker.');
            self::assertStringContainsString('not malware detection', $decoded, 'The panel states the heuristic is a signal, not malware detection.');
            self::assertStringContainsString('content was not verified', $decoded, 'The panel states that an unreadable or oversized changed file content was not verified.');
        }

        public function testTheUnverifiedContentMarkerRendersAsItsOwnReadableLabel(): void
        {
            $harness = $this->admin();
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $this->storedResultWithSignals(['content-unverified']);

            ob_start();
            $harness['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('content not verified', $decoded, 'The unverified marker renders as a readable label.');
            self::assertStringNotContainsString('content-unverified', $decoded, 'The raw machine code is never what the row shows.');
        }

        public function testAFindingWithoutSignalsRendersItsRowExactlyAsBefore(): void
        {
            $harness = $this->admin();
            $this->store[FileIntegrityAlertPolicy::RESULT_OPTION_NAME] = $this->storedResultWithSignals([]);

            ob_start();
            $harness['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString(
                '<td>not known yet; it alerts again on the next cycle until it is acknowledged.</td></tr>',
                $html,
                'A finding with no signals renders the same row, with no signal label.',
            );

            $decoded = html_entity_decode($html);
            self::assertStringContainsString('plugins/a.php', $decoded);
            self::assertStringNotContainsString('content not verified', $decoded, 'A finding without signals carries no unverified marker.');
        }

        /** @return array<string, mixed> */
        private function storedResultWithSignals(array $signals): array
        {
            return [
                'schema' => FileIntegrityAlertPolicy::RESULT_SCHEMA_VERSION,
                'status' => 'checked',
                'checked_at' => 1_700_000_000,
                'baseline_files' => 1,
                'added' => 0,
                'removed' => 0,
                'changed' => 1,
                'notified' => 1,
                'suppressed' => 0,
                'hashed' => 1,
                'remaining' => 0,
                'pass_complete' => true,
                'truncated' => false,
                'unreadable' => 0,
                'skipped' => 0,
                'findings' => [[
                    'path' => 'plugins/a.php',
                    'change' => 'changed',
                    'hash' => self::HASH_A,
                    'signals' => $signals,
                ]],
                'findings_total' => 1,
                'pending' => [],
                'untracked' => 0,
                'enumerated' => 1,
                'cause' => '',
                'cause_surfaces' => [],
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
                'target' => FileIntegrityAdmin::TARGET,
                'command' => $command,
            ], $extra);
        }
    }
}
