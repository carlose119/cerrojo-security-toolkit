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
    use BastionSecurityWP\Admin\OutdatedSoftwareAdmin;
    use BastionSecurityWP\Security\OutdatedSoftwareReport;
    use PHPUnit\Framework\TestCase;

    /**
     * The outdated-software panel: one command (`check`) behind its own
     * operation-bound nonce and the capability, a rendering that only reads the
     * stored report (it never queries WordPress.org and never writes an
     * option), and copy that states every limit the report has.
     */
    final class OutdatedSoftwareAdminTest extends TestCase
    {
        private const PLUGIN_ENDPOINT = 'https://api.wordpress.org/plugins/info/1.0/';

        /** @var array<string, mixed> */
        private array $store = [];

        protected function tearDown(): void
        {
            $this->store = [];
        }

        public function testCapabilityRefusedRendersNothingAndPerformsNoCheck(): void
        {
            $h = $this->admin(authorized: false);

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertSame('', $html, 'A user without the capability must see nothing.');

            $before = $this->store;
            $h['admin']->handle($this->payload('check'));

            self::assertSame($before, $this->store, 'A refused capability must not write the report option.');
            self::assertSame(0, $h['calls']['http'], 'A refused capability must never query WordPress.org.');
            self::assertStringContainsString('forbidden', $h['redirects'][0]);
            self::assertSame(1, $h['terminations']);
        }

        public function testTheCommandIsRefusedWithoutPostTheTargetTheAllowlistAndItsOwnNonce(): void
        {
            $get = $this->admin(method: 'GET');
            $get['admin']->handle($this->payload('check'));
            self::assertStringContainsString('invalid_request', $get['redirects'][0], 'A non-POST request is refused.');

            $target = $this->admin();
            $target['admin']->handle(['_wpnonce' => 'valid', 'target' => 'other', 'command' => 'check']);
            self::assertStringContainsString('invalid_command', $target['redirects'][0], 'A foreign target is refused.');

            $command = $this->admin();
            $command['admin']->handle($this->payload('verify'));
            self::assertStringContainsString('invalid_command', $command['redirects'][0], 'A command outside the allowlist is refused.');

            $nonce = $this->admin(nonceValid: false);
            $nonce['admin']->handle($this->payload('check'));
            self::assertStringContainsString('invalid_nonce', $nonce['redirects'][0], 'A wrong nonce is refused.');

            $missing = $this->admin();
            $missing['admin']->handle(['target' => OutdatedSoftwareAdmin::TARGET, 'command' => 'check']);
            self::assertStringContainsString('invalid_nonce', $missing['redirects'][0], 'A missing nonce is refused.');

            foreach ([$get, $target, $command, $nonce, $missing] as $refused) {
                self::assertSame(0, $refused['calls']['http'], 'A refused command must never query WordPress.org.');
                self::assertSame(1, count($refused['redirects']));
                self::assertSame(1, $refused['terminations']);
            }
            self::assertSame([], $this->store, 'A refused command must never write the report option.');
        }

        public function testTheCheckCommandVerifiesItsOwnNonceAndRedirectsToTheOverviewTabSection(): void
        {
            $h = $this->admin();
            $h['control']->http = static fn (string $url, array $args): mixed => self::coreResponse('6.8.1');

            $h['admin']->handle($this->payload('check'));

            self::assertSame(
                [OutdatedSoftwareAdmin::nonceAction('check')],
                $h['nonceActions'],
                'The command verifies against its own operation-bound nonce action.'
            );
            self::assertSame('bastion_security_wp_outdated_software:outdated_software:check', OutdatedSoftwareAdmin::nonceAction('check'));
            self::assertSame('bastion_security_wp_outdated_software', OutdatedSoftwareAdmin::POST_ACTION);
            self::assertSame('outdated_software', OutdatedSoftwareAdmin::TARGET);
            self::assertSame('manage_options', OutdatedSoftwareAdmin::CAPABILITY);
            self::assertSame('bastion_outdated_software_notice', OutdatedSoftwareAdmin::NOTICE_QUERY);
            self::assertSame(
                'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=overview&bastion_outdated_software_notice=checked#bastion-outdated-software',
                $h['redirects'][0],
                'The redirect returns to the overview tab anchored at the outdated software section.'
            );
            self::assertSame(1, $h['calls']['http'], 'The check ran the report once.');
            self::assertSame(1, $h['terminations']);
            self::assertIsArray($this->store[OutdatedSoftwareReport::REPORT_OPTION_NAME] ?? null, 'The run stored its report.');
        }

        public function testTheCheckCommandRedirectsWithTheRunOutcome(): void
        {
            $cases = [
                'checked' => [
                    static fn (string $url, array $args): mixed => str_contains($url, 'core/')
                        ? self::coreResponse('6.8.1')
                        : ['response' => ['code' => 200], 'body' => '{"version":"1.1"}'],
                    ['akismet' => ['name' => 'Akismet', 'version' => '1.0']],
                    OutdatedSoftwareReport::STATUS_CHECKED,
                ],
                'partial' => [
                    static fn (string $url, array $args): mixed => match (true) {
                        str_contains($url, 'core/') => self::coreResponse('6.8.1'),
                        str_contains($url, 'broken.json') => ['response' => ['code' => 500], 'body' => ''],
                        default => ['response' => ['code' => 200], 'body' => '{"version":"1.1"}'],
                    },
                    [
                        'akismet' => ['name' => 'Akismet', 'version' => '1.0'],
                        'broken' => ['name' => 'Broken', 'version' => '1.0'],
                    ],
                    OutdatedSoftwareReport::STATUS_PARTIAL,
                ],
                'unavailable' => [
                    static fn (string $url, array $args): mixed => null,
                    [],
                    OutdatedSoftwareReport::STATUS_UNAVAILABLE,
                ],
            ];

            foreach ($cases as $notice => [$http, $plugins, $status]) {
                $h = $this->admin();
                $h['control']->http = $http;
                $h['control']->plugins = $plugins;

                $h['admin']->handle($this->payload('check'));

                self::assertStringContainsString(
                    '&' . OutdatedSoftwareAdmin::NOTICE_QUERY . '=' . $notice . '#bastion-outdated-software',
                    $h['redirects'][0],
                    'The redirect names the outcome of the run.'
                );
                self::assertSame($status, $this->store[OutdatedSoftwareReport::REPORT_OPTION_NAME]['status'] ?? null);
            }
        }

        public function testARejectedWriteIsReportedAsCheckFailedInsteadOfSuccess(): void
        {
            $h = $this->admin(writeSucceeds: false);
            $h['control']->http = static fn (string $url, array $args): mixed => str_contains($url, 'core/')
                ? self::coreResponse('6.8.1')
                : null;

            $h['admin']->handle($this->payload('check'));

            self::assertStringContainsString(
                '&' . OutdatedSoftwareAdmin::NOTICE_QUERY . '=check_failed#bastion-outdated-software',
                $h['redirects'][0],
                'A rejected write must not report a success notice.'
            );
            self::assertArrayNotHasKey(OutdatedSoftwareReport::REPORT_OPTION_NAME, $this->store);
        }

        public function testRenderingNeverFetchesAndWritesNoOption(): void
        {
            $h = $this->admin(stored: $this->report());
            $before = $this->store;

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertSame(0, $h['calls']['http'], 'Rendering must never query WordPress.org.');
            self::assertSame($before, $this->store, 'Rendering must not write or delete an option.');
            self::assertNotSame('', $html);
        }

        public function testTheCheckNowFormCarriesTheOperationBoundNonceAndAdminPostAction(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('<section id="bastion-outdated-software"', $html);
            self::assertStringContainsString('</section>', $html);
            self::assertStringContainsString('bastion-card', $html);
            self::assertStringContainsString('<span class="dashicons dashicons-update"></span>', $html);
            self::assertStringContainsString('action="https://example.test/wp-admin/admin-post.php"', $html);
            self::assertStringContainsString('name="action" value="bastion_security_wp_outdated_software"', $html);
            self::assertStringContainsString('name="target" value="outdated_software"', $html);
            self::assertStringContainsString('name="command" value="check"', $html);
            self::assertStringContainsString('name="_wpnonce" value="nonce-for-bastion_security_wp_outdated_software:outdated_software:check"', $html);
            self::assertStringContainsString('Check now', $html);
            self::assertSame(substr_count($html, '<div'), substr_count($html, '</div>'), 'The card wrappers are balanced.');
        }

        public function testRenderingShowsTheLastRunSummaryCoreRowCountersAndOutdatedTable(): void
        {
            $h = $this->admin(stored: $this->report());

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('Outdated software report', $decoded);
            self::assertStringContainsString('<h2>', $decoded);
            self::assertStringContainsString('bastion-pill', $decoded, 'The status renders as a pill.');
            self::assertStringContainsString('>checked</span>', $decoded, 'The stored status is shown.');
            self::assertStringContainsString('DATE-1700000000', $decoded, 'The last run date is shown.');
            self::assertStringContainsString('WordPress core:', $decoded);
            self::assertStringContainsString('<span class="bastion-mono">6.8.1</span> → <span class="bastion-mono">6.8.2</span>', $decoded, 'The core row shows installed, then latest.');
            self::assertStringContainsString('<span class="bastion-pill bastion-pill--code bastion-pill--critical">outdated</span>', $decoded, 'The core row states its outdated state.');

            self::assertStringContainsString('<div class="bastion-stats">', $decoded, 'The counters render as stat tiles.');
            self::assertStringContainsString('<span>Outdated</span><strong>2</strong>', $decoded);
            self::assertStringContainsString('<span>Unknown</span><strong>0</strong>', $decoded);
            self::assertStringContainsString('<span>Skipped</span><strong>0</strong>', $decoded);

            self::assertStringContainsString('<table class="bastion-table bastion-outdated-software-table">', $decoded);
            self::assertStringContainsString('<th>Kind</th>', $decoded);
            self::assertStringContainsString('<th>Name</th>', $decoded);
            self::assertStringContainsString('<th>Installed</th>', $decoded);
            self::assertStringContainsString('<th>Latest</th>', $decoded);
            self::assertStringContainsString('<th>Age in days</th>', $decoded);
            self::assertStringContainsString('<td>Plugin</td>', $decoded, 'The plugin kind is shown.');
            self::assertStringContainsString('<td>Theme</td>', $decoded, 'The theme kind is shown.');
            self::assertStringContainsString('Akismet', $decoded);
            self::assertStringContainsString('<span class="bastion-mono">akismet</span>', $decoded, 'The slug renders in monospace.');
            self::assertStringContainsString('<td class="bastion-mono">5.0</td>', $decoded, 'The installed version renders in monospace.');
            self::assertStringContainsString('<td class="bastion-mono">5.1</td>', $decoded, 'The latest version renders in monospace.');
            self::assertStringContainsString('<td>3</td>', $decoded, 'The age in days is shown.');
            self::assertStringContainsString('<td>unknown</td>', $decoded, 'A missing published date shows the age as unknown.');
            self::assertStringContainsString('Twenty Twenty-Four', $decoded);
            self::assertStringContainsString('twentytwentyfour', $decoded);
        }

        public function testTheCoreRowStatesOutdatedUnknownAndUpToDate(): void
        {
            $cases = [
                'outdated' => ['installed' => '6.8.1', 'latest' => '6.8.2', 'outdated' => true, 'unknown' => false],
                'unknown' => ['installed' => '6.8.1', 'latest' => '', 'outdated' => false, 'unknown' => true],
                'up to date' => ['installed' => '6.8.1', 'latest' => '6.8.1', 'outdated' => false, 'unknown' => false],
            ];

            foreach ($cases as $label => $core) {
                $h = $this->admin(stored: $this->report([
                    'core' => $core,
                    'status' => $label === 'unknown' ? OutdatedSoftwareReport::STATUS_UNAVAILABLE : OutdatedSoftwareReport::STATUS_CHECKED,
                ]));

                ob_start();
                $h['admin']->renderToolSection();
                $decoded = html_entity_decode((string) ob_get_clean());

                self::assertStringContainsString(
                    '<span class="bastion-pill bastion-pill--code bastion-pill--',
                    $decoded,
                    $label . ' renders a state pill.'
                );
                self::assertStringContainsString('>' . $label . '</span>', $decoded, 'The core row states ' . $label . '.');
            }
        }

        public function testRenderingAnUnknownCoreShowsItAsUnknownAndNeverAsUpToDate(): void
        {
            $h = $this->admin(stored: $this->report([
                'status' => OutdatedSoftwareReport::STATUS_UNAVAILABLE,
                'core' => ['installed' => '6.8.1', 'latest' => '', 'outdated' => false, 'unknown' => true],
            ]));

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('WordPress core:', $decoded);
            self::assertStringContainsString('>unknown</span>', $decoded, 'An unknown core is stated as unknown.');
            self::assertStringNotContainsString('>up to date</span>', $decoded, 'An unknown core is never shown as up to date.');
        }

        public function testRenderingWithNoStoredReportSaysSoInsteadOfShowingEverythingUpdated(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('No run recorded yet, which is not proof everything is updated.', $decoded);
        }

        public function testRenderingAReportWithNothingOutdatedStatesTheSecondEmptyState(): void
        {
            $h = $this->admin(stored: $this->report([
                'core' => ['installed' => '6.8.1', 'latest' => '6.8.1', 'outdated' => false, 'unknown' => false],
                'items' => [],
                'outdated_count' => 0,
                'unknown_count' => 0,
                'skipped' => 4,
            ]));

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString(
                'Nothing outdated found in this run, which is not proof everything is up to date.',
                $decoded
            );
            self::assertStringContainsString('<span>Skipped</span><strong>4</strong>', $decoded, 'The skipped count is still shown.');
            self::assertStringNotContainsString('bastion-outdated-software-table', $decoded, 'No table is rendered when nothing is outdated.');
        }

        public function testRenderingEscapesStoredValues(): void
        {
            $h = $this->admin(stored: $this->report([
                'items' => [[
                    'kind' => 'plugin',
                    'slug' => '<script>alert("s")</script>',
                    'name' => '<img src=x onerror=alert(1)>',
                    'installed' => '5.0',
                    'latest' => '5.1',
                    'outdated' => true,
                    'unknown' => false,
                    'age_days' => 3,
                ]],
                'outdated_count' => 1,
            ]));

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringNotContainsString('<script>alert', $html, 'A stored slug must never be emitted as markup.');
            self::assertStringNotContainsString('<img src=x', $html, 'A stored name must never be emitted as markup.');
            self::assertStringContainsString('&lt;script&gt;alert(&quot;s&quot;)&lt;/script&gt;', $html, 'The stored slug is HTML escaped.');
            self::assertStringContainsString('&lt;img src=x onerror=alert(1)&gt;', $html);
        }

        public function testAMalformedStoredReportRendersAsNoRunRecorded(): void
        {
            $h = $this->admin(stored: ['schema' => 99, 'broken' => true]);

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('No run recorded yet, which is not proof everything is updated.', $decoded);
            self::assertStringNotContainsString('bastion-outdated-software-table', $decoded);
        }

        public function testNoticesAreMappedToTheirOwnMessageAndSeverity(): void
        {
            $cases = [
                'checked' => ['success', 'The check completed and its outcome is recorded below.'],
                'partial' => ['warning', 'some items could not be classified and are reported as unknown'],
                'unavailable' => ['warning', 'Nothing is reported as up to date'],
                'check_failed' => ['error', 'The check did not complete and nothing was recorded. No change was made.'],
                'invalid_request' => ['error', 'The request was malformed or did not use POST. No change was made.'],
                'invalid_nonce' => ['error', 'The request could not be verified. No change was made.'],
                'invalid_command' => ['error', 'The requested outdated software command is not supported. No change was made.'],
                'forbidden' => ['error', 'You are not allowed to perform this action. No change was made.'],
            ];

            foreach ($cases as $notice => [$severity, $message]) {
                $h = $this->admin();

                ob_start();
                $h['admin']->renderToolSection($notice);
                $decoded = html_entity_decode((string) ob_get_clean());

                self::assertStringContainsString('notice notice-' . $severity . ' bastion-notice', $decoded, $notice . ' carries its own severity.');
                self::assertStringContainsString($message, $decoded, $notice . ' carries its own message.');
            }

            $h = $this->admin();
            ob_start();
            $h['admin']->renderToolSection('unknown_notice');
            $decoded = html_entity_decode((string) ob_get_clean());
            self::assertStringNotContainsString('bastion-notice', $decoded, 'An unknown notice renders no notice at all.');
        }

        public function testThePanelStatesTheHonestLimits(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString(
                'Compares installed versions against the latest published on WordPress.org only.',
                $decoded,
                'The panel states what is compared.'
            );
            self::assertStringContainsString(
                'It is not a vulnerability feed and does not say whether a vulnerability exists.',
                $decoded,
                'The panel states that this is not a vulnerability feed.'
            );
            self::assertStringContainsString(
                'A plugin or theme that is not found or whose answer is unusable is reported as unknown, never as up to date.',
                $decoded,
                'The panel states that an unusable answer is never up to date.'
            );
            self::assertStringContainsString(
                'At most 25 plugins and 10 themes are queried per run and the rest are counted as skipped.',
                $decoded,
                'The panel states the per-run bound and the skipped count.'
            );
            self::assertStringContainsString(
                'Each item is one HTTPS request from this server',
                $decoded,
                'The panel states the outbound request per item.'
            );
            self::assertStringContainsString(
                'Results are a snapshot at the stored date and are not refreshed until the next run.',
                $decoded,
                'The panel states that results are a snapshot.'
            );
            self::assertStringContainsString(
                'Nothing is installed, updated or deleted.',
                $decoded,
                'The panel states that nothing is installed, updated or deleted.'
            );
        }

        public function testThePanelStatesTheTotalTimeBudgetLimit(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString(
                'A run stops querying after a total of 20 seconds; items not queried within that budget are reported as unknown, never as up to date.',
                $decoded,
                'The panel states the total time budget of a run.'
            );
        }

        /**
         * @param array<string, mixed>|null $stored
         * @return array<string, mixed>
         */
        private function admin(
            bool $authorized = true,
            bool $nonceValid = true,
            string $method = 'POST',
            ?array $stored = null,
            bool $writeSucceeds = true,
        ): array {
            $this->store = [];
            if ($stored !== null) {
                $this->store[OutdatedSoftwareReport::REPORT_OPTION_NAME] = $stored;
            }

            $store = &$this->store;
            $control = (object) [
                'http' => static fn (string $url, array $args): mixed => null,
                'coreVersion' => '6.8.1',
                'plugins' => [],
                'themes' => [],
                'now' => 1_700_000_000,
            ];
            $calls = ['http' => 0];
            $ui = ['redirects' => [], 'nonceActions' => [], 'terminations' => 0];

            $report = new OutdatedSoftwareReport(
                httpGet: static function (string $url, array $args) use (&$calls, $control): mixed {
                    ++$calls['http'];

                    return ($control->http)($url, $args);
                },
                coreVersion: static fn (): string => (string) $control->coreVersion,
                plugins: static fn (): array => (array) $control->plugins,
                themes: static fn (): array => (array) $control->themes,
                clock: static fn (): int => (int) $control->now,
                readOption: static function () use (&$store): mixed {
                    return $store[OutdatedSoftwareReport::REPORT_OPTION_NAME] ?? null;
                },
                writeOption: static function (array $value) use (&$store, $writeSucceeds): bool {
                    if (! $writeSucceeds) {
                        return false;
                    }

                    $store[OutdatedSoftwareReport::REPORT_OPTION_NAME] = $value;

                    return true;
                },
                pluginVersion: static fn (): string => '0.8.0',
            );

            $admin = new OutdatedSoftwareAdmin(
                $report,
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
            );

            $harness = ['admin' => $admin, 'control' => $control];
            $harness['calls'] = &$calls;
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
        private function report(array $overrides = []): array
        {
            return array_merge([
                'schema' => 1,
                'checked_at' => 1_700_000_000,
                'status' => OutdatedSoftwareReport::STATUS_CHECKED,
                'core' => ['installed' => '6.8.1', 'latest' => '6.8.2', 'outdated' => true, 'unknown' => false],
                'items' => [
                    [
                        'kind' => 'plugin',
                        'slug' => 'akismet',
                        'name' => 'Akismet',
                        'installed' => '5.0',
                        'latest' => '5.1',
                        'outdated' => true,
                        'unknown' => false,
                        'age_days' => 3,
                    ],
                    [
                        'kind' => 'theme',
                        'slug' => 'twentytwentyfour',
                        'name' => 'Twenty Twenty-Four',
                        'installed' => '1.0',
                        'latest' => '1.1',
                        'outdated' => true,
                        'unknown' => false,
                        'age_days' => null,
                    ],
                ],
                'outdated_count' => 2,
                'unknown_count' => 0,
                'skipped' => 0,
            ], $overrides);
        }

        /** @return array<string, mixed> */
        private static function coreResponse(string $current): array
        {
            return [
                'response' => ['code' => 200],
                'body' => (string) json_encode(['offers' => [['current' => $current]]]),
            ];
        }

        /**
         * @param array<string, string> $extra
         * @return array<string, string>
         */
        private function payload(string $command, array $extra = []): array
        {
            return array_merge([
                '_wpnonce' => 'valid',
                'target' => OutdatedSoftwareAdmin::TARGET,
                'command' => $command,
            ], $extra);
        }
    }
}
