<?php

declare(strict_types=1);

namespace {
    if (! function_exists('__')) {
        function __(string $text, string $domain = 'default'): string { return $text; }
    }
    if (! function_exists('_n')) {
        function _n(string $single, string $plural, int $number, string $domain = 'default'): string { return $number === 1 ? $single : $plural; }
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
    use BastionSecurityWP\Admin\KnownVulnerabilitiesAdmin;
    use BastionSecurityWP\Security\KnownVulnerabilityAlertPolicy;
    use BastionSecurityWP\Security\KnownVulnerabilityReport;
    use PHPUnit\Framework\TestCase;

    /**
     * The known-vulnerability panel: one explicit POST command behind its own
     * operation-bound nonce and capability, a read-only render that never makes
     * an outbound request, and copy that states every limit and what is sent.
     */
    final class KnownVulnerabilitiesAdminTest extends TestCase
    {
        private const NOW = 1_700_000_000;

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

            self::assertSame($before, $this->store, 'A refused capability must not write the snapshot option.');
            self::assertSame(0, $h['calls']['http'], 'A refused capability must never reach the service.');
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
            $missing['admin']->handle(['target' => KnownVulnerabilitiesAdmin::TARGET, 'command' => 'check']);
            self::assertStringContainsString('invalid_nonce', $missing['redirects'][0], 'A missing nonce is refused.');

            foreach ([$get, $target, $command, $nonce, $missing] as $refused) {
                self::assertSame(0, $refused['calls']['http'], 'A refused command must never make an outbound request.');
                self::assertSame(1, count($refused['redirects']));
                self::assertSame(1, $refused['terminations']);
            }
            self::assertSame([], $this->store, 'A refused command must never write the snapshot option.');
        }

        public function testTheCheckCommandVerifiesItsOwnNonceAndRedirectsToTheOverviewAnchor(): void
        {
            $h = $this->admin();
            $h['control']->http = static fn (): array => ['response' => ['code' => 200], 'body' => (string) json_encode(self::apiPayload('WordPress'))];

            $h['admin']->handle($this->payload('check'));

            self::assertSame([KnownVulnerabilitiesAdmin::nonceAction('check')], $h['nonceActions']);
            self::assertSame('bastion_security_wp_known_vulnerabilities:known_vulnerabilities:check', KnownVulnerabilitiesAdmin::nonceAction('check'));
            self::assertSame('bastion_security_wp_known_vulnerabilities', KnownVulnerabilitiesAdmin::POST_ACTION);
            self::assertSame('known_vulnerabilities', KnownVulnerabilitiesAdmin::TARGET);
            self::assertSame('manage_options', KnownVulnerabilitiesAdmin::CAPABILITY);
            self::assertSame('bastion_known_vulnerabilities_notice', KnownVulnerabilitiesAdmin::NOTICE_QUERY);
            self::assertSame(
                'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=overview&bastion_known_vulnerabilities_notice=checked#bastion-known-vulnerabilities',
                $h['redirects'][0]
            );
            self::assertSame(1, $h['calls']['http'], 'The check ran the report once.');
            self::assertSame(1, $h['terminations']);
            self::assertIsArray($this->store[KnownVulnerabilityReport::SNAPSHOT_OPTION_NAME] ?? null);
        }

        public function testTheCheckCommandRedirectsWithPartialUnavailableAndFailedOutcomes(): void
        {
            // Partial: core answered, one plugin failed.
            $partial = $this->admin();
            $partial['control']->plugins = ['broken' => ['name' => 'Broken', 'version' => '1.0']];
            $partial['control']->http = static fn (string $url): mixed => str_contains($url, '/plugin/broken/')
                ? ['response' => ['code' => 500], 'body' => '']
                : ['response' => ['code' => 200], 'body' => (string) json_encode(self::apiPayload('WordPress'))];
            $partial['admin']->handle($this->payload('check'));
            self::assertStringContainsString('&' . KnownVulnerabilitiesAdmin::NOTICE_QUERY . '=partial#bastion-known-vulnerabilities', $partial['redirects'][0]);

            // Unavailable: every component unverified.
            $unavailable = $this->admin();
            $unavailable['control']->http = static fn (): mixed => null;
            $unavailable['admin']->handle($this->payload('check'));
            self::assertStringContainsString('&' . KnownVulnerabilitiesAdmin::NOTICE_QUERY . '=unavailable#bastion-known-vulnerabilities', $unavailable['redirects'][0]);

            // Rejected write: never a success notice.
            $failed = $this->admin(writeSucceeds: false);
            $failed['control']->http = static fn (): array => ['response' => ['code' => 200], 'body' => (string) json_encode(self::apiPayload('WordPress'))];
            $failed['admin']->handle($this->payload('check'));
            self::assertStringContainsString('&' . KnownVulnerabilitiesAdmin::NOTICE_QUERY . '=check_failed#bastion-known-vulnerabilities', $failed['redirects'][0]);
            self::assertArrayNotHasKey(KnownVulnerabilityReport::SNAPSHOT_OPTION_NAME, $this->store);
        }

        public function testRenderingNeverFetchesAndWritesNoOption(): void
        {
            $h = $this->admin(stored: $this->snapshot());
            $before = $this->store;

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertSame(0, $h['calls']['http'], 'Viewing the page must never make an outbound request.');
            self::assertSame($before, $this->store, 'Rendering must not write or delete an option.');
            self::assertNotSame('', $html);
        }

        public function testTheFormCarriesTheOperationBoundNonceAdminPostActionAndExactButtonLabel(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('<section id="bastion-known-vulnerabilities"', $html);
            self::assertStringContainsString('</section>', $html);
            self::assertStringContainsString('bastion-card', $html);
            self::assertStringContainsString('action="https://example.test/wp-admin/admin-post.php"', $html);
            self::assertStringContainsString('name="action" value="bastion_security_wp_known_vulnerabilities"', $html);
            self::assertStringContainsString('name="target" value="known_vulnerabilities"', $html);
            self::assertStringContainsString('name="command" value="check"', $html);
            self::assertStringContainsString('name="_wpnonce" value="nonce-for-bastion_security_wp_known_vulnerabilities:known_vulnerabilities:check"', $html);
            self::assertStringContainsString('Check known vulnerabilities', $html);
            self::assertSame(substr_count($html, '<div'), substr_count($html, '</div>'), 'The card wrappers are balanced.');
        }

        public function testRenderingShowsTheClosedStatusesAndNeverPresentsNotTrackedOrUnverifiedAsSafe(): void
        {
            $h = $this->admin(stored: $this->snapshot([
                'components' => [
                    $this->component(['kind' => 'core', 'slug' => 'core', 'name' => 'WordPress core', 'installed' => '6.8.1', 'status' => 'vulnerable', 'entry_count' => 1, 'entries' => [$this->entry()]]),
                    $this->component(['slug' => 'akismet', 'name' => 'Akismet', 'status' => 'no_known']),
                    $this->component(['slug' => 'single', 'name' => 'Single File', 'status' => 'not_tracked']),
                    $this->component(['slug' => 'broken', 'name' => 'Broken', 'status' => 'unverified', 'unverified_reason' => 'budget']),
                ],
            ]));

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            foreach (['Vulnerable', 'No known vulnerabilities', 'Not tracked', 'Unverified'] as $label) {
                self::assertStringContainsString('>' . $label . '</span>', $decoded, 'The component status is shown as a readable label: ' . $label);
            }
            foreach (['>vulnerable</span>', '>no_known</span>', '>not_tracked</span>', '>unverified</span>'] as $rawCode) {
                self::assertStringNotContainsString($rawCode, $decoded, 'Status badges must not show raw codes: ' . $rawCode);
            }
            self::assertStringContainsString('Known vulnerability entries apply to the installed version.', $decoded);
            self::assertStringContainsString('Not proof of safety.', $decoded);
            self::assertStringContainsString('reason: Run budget exhausted', $decoded, 'The unverified reason is shown as a readable label.');
            self::assertStringNotContainsString('reason: budget', $decoded, 'The raw reason code must not be shown.');
            self::assertStringNotContainsString('up to date', strtolower($decoded));
            self::assertStringNotContainsString('>safe</', strtolower($decoded));
        }

        public function testCoreEntriesAreTitledWithFirstSourceNameAndCoreEntriesShowNoAffectedRangeLine(): void
        {
            $fixture = json_decode((string) file_get_contents(__DIR__ . '/fixtures/wpvulnerability/core-6.8.1.json'), true, flags: JSON_THROW_ON_ERROR);
            self::assertIsArray($fixture);
            $firstSourceName = (string) $fixture['data']['vulnerability'][0]['source'][0]['name'];

            $h = $this->admin();
            $h['control']->http = static fn (string $url, array $args): array => ['response' => ['code' => 200], 'body' => (string) json_encode($fixture)];
            $h['report']->run();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('<strong>' . $firstSourceName . '</strong>', $decoded, 'A core entry is titled with its first source name.');
            self::assertStringNotContainsString('<strong>6.8.1</strong>', $decoded, 'A core entry is not titled with its version when it has a source name.');
            self::assertStringNotContainsString('Affected versions:', $decoded, 'No affected range line is rendered for a core entry without bounds.');
        }

        public function testUnboundedUnfixedPluginEntryRendersAllVersionsRange(): void
        {
            $h = $this->admin(stored: $this->snapshot([
                'components' => [
                    $this->component([
                        'status' => 'vulnerable',
                        'entry_count' => 1,
                        'entries' => [$this->entry(['name' => 'Unbounded unfixed', 'unfixed' => true])],
                    ]),
                ],
            ]));

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('Affected versions: all versions', $decoded);
            self::assertStringContainsString('No fixed version known', $decoded);
        }

        public function testRenderingShowsEntryDetailsClosedPluginCapAndMalformedCount(): void
        {
            $chained = $this->entry([
                'name' => 'Chained issue',
                'cves' => ['CVE-2024-1234'],
                'cvss_score' => '8.8',
                'cvss_severity' => 'high',
                'max_version' => '3.6.3',
                'max_operator' => 'lt',
                'unfixed' => true,
                'sources' => [['name' => 'Advisory one', 'link' => 'https://example.test/advisory']],
            ]);
            $le = $this->entry([
                'name' => 'Le issue',
                'max_version' => '5.3.1',
                'max_operator' => 'le',
            ]);
            $entries = [$chained, $le];
            for ($i = 1; $i <= 18; ++$i) {
                $entries[] = $this->entry(['name' => 'Extra ' . $i]);
            }

            $h = $this->admin(stored: $this->snapshot([
                'components' => [
                    $this->component([
                        'slug' => 'closed-plugin',
                        'name' => 'Closed Plugin',
                        'installed' => '1.0',
                        'status' => 'vulnerable',
                        'closed' => true,
                        'closed_reason' => 'Closed for security',
                        'entry_count' => 25,
                        'malformed_count' => 3,
                        'entries' => $entries,
                    ]),
                ],
            ]));

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('Closed Plugin', $decoded);
            self::assertStringContainsString('closed-plugin', $decoded);
            self::assertStringContainsString('Closed on WordPress.org', $decoded);
            self::assertStringContainsString('Closed for security', $decoded);
            self::assertStringContainsString('Chained issue', $decoded);
            self::assertStringContainsString('CVE-2024-1234', $decoded);
            self::assertStringContainsString('8.8', $decoded);
            self::assertStringContainsString('high', $decoded);
            self::assertStringContainsString('< 3.6.3', $decoded);
            self::assertStringContainsString('≤ 5.3.1', $decoded);
            self::assertStringContainsString('No fixed version known', $decoded);
            self::assertStringContainsString('href="https://example.test/advisory"', $decoded);
            self::assertStringContainsString('Showing 20 of 25', $decoded);
            self::assertStringContainsString('Skipped 3 malformed entries from the API answer.', $decoded);
            self::assertStringNotContainsString('entry(ies)', $decoded);
        }

        public function testRenderingEscapesHostileStoredValuesAndKeepsLinksHttps(): void
        {
            $h = $this->admin(stored: $this->snapshot([
                'components' => [
                    $this->component([
                        'slug' => '<script>alert("s")</script>',
                        'name' => '<img src=x onerror=alert(1)>',
                        'status' => 'vulnerable',
                        'closed' => true,
                        'closed_reason' => '<b>bad</b>',
                        'entry_count' => 1,
                        'entries' => [$this->entry([
                            'name' => '<svg onload=alert(1)>',
                            'cves' => ['CVE-2024-1234'],
                            'sources' => [['name' => '<i>adv</i>', 'link' => 'https://example.test/"onmouseover="alert(1)']],
                        ])],
                    ]),
                ],
            ]));

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringNotContainsString('<script>alert', $html);
            self::assertStringNotContainsString('<img src=x', $html);
            self::assertStringNotContainsString('<svg onload', $html);
            self::assertStringNotContainsString('<i>adv</i>', $html);
            self::assertStringContainsString('&lt;script&gt;alert(&quot;s&quot;)&lt;/script&gt;', $html);
            self::assertStringContainsString('&lt;img src=x onerror=alert(1)&gt;', $html);
            self::assertStringContainsString('&lt;svg onload=alert(1)&gt;', $html);
            self::assertStringContainsString('href="https://example.test/&quot;onmouseover=&quot;alert(1)"', $html);
        }

        public function testMalformedEntryCountUsesSingularAndPluralTranslations(): void
        {
            foreach ([1 => 'Skipped 1 malformed entry from the API answer.', 2 => 'Skipped 2 malformed entries from the API answer.'] as $count => $expected) {
                $h = $this->admin(stored: $this->snapshot([
                    'components' => [
                        $this->component([
                            'status' => 'vulnerable',
                            'entry_count' => 1,
                            'malformed_count' => $count,
                            'entries' => [$this->entry()],
                        ]),
                    ],
                ]));

                ob_start();
                $h['admin']->renderToolSection();
                $decoded = html_entity_decode((string) ob_get_clean());

                self::assertStringContainsString($expected, $decoded);
                self::assertStringNotContainsString('entry(ies)', $decoded);
            }
        }

        public function testEveryUnverifiedReasonRendersAsAReadableTranslatedLabel(): void
        {
            $cases = [
                'transport' => 'Transport error',
                'http_status' => 'HTTP status error',
                'invalid_json' => 'Invalid response',
                'api_error' => 'API error',
                'budget' => 'Run budget exhausted',
                'missing_version' => 'Missing installed version',
                'malformed' => 'Only malformed entries in the answer',
                'truncated' => 'Response exceeded the size limit',
            ];

            foreach ($cases as $reason => $label) {
                $h = $this->admin(stored: $this->snapshot([
                    'components' => [
                        $this->component(['status' => 'unverified', 'unverified_reason' => $reason]),
                    ],
                ]));

                ob_start();
                $h['admin']->renderToolSection();
                $decoded = html_entity_decode((string) ob_get_clean());

                self::assertStringContainsString('reason: ' . $label, $decoded, $reason);
                self::assertStringNotContainsString('reason: ' . $reason . '.', $decoded, 'Raw reason code must not be shown: ' . $reason);
            }
        }

        public function testNoStoredSnapshotShowsAnEmptyStateThatIsNotProofOfSafety(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('No known-vulnerability check recorded yet, which is not proof the site is safe.', $decoded);
        }

        public function testNoticesAreMappedToTheirOwnMessageAndSeverity(): void
        {
            $cases = [
                'checked' => ['success', 'The check completed and its outcome is recorded below.'],
                'partial' => ['warning', 'some components could not be verified and are reported as unverified, never as safe'],
                'unavailable' => ['warning', 'Nothing is reported as safe'],
                'check_failed' => ['error', 'The check did not complete and nothing was recorded. No change was made.'],
                'invalid_request' => ['error', 'The request was malformed or did not use POST. No change was made.'],
                'invalid_nonce' => ['error', 'The request could not be verified. No change was made.'],
                'invalid_command' => ['error', 'The requested known-vulnerability command is not supported. No change was made.'],
                'forbidden' => ['error', 'You are not allowed to perform this action. No change was made.'],
                'busy' => ['warning', 'Another known-vulnerability check is already running'],
                'enabled' => ['success', 'The daily known-vulnerability check was enabled and scheduled.'],
                'enabled_not_scheduled' => ['warning', 'did not confirm the daily WP-Cron schedule'],
                'unchanged_not_scheduled' => ['warning', 'did not confirm the daily WP-Cron schedule'],
                'disabled' => ['success', 'The daily known-vulnerability check was disabled.'],
                'unchanged' => ['info', 'settings were already in the requested state.'],
                'invalid_recipients' => ['warning', 'Every recipient must be a valid email address. No change was made.'],
                'recipients_required' => ['warning', 'Add at least one valid recipient before enabling'],
                'write_failed' => ['error', 'WordPress could not save the daily known-vulnerability check settings.'],
                'alert_write_failed' => ['error', 'The alert was sent, but WordPress could not save'],
                'alert_not_saved' => ['error', 'could not save the alert bookkeeping and no alert was sent'],
                'alert_read_failed' => ['error', 'could not read the saved alert settings, so no alert was sent'],
                'accepted' => ['success', 'Test email: the mail transport accepted the message.'],
                'not_accepted' => ['warning', 'Test email: the mail transport did not accept the message.'],
                'error' => ['error', 'Test email: the mail transport raised an error'],
                'no_recipients' => ['warning', 'No recipient is saved, so no test email was sent.'],
            ];

            foreach ($cases as $notice => [$severity, $message]) {
                $h = $this->admin();

                ob_start();
                $h['admin']->renderToolSection($notice);
                $decoded = html_entity_decode((string) ob_get_clean());

                self::assertStringContainsString('notice notice-' . $severity . ' bastion-notice', $decoded, $notice);
                self::assertStringContainsString($message, $decoded, $notice);
            }

            $h = $this->admin();
            ob_start();
            $h['admin']->renderToolSection('unknown_notice');
            $decoded = html_entity_decode((string) ob_get_clean());
            self::assertStringNotContainsString('bastion-notice', $decoded);
        }

        public function testThePanelStatesEveryLimitAndExactlyWhatIsSentAndToWhom(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            foreach ([
                'Data comes from the third-party community database WPVulnerability',
                'A component with no known vulnerabilities is not proof of safety, and neither not tracked nor unverified is.',
                'Premium, custom and private components are usually not tracked by the database.',
                'Each check sends only the installed component slugs and the WordPress core version, one HTTPS request per component from this server IP address, to WPVulnerability at https://www.wpvulnerability.net/',
                'no site URL, credentials, content, cookies or WordPress default user agent are sent',
                'A run stops issuing requests after a total of 20 seconds',
                'Answered components are reused for 12 hours',
                'at most 20 applicable entries and up to 10 HTTPS source links per entry',
                'malformed entries are skipped and counted',
                'Only https:// source links are shown',
                'truncated (names at 200 characters)',
                'Single-file plugins without a directory are not queried',
                'A component without an installed version is reported as unverified without querying it. A component whose answer has only malformed entries is reported as unverified, never as no known vulnerabilities.',
                'one stored snapshot in a single non-autoloaded option',
                'https://www.wpvulnerability.com/',
                'https://www.robotstxt.es/legal/',
                'ordered by CVSS 3 score with the highest first and unscored last',
                'Re-enabling clears the alerted set so the first run sends one fresh summary',
                'Each request is capped at 2 MiB',
                'Check daily and alert',
            ] as $expected) {
                self::assertStringContainsString($expected, $decoded, 'The panel must state: ' . $expected);
            }
            self::assertStringNotContainsString(
                'whose answer has only malformed entries, is reported as unverified without querying it',
                $decoded,
                'A component with only malformed entries was queried; only the missing-version case is not.'
            );
        }

        public function testReadmesKeepTheToolBulletRestoredQualifiersAndExternalServiceDisclosure(): void
        {
            $root = dirname(__DIR__, 2);
            $readme = (string) file_get_contents($root . '/readme.txt');
            $documentation = (string) file_get_contents($root . '/README.md');
            $description = strstr($readme, '== Description ==');
            self::assertIsString($description);
            $description = explode('== Installation ==', $description, 2)[0];

            foreach ([
                'without editing any file',
                'a 2xx answer means accepted, not read',
                'web application firewall or malware scanner and does not guarantee complete protection',
                'on changed files that invite review, not malware detection',
                'A WPVulnerability check with one snapshot and opt-in daily alerts; no known vulnerabilities is not proof of safety.',
            ] as $expected) {
                self::assertStringContainsString($expected, $description, 'readme.txt description must keep: ' . $expected);
            }

            foreach (['set in the panel', 'reporting what the site returns'] as $qualifier) {
                self::assertStringContainsString($qualifier, $readme, 'README.txt FAQ must state: ' . $qualifier);
            }

            foreach ([$readme, $documentation] as $text) {
                self::assertStringContainsString('https://www.wpvulnerability.com/', $text);
                self::assertStringContainsString('https://www.robotstxt.es/legal/', $text);
                self::assertStringContainsString('WPVulnerability', $text);
                self::assertStringContainsString('titled with their first source name', $text);
                self::assertStringContainsString('Check daily and alert', $text);
                self::assertStringContainsString('bastion_security_wp_known_vulnerabilities_check', $text);
                self::assertStringContainsString('WP-Cron', $text);
                self::assertStringContainsString('first run after enabling, and the first run after re-enabling, sends one fresh summary', $text);
                self::assertStringContainsString('bounded at 500', $text);
                self::assertStringContainsString('bastion_security_wp_known_vulnerabilities_alerts', $text);
                self::assertStringContainsString('twenty-nine options', $text);
                self::assertStringContainsString('Site Health test', $text);
            }
        }

        public function testThePanelShowsTheDailyAlertSettingOffWithRecipientsAndSendTestEmailWithoutNetworkOrWrites(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('Check daily and alert', $decoded);
            self::assertStringContainsString('name="command" value="save"', $decoded);
            self::assertStringContainsString('name="command" value="test"', $decoded);
            self::assertStringContainsString('name="recipients"', $decoded);
            self::assertStringContainsString('Send test email', $decoded);
            self::assertSame(0, $h['calls']['http']);
            self::assertSame([], $this->store, 'Rendering the alert setting must not write an option.');
            self::assertSame([], $h['cron']->scheduled);
            self::assertSame([], $h['cron']->cleared);
        }

        public function testSavingDailyAlertsSchedulesOneDailyEventSendsTestEmailAndDisablingClearsTheSchedule(): void
        {
            $h = $this->admin();
            $h['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => "admin@example.test\nowner@example.test"]));

            self::assertStringContainsString(
                '&' . KnownVulnerabilitiesAdmin::NOTICE_QUERY . '=enabled#bastion-known-vulnerabilities',
                $h['redirects'][0]
            );
            self::assertSame([KnownVulnerabilitiesAdmin::nonceAction('save')], $h['nonceActions']);
            $stored = $this->store[KnownVulnerabilityAlertPolicy::OPTION_NAME] ?? null;
            self::assertIsArray($stored);
            self::assertTrue($stored['enabled']);
            self::assertSame(['admin@example.test', 'owner@example.test'], $stored['recipients']);
            self::assertSame([], $stored['alerted']);
            self::assertSame(0, $stored['overflow']);
            self::assertCount(1, $h['cron']->scheduled, 'Enabling schedules exactly one daily event.');
            self::assertSame(KnownVulnerabilityAlertPolicy::CRON_HOOK, $h['cron']->scheduled[0]['hook']);
            self::assertSame('daily', $h['cron']->scheduled[0]['recurrence']);
            self::assertGreaterThan(0, $h['cron']->scheduled[0]['timestamp']);
            self::assertSame([], $h['cron']->cleared);
            self::assertSame(0, $h['calls']['http']);

            // Saving the same enabled state again does not schedule a duplicate event.
            $h['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => "admin@example.test\nowner@example.test"]));
            self::assertStringContainsString(
                '&' . KnownVulnerabilitiesAdmin::NOTICE_QUERY . '=unchanged#bastion-known-vulnerabilities',
                $h['redirects'][1]
            );
            self::assertCount(1, $h['cron']->scheduled);

            // Send test email sends one mail attempt to the saved recipients, stores nothing and makes no API request.
            $before = $this->store;
            $h['admin']->handle($this->payload('test'));
            self::assertStringContainsString(
                '&' . KnownVulnerabilitiesAdmin::NOTICE_QUERY . '=accepted#bastion-known-vulnerabilities',
                $h['redirects'][2]
            );
            self::assertSame([KnownVulnerabilitiesAdmin::nonceAction('save'), KnownVulnerabilitiesAdmin::nonceAction('save'), KnownVulnerabilitiesAdmin::nonceAction('test')], $h['nonceActions']);
            self::assertCount(1, $h['emails']);
            self::assertSame(['admin@example.test', 'owner@example.test'], $h['emails'][0]['to']);
            self::assertStringContainsString('Test email', $h['emails'][0]['subject']);
            self::assertSame($before, $this->store, 'Send test email stores nothing.');
            self::assertSame(0, $h['calls']['http']);

            // Disabling clears the schedule and preserves the recipients.
            $h['admin']->handle($this->payload('save', ['recipients' => 'ignored']));
            self::assertStringContainsString(
                '&' . KnownVulnerabilitiesAdmin::NOTICE_QUERY . '=disabled#bastion-known-vulnerabilities',
                $h['redirects'][3]
            );
            self::assertSame([KnownVulnerabilityAlertPolicy::CRON_HOOK], $h['cron']->cleared);
            $stored = $this->store[KnownVulnerabilityAlertPolicy::OPTION_NAME];
            self::assertFalse($stored['enabled']);
            self::assertSame(['admin@example.test', 'owner@example.test'], $stored['recipients']);
        }

        public function testSavingDailyAlertsRefusesInvalidRecipientsWithoutWritingOrTouchingTheSchedule(): void
        {
            $h = $this->admin();
            foreach ([
                ['enabled' => '1', 'recipients' => "valid@example.test\nnot-an-email"],
                ['enabled' => '1', 'recipients' => ''],
                ['enabled' => '1'],
            ] as $post) {
                $before = $this->store;
                $h['admin']->handle($this->payload('save', $post));
                self::assertSame($before, $this->store, 'A refused save writes nothing.');
                self::assertSame([], $h['cron']->scheduled);
                self::assertSame([], $h['cron']->cleared);
            }
            self::assertStringContainsString('invalid_recipients', $h['redirects'][0]);
            self::assertStringContainsString('recipients_required', $h['redirects'][1]);
            self::assertStringContainsString('invalid_request', $h['redirects'][2]);

            $nonce = $this->admin(nonceValid: false);
            $nonce['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => 'admin@example.test']));
            self::assertStringContainsString('invalid_nonce', $nonce['redirects'][0]);
            self::assertSame([], $this->store);
            self::assertSame(0, $nonce['calls']['http']);
        }

        public function testAManualCheckEvaluatesAlertsOnceWhenEnabledAndNeverWhenDisabled(): void
        {
            $fixture = json_decode((string) file_get_contents(__DIR__ . '/fixtures/wpvulnerability/core-6.8.1.json'), true, flags: JSON_THROW_ON_ERROR);
            $disabled = $this->admin();
            $disabled['control']->http = static fn (): array => ['response' => ['code' => 200], 'body' => (string) json_encode($fixture)];
            $disabled['admin']->handle($this->payload('check'));
            self::assertCount(0, $disabled['emails']);
            self::assertCount(0, $disabled['webhooks']);
            self::assertArrayNotHasKey(KnownVulnerabilityAlertPolicy::OPTION_NAME, $this->store);

            $this->store = [];
            $enabled = $this->admin(alertConfig: [
                'schema' => 1,
                'enabled' => true,
                'recipients' => ['admin@example.test'],
                'alerted' => [],
                'overflow' => 0,
            ]);
            $enabled['control']->http = static fn (): array => ['response' => ['code' => 200], 'body' => (string) json_encode($fixture)];
            $enabled['admin']->handle($this->payload('check'));

            self::assertCount(1, $enabled['emails'], 'The first check after enabling sends one summary.');
            self::assertCount(1, $enabled['webhooks']);
            self::assertSame('known_vulnerabilities', $enabled['webhooks'][0]['event']);
            $config = $this->store[KnownVulnerabilityAlertPolicy::OPTION_NAME] ?? null;
            self::assertIsArray($config);
            self::assertCount(103, $config['alerted']);
            self::assertArrayHasKey(KnownVulnerabilityReport::SNAPSHOT_OPTION_NAME, $this->store);

            // Reusing the fresh snapshot: no new finding, no second alert.
            $enabled['admin']->handle($this->payload('check'));
            self::assertCount(1, $enabled['emails']);
            self::assertCount(1, $enabled['webhooks']);
        }

        public function testPanelRenderingShowsDeliveryFailureWithDateRetryAndGuidanceAndEscapesIt(): void
        {
            $h = $this->admin(
                stored: $this->snapshot(),
                alertConfig: ['schema' => 2, 'enabled' => true, 'recipients' => ['admin@example.test'], 'alerted' => [], 'overflow' => 0, 'unrecorded' => [], 'generation' => 1],
                alertResult: ['schema' => 1, 'at' => self::NOW - 120, 'outcome' => 'delivery_failed'],
            );
            $h['cron']->next = self::NOW + 3600;
            $before = $this->store;

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();
            $decoded = html_entity_decode($html);

            self::assertStringContainsString('could not be sent to any enabled channel on DATE-' . (self::NOW - 120), $decoded);
            self::assertStringContainsString('next check will try again', $decoded);
            self::assertStringContainsString('Review the saved recipients and webhook channels', $decoded);
            self::assertStringNotContainsString('could not save the alerted findings', $decoded, 'Delivery and storage failures are distinct.');
            self::assertSame($before, $this->store, 'Rendering failure state writes nothing.');
            self::assertSame(0, $h['calls']['http']);
            self::assertSame([], $h['cron']->scheduled);
            self::assertSame([], $h['cron']->cleared);

            $hostile = $this->admin(
                stored: $this->snapshot(),
                alertConfig: ['schema' => 2, 'enabled' => true, 'recipients' => ['admin@example.test'], 'alerted' => [], 'overflow' => 0, 'unrecorded' => [], 'generation' => 1],
                alertResult: ['schema' => 1, 'at' => self::NOW, 'outcome' => 'delivery_failed'],
                cronNextInitially: self::NOW + 3600,
                formatDate: static fn (int $timestamp): string => '<script>bad</script>',
            );
            ob_start();
            $hostile['admin']->renderToolSection();
            $escaped = (string) ob_get_clean();
            self::assertStringNotContainsString('<script>bad</script>', $escaped);
            self::assertStringContainsString('&lt;script&gt;bad&lt;/script&gt;', $escaped);
        }

        public function testPanelRenderingShowsStorageFailureDistinctWithDateRetryAndGuidance(): void
        {
            $h = $this->admin(
                stored: $this->snapshot(),
                alertConfig: ['schema' => 2, 'enabled' => true, 'recipients' => ['admin@example.test'], 'alerted' => [], 'overflow' => 0, 'unrecorded' => [], 'generation' => 1],
                alertResult: ['schema' => 2, 'delivery' => null, 'write' => ['at' => self::NOW - 60, 'sent' => true], 'read' => null],
                cronNextInitially: self::NOW + 3600,
            );
            $before = $this->store;

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('could not save the alerted findings', $decoded);
            self::assertStringContainsString('DATE-' . (self::NOW - 60), $decoded);
            self::assertStringContainsString('next check will try to alert again', $decoded);
            self::assertStringContainsString('options table', $decoded);
            self::assertStringNotContainsString('could not be sent to any enabled channel', $decoded);
            self::assertSame($before, $this->store);
        }

        public function testScheduleStatePureFunctionTable(): void
        {
            $now = self::NOW;
            $day = 86400;
            $cases = [
                'alerts off' => [false, false, null, 'fine'],
                'missing event' => [true, false, $now - 10, 'not_scheduled'],
                'just enabled no check event due now' => [true, $now, null, 'fine'],
                'just enabled five day old check event due now' => [true, $now, $now - 5 * $day, 'fine'],
                'event due 59 minutes ago five day old check' => [true, $now - 59 * 60, $now - 5 * $day, 'fine'],
                'event due 61 minutes ago five day old check' => [true, $now - 61 * 60, $now - 5 * $day, 'not_started'],
                'event due 59 minutes ago no check' => [true, $now - 59 * 60, null, 'fine'],
                'event due 61 minutes ago no check' => [true, $now - 61 * 60, null, 'not_started'],
                'event due exactly one hour ago no check' => [true, $now - 3600, null, 'fine'],
                'event due one second past one hour no check' => [true, $now - 3601, null, 'not_started'],
                'event in future no check' => [true, $now + 12 * 3600, null, 'not_finished'],
                'event in future five day old check' => [true, $now + 12 * 3600, $now - 5 * $day, 'not_finished'],
                'event in future 35 hour old check' => [true, $now + 12 * 3600, $now - 35 * 3600, 'fine'],
                'event in future 37 hour old check' => [true, $now + 12 * 3600, $now - 37 * 3600, 'not_finished'],
                'event in future check newer than expected start' => [true, $now + 12 * 3600, $now - 6 * 3600, 'fine'],
                'first fire less than one hour ago' => [true, $now + 23 * 3600 + 1800, null, 'fine'],
                'real cron once a day at a different hour never warns' => [true, $now + 21 * 3600, $now - 27 * 3600, 'fine'],
                'quiet site recent check after expected start' => [true, $now + 12 * 3600, $now - 11 * 3600, 'fine'],
                'future check exactly 36 hours old is not older' => [true, $now + 12 * 3600, $now - 36 * 3600, 'fine'],
                'future check 36 hours and one second old' => [true, $now + 12 * 3600, $now - 36 * 3600 - 1, 'not_finished'],
                'check beyond clock skew in the future is no check' => [true, $now - 61 * 60, $now + KnownVulnerabilityReport::CLOCK_SKEW_SECONDS + 1, 'not_started'],
                'check within clock skew in the future is still a check' => [true, $now - 61 * 60, $now + KnownVulnerabilityReport::CLOCK_SKEW_SECONDS, 'fine'],
            ];
            foreach ($cases as $label => [$enabled, $next, $last, $expected]) {
                self::assertSame($expected, KnownVulnerabilitiesAdmin::scheduleState($enabled, $next, $last, $now), $label);
            }
        }

        public function testPanelRenderingUsesTheLateRuleForNotStartedAndNotFinishedEvents(): void
        {
            $enabled = ['schema' => 2, 'enabled' => true, 'recipients' => ['admin@example.test'], 'alerted' => [], 'overflow' => 0, 'unrecorded' => [], 'generation' => 1];

            $dueAt = self::NOW - 61 * 60;
            $notStarted = $this->admin(stored: $this->snapshot(['checked_at' => self::NOW - 2 * 86400]), alertConfig: $enabled, cronNextInitially: $dueAt);
            ob_start();
            $notStarted['admin']->renderToolSection();
            $notStartedHtml = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('did not start', $notStartedHtml);
            self::assertStringContainsString('DATE-' . $dueAt, $notStartedHtml);
            self::assertStringContainsString('Run Check known vulnerabilities now', $notStartedHtml);

            $notFinished = $this->admin(
                stored: $this->snapshot(['checked_at' => self::NOW - 37 * 3600]),
                alertConfig: $enabled,
                cronNextInitially: self::NOW + 12 * 3600,
            );
            ob_start();
            $notFinished['admin']->renderToolSection();
            $notFinishedHtml = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('started but did not finish', $notFinishedHtml);
            self::assertStringContainsString('PHP error log', $notFinishedHtml);
            self::assertStringContainsString('memory', strtolower($notFinishedHtml));
            self::assertStringContainsString('manual', strtolower($notFinishedHtml));
            self::assertStringContainsString('DATE-' . (self::NOW - 12 * 3600), $notFinishedHtml, 'The expected start date is shown.');
        }

        public function testLegacyWriteFailureWithoutSentFlagShowsNeutralUnknownText(): void
        {
            $h = $this->admin(
                stored: $this->snapshot(),
                alertConfig: ['schema' => 2, 'enabled' => true, 'recipients' => ['admin@example.test'], 'alerted' => [], 'overflow' => 0, 'unrecorded' => [], 'generation' => 1],
                alertResult: ['schema' => 1, 'at' => self::NOW - 60, 'outcome' => 'write_failed'],
                cronNextInitially: self::NOW + 3600,
            );
            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('whether an alert was sent could not be determined', $decoded);
            self::assertStringNotContainsString('The last alert was sent', $decoded);
            self::assertStringNotContainsString('no alert was sent', $decoded);
        }

        public function testPanelRenderingShowsMissingScheduleAndLateEventAdviceWithoutMisleadingCronWording(): void
        {
            $enabled = ['schema' => 2, 'enabled' => true, 'recipients' => ['admin@example.test'], 'alerted' => [], 'overflow' => 0, 'unrecorded' => [], 'generation' => 1];

            $unscheduled = $this->admin(stored: $this->snapshot(), alertConfig: $enabled, cronNextInitially: false);
            $before = $this->store;
            ob_start();
            $unscheduled['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('no daily WP-Cron event is scheduled', $decoded);
            self::assertStringContainsString('Save these settings again to retry scheduling', $decoded);
            self::assertStringNotContainsString('wp cron event run', $decoded, 'An unscheduled event cannot be run with wp cron event run.');
            self::assertStringNotContainsString('WP-Cron is not disabled', $decoded, 'DISABLE_WP_CRON does not prevent scheduling.');
            self::assertSame($before, $this->store);
            self::assertSame([], $unscheduled['cron']->scheduled);
            self::assertSame([], $unscheduled['cron']->cleared);

            $fresh = $this->admin(alertConfig: $enabled, cronNextInitially: self::NOW + 3600);
            ob_start();
            $fresh['admin']->renderToolSection();
            $freshHtml = html_entity_decode((string) ob_get_clean());
            self::assertStringNotContainsString('no check has been recorded yet', $freshHtml, 'A healthy site is not warned right after enabling.');

            $early = $this->admin(stored: $this->snapshot(), alertConfig: $enabled, cronNextInitially: self::NOW - (59 * 60));
            ob_start();
            $early['admin']->renderToolSection();
            $earlyHtml = html_entity_decode((string) ob_get_clean());
            self::assertStringNotContainsString('did not start', $earlyHtml, 'A scheduled event less than one hour late is not warned.');

            $lateAt = self::NOW - (61 * 60);
            $stale = $this->snapshot(['checked_at' => self::NOW - (2 * 86400)]);
            $late = $this->admin(stored: $stale, alertConfig: $enabled, cronNextInitially: $lateAt);
            ob_start();
            $late['admin']->renderToolSection();
            $lateHtml = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('did not start', $lateHtml);
            self::assertStringContainsString('DATE-' . $lateAt, $lateHtml);
            self::assertStringContainsString('more than one hour ago', $lateHtml);
            self::assertStringContainsString('Run Check known vulnerabilities now', $lateHtml);
            self::assertStringContainsString('wp cron event run ' . KnownVulnerabilityAlertPolicy::CRON_HOOK, $lateHtml, 'A scheduled late event can be run on demand.');
        }

        public function testSavingEnabledNeverClaimsScheduledWhenTheScheduleWasNotConfirmed(): void
        {
            $h = $this->admin(cronScheduleFails: true, cronNextInitially: false);
            $h['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => 'admin@example.test']));
            self::assertStringContainsString(KnownVulnerabilitiesAdmin::NOTICE_QUERY . '=enabled_not_scheduled#bastion-known-vulnerabilities', $h['redirects'][0]);
            self::assertFalse((bool) $h['cron']->next);
            self::assertSame([], $h['cron']->scheduled);
            self::assertSame(1, $h['cron']->attempts);

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());
            self::assertStringNotContainsString('was enabled and scheduled', $decoded);
            ob_start();
            $h['admin']->renderToolSection('enabled_not_scheduled');
            $noticeHtml = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('did not confirm the daily WP-Cron schedule', $noticeHtml);
            self::assertStringNotContainsString('was enabled and scheduled', $noticeHtml);

            $lying = $this->admin(cronScheduleSkipsNext: true, cronNextInitially: false);
            $lying['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => 'admin@example.test']));
            self::assertStringContainsString('=enabled_not_scheduled#bastion-known-vulnerabilities', $lying['redirects'][0], 'Only a confirmed cron_next_scheduled counts as scheduled.');

            $unchanged = $this->admin(
                alertConfig: ['schema' => 2, 'enabled' => true, 'recipients' => ['admin@example.test'], 'alerted' => [], 'overflow' => 0, 'unrecorded' => [], 'generation' => 1],
                cronScheduleFails: true,
                cronNextInitially: false,
            );
            $unchanged['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => 'admin@example.test']));
            self::assertStringContainsString('=unchanged_not_scheduled#bastion-known-vulnerabilities', $unchanged['redirects'][0]);
        }

        public function testScheduleConfirmationSingleWpErrorCheckAndReadableConstants(): void
        {
            self::assertSame(36 * 3600, KnownVulnerabilitiesAdmin::OVERDUE_AFTER, 'The 36-hour constant is written readably.');
            self::assertSame(3600, KnownVulnerabilitiesAdmin::LATE_AFTER);

            $error = new class {
                public function get_error_message(): string { return 'schedule failed'; }
            };
            $h = $this->admin(cronScheduleReturn: $error, cronNextInitially: false);
            $h['admin']->handle($this->payload('save', ['enabled' => '1', 'recipients' => 'admin@example.test']));
            self::assertStringContainsString('=enabled_not_scheduled#bastion-known-vulnerabilities', $h['redirects'][0]);
            self::assertFalse((bool) $h['cron']->next);

            ob_start();
            $h['admin']->renderToolSection('enabled_not_scheduled');
            $notice = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('did not confirm the daily WP-Cron schedule', $notice);
            self::assertStringNotContainsString('wp cron event run', $notice);
            self::assertStringNotContainsString('WP-Cron is not disabled', $notice);

            ob_start();
            $h['admin']->renderToolSection('unchanged_not_scheduled');
            $unchangedNotice = html_entity_decode((string) ob_get_clean());
            self::assertStringNotContainsString('wp cron event run', $unchangedNotice);
            self::assertStringNotContainsString('WP-Cron is not disabled', $unchangedNotice);
        }

        public function testCheckNoticeNeverClaimsAnAlertWasSentForReadOrUnsavedFailures(): void
        {
            $fixture = json_decode((string) file_get_contents(__DIR__ . '/fixtures/wpvulnerability/core-6.8.1.json'), true, flags: JSON_THROW_ON_ERROR);
            $enabled = ['schema' => 2, 'enabled' => true, 'recipients' => ['admin@example.test'], 'alerted' => [], 'overflow' => 0, 'unrecorded' => [], 'generation' => 1];

            $read = $this->admin(alertConfig: $enabled, configReadFails: true);
            $read['control']->http = static fn (): array => ['response' => ['code' => 200], 'body' => (string) json_encode($fixture)];
            $read['admin']->handle($this->payload('check'));
            self::assertStringContainsString('=alert_read_failed#bastion-known-vulnerabilities', $read['redirects'][0]);
            self::assertStringNotContainsString('alert_write_failed', $read['redirects'][0]);
            ob_start();
            $read['admin']->renderToolSection('alert_read_failed');
            $readNotice = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('could not read the saved alert settings, so no alert was sent', $readNotice);
            self::assertStringNotContainsString('The alert was sent', $readNotice);

            $unsavedConfig = $enabled;
            $unsavedConfig['alerted'] = ['plugin:gone|uuid-gone'];
            $unsaved = $this->admin(alertConfig: $unsavedConfig, alertWriteSucceeds: false, mailResult: false, webhookResult: 'failed');
            $unsaved['control']->http = static fn (): array => ['response' => ['code' => 200], 'body' => (string) json_encode($fixture)];
            $unsaved['admin']->handle($this->payload('check'));
            self::assertStringContainsString('=alert_not_saved#bastion-known-vulnerabilities', $unsaved['redirects'][0]);
            self::assertStringNotContainsString('alert_write_failed', $unsaved['redirects'][0]);
            ob_start();
            $unsaved['admin']->renderToolSection('alert_not_saved');
            $unsavedNotice = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('could not save the alert bookkeeping and no alert was sent', $unsavedNotice);
            self::assertStringNotContainsString('The alert was sent', $unsavedNotice);
        }

        public function testCheckNoticeTakesSentFromEvaluationWhenBothWritesFail(): void
        {
            $fixture = json_decode((string) file_get_contents(__DIR__ . '/fixtures/wpvulnerability/core-6.8.1.json'), true, flags: JSON_THROW_ON_ERROR);
            $enabled = ['schema' => 2, 'enabled' => true, 'recipients' => ['admin@example.test'], 'alerted' => ['plugin:gone|uuid-gone'], 'overflow' => 0, 'unrecorded' => [], 'generation' => 1];

            $sent = $this->admin(alertConfig: $enabled, alertWriteSucceeds: false, resultWriteFails: true, mailResult: true);
            $sent['control']->http = static fn (): array => ['response' => ['code' => 200], 'body' => (string) json_encode($fixture)];
            $sent['admin']->handle($this->payload('check'));
            self::assertStringContainsString('=alert_write_failed#bastion-known-vulnerabilities', $sent['redirects'][0], 'The evaluation says the alert was sent even if no failure marker could be stored.');
            ob_start();
            $sent['admin']->renderToolSection('alert_write_failed');
            $sentNotice = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('The alert was sent, but WordPress could not save', $sentNotice);

            $unsent = $this->admin(alertConfig: $enabled, alertWriteSucceeds: false, resultWriteFails: true, mailResult: false, webhookResult: 'failed');
            $unsent['control']->http = static fn (): array => ['response' => ['code' => 200], 'body' => (string) json_encode($fixture)];
            $unsent['admin']->handle($this->payload('check'));
            self::assertStringContainsString('=alert_not_saved#bastion-known-vulnerabilities', $unsent['redirects'][0], 'The evaluation says no alert was sent even if no failure marker could be stored.');

            $unreadable = $this->admin(alertConfig: $enabled, configReadFails: true, resultWriteFails: true);
            $unreadable['control']->http = static fn (): array => ['response' => ['code' => 200], 'body' => (string) json_encode($fixture)];
            $unreadable['admin']->handle($this->payload('check'));
            self::assertStringContainsString('=alert_not_saved#bastion-known-vulnerabilities', $unreadable['redirects'][0], 'Settings that could not be read mean no alert was sent even when recording the failure fails.');
            self::assertStringNotContainsString('alert_bookkeeping_unknown', $unreadable['redirects'][0]);
            ob_start();
            $unreadable['admin']->renderToolSection('alert_not_saved');
            $unreadableNotice = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('could not save the alert bookkeeping and no alert was sent', $unreadableNotice);
            self::assertStringNotContainsString('whether an alert was sent could not be determined', $unreadableNotice);
            self::assertStringNotContainsString('The alert was sent', $unreadableNotice);
        }

        /**
         * @param array<string, mixed>|null $stored
         * @param array<string, mixed>|null $alertConfig
         * @return array<string, mixed>
         */
        private function admin(
            bool $authorized = true,
            bool $nonceValid = true,
            string $method = 'POST',
            ?array $stored = null,
            bool $writeSucceeds = true,
            ?array $alertConfig = null,
            bool $mailResult = true,
            string $webhookResult = 'disabled',
            ?array $alertResult = null,
            int|false $cronNextInitially = false,
            bool $cronScheduleFails = false,
            bool $cronScheduleSkipsNext = false,
            ?callable $formatDate = null,
            ?callable $now = null,
            bool $configReadFails = false,
            bool $alertWriteSucceeds = true,
            mixed $cronScheduleReturn = null,
            bool $resultWriteFails = false,
        ): array {
            $this->store = [];
            if ($stored !== null) {
                $this->store[KnownVulnerabilityReport::SNAPSHOT_OPTION_NAME] = $stored;
            }
            if ($alertConfig !== null) {
                $this->store[KnownVulnerabilityAlertPolicy::OPTION_NAME] = $alertConfig;
            }
            if ($alertResult !== null) {
                $this->store[KnownVulnerabilityAlertPolicy::RESULT_OPTION_NAME] = $alertResult;
            }

            $store = &$this->store;
            $control = (object) [
                'http' => static fn (): mixed => null,
                'coreVersion' => '6.8.1',
                'plugins' => [],
                'themes' => [],
                'now' => self::NOW,
                'mailResult' => $mailResult,
                'webhookResult' => $webhookResult,
            ];
            $calls = ['http' => 0];
            $ui = ['redirects' => [], 'nonceActions' => [], 'terminations' => 0];
            $emails = [];
            $webhooks = [];
            $cron = (object) ['scheduled' => [], 'cleared' => [], 'next' => $cronNextInitially, 'attempts' => 0];

            $report = new KnownVulnerabilityReport(
                httpGet: static function (string $url, array $args) use (&$calls, $control): mixed {
                    ++$calls['http'];

                    return ($control->http)($url, $args);
                },
                coreVersion: static fn (): string => (string) $control->coreVersion,
                plugins: static fn (): array => (array) $control->plugins,
                themes: static fn (): array => (array) $control->themes,
                clock: static fn (): int => (int) $control->now,
                readOption: static function () use (&$store): mixed {
                    return $store[KnownVulnerabilityReport::SNAPSHOT_OPTION_NAME] ?? null;
                },
                writeOption: static function (array $value) use (&$store, $writeSucceeds): bool {
                    if (! $writeSucceeds) {
                        return false;
                    }

                    $store[KnownVulnerabilityReport::SNAPSHOT_OPTION_NAME] = $value;

                    return true;
                },
                pluginVersion: static fn (): string => '0.9.4',
                lockAcquire: static fn (string $name, string $token): bool => true,
                lockRead: static fn (string $name): mixed => false,
                lockRelease: static fn (string $name, string $token): bool => false,
            );

            $policy = new KnownVulnerabilityAlertPolicy(
                readOption: static function () use (&$store, $configReadFails): mixed {
                    if ($configReadFails) {
                        throw new \RuntimeException('read failed');
                    }

                    return $store[KnownVulnerabilityAlertPolicy::OPTION_NAME] ?? null;
                },
                writeOption: static function (array $value) use (&$store, $alertWriteSucceeds): bool {
                    if (! $alertWriteSucceeds) {
                        return false;
                    }
                    $store[KnownVulnerabilityAlertPolicy::OPTION_NAME] = $value;

                    return true;
                },
                mail: static function (array $to, string $subject, string $message) use (&$emails, $control): bool {
                    $emails[] = ['to' => $to, 'subject' => $subject, 'message' => $message];

                    return (bool) $control->mailResult;
                },
                notifyWebhooks: static function (string $event, string $message) use (&$webhooks, $control): string {
                    $webhooks[] = ['event' => $event, 'message' => $message];

                    return (string) $control->webhookResult;
                },
                adminUrl: static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                validateEmail: static fn (string $email): bool => str_contains($email, '@') && strlen($email) <= 254,
                clock: static fn (): int => self::NOW,
                readResultOption: static function () use (&$store): mixed {
                    return $store[KnownVulnerabilityAlertPolicy::RESULT_OPTION_NAME] ?? null;
                },
                writeResultOption: static function (array $value) use (&$store, $resultWriteFails): bool {
                    if ($resultWriteFails) {
                        return false;
                    }
                    $store[KnownVulnerabilityAlertPolicy::RESULT_OPTION_NAME] = $value;

                    return true;
                },
                clearResultOption: static function () use (&$store): bool {
                    unset($store[KnownVulnerabilityAlertPolicy::RESULT_OPTION_NAME]);

                    return true;
                },
            );

            $admin = new KnownVulnerabilitiesAdmin(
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
                formatDate: $formatDate ?? static fn (int $timestamp): string => 'DATE-' . (string) $timestamp,
                now: $now ?? static fn (): int => self::NOW,
                alertPolicy: $policy,
                cronNext: static function (string $hook) use ($cron): mixed {
                    return $cron->next;
                },
                cronSchedule: static function (int $timestamp, string $recurrence, string $hook) use ($cron, $cronScheduleFails, $cronScheduleSkipsNext, $cronScheduleReturn): mixed {
                    ++$cron->attempts;
                    if ($cronScheduleReturn !== null) {
                        return $cronScheduleReturn;
                    }
                    if ($cronScheduleFails) {
                        return false;
                    }
                    $cron->scheduled[] = ['hook' => $hook, 'recurrence' => $recurrence, 'timestamp' => $timestamp];
                    if (! $cronScheduleSkipsNext) {
                        $cron->next = $timestamp;
                    }

                    return true;
                },
                cronClear: static function (string $hook) use ($cron): void {
                    $cron->cleared[] = $hook;
                    $cron->next = false;
                },
            );

            $harness = ['admin' => $admin, 'control' => $control, 'report' => $report, 'policy' => $policy, 'emails' => &$emails, 'webhooks' => &$webhooks, 'cron' => &$cron];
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
        private function component(array $overrides = []): array
        {
            return array_merge([
                'kind' => 'plugin',
                'slug' => 'akismet',
                'name' => 'Akismet',
                'installed' => '5.0',
                'status' => 'no_known',
                'unverified_reason' => '',
                'checked_at' => self::NOW,
                'closed' => false,
                'closed_reason' => '',
                'entry_count' => 0,
                'malformed_count' => 0,
                'entries' => [],
            ], $overrides);
        }

        /**
         * @param array<string, mixed> $overrides
         * @return array<string, mixed>
         */
        private function entry(array $overrides = []): array
        {
            return array_merge([
                'uuid' => 'uuid',
                'name' => 'Vulnerability',
                'cves' => [],
                'cvss_score' => null,
                'cvss_severity' => '',
                'min_version' => null,
                'min_operator' => null,
                'max_version' => null,
                'max_operator' => null,
                'unfixed' => false,
                'sources' => [],
            ], $overrides);
        }

        /**
         * @param array<string, mixed> $overrides
         * @return array<string, mixed>
         */
        private function snapshot(array $overrides = []): array
        {
            return array_merge([
                'schema' => 1,
                'checked_at' => self::NOW,
                'source' => 'https://www.wpvulnerability.net/',
                'components' => [$this->component()],
            ], $overrides);
        }

        /** @return array<string, mixed> */
        private static function apiPayload(string $name, ?array $vulnerabilities = null): array
        {
            return [
                'error' => 0,
                'message' => null,
                'data' => [
                    'core' => '6.8.1',
                    'link' => 'https://www.wpvulnerability.net/core/6.8.1/',
                    'vulnerability' => $vulnerabilities,
                ],
                'updated' => self::NOW,
            ];
        }

        /** @param array<string, string> $extra */
        private function payload(string $command, array $extra = []): array
        {
            return array_merge([
                '_wpnonce' => 'valid',
                'target' => KnownVulnerabilitiesAdmin::TARGET,
                'command' => $command,
            ], $extra);
        }
    }
}
