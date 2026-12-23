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
    use BastionSecurityWP\Admin\ExposedFileAdmin;
    use BastionSecurityWP\Security\ExposedFileReport;
    use BastionSecurityWP\Security\OnboardingPolicy;
    use PHPUnit\Framework\TestCase;

    /**
     * The exposed sensitive file panel: one explicit POST command behind its
     * own operation-bound nonce and capability, a read-only render that never
     * probes, remediation for each exposed finding, and copy that states every
     * limit.
     */
    final class ExposedFileAdminTest extends TestCase
    {
        private const NOW = 1_700_000_000;

        /** @var array<string, mixed> */
        private array $store = [];

        /** @var list<array{url: string, args: array<string, mixed>}> */
        private array $calls = [];

        protected function tearDown(): void
        {
            $this->store = [];
            $this->calls = [];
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
            self::assertSame(0, count($this->calls), 'A refused capability must never probe.');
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
            $missing['admin']->handle(['target' => ExposedFileAdmin::TARGET, 'command' => 'check']);
            self::assertStringContainsString('invalid_nonce', $missing['redirects'][0], 'A missing nonce is refused.');

            foreach ([$get, $target, $command, $nonce, $missing] as $refused) {
                self::assertSame(0, count($this->calls), 'A refused command must never probe.');
                self::assertSame(1, count($refused['redirects']));
                self::assertSame(1, $refused['terminations']);
            }
            self::assertSame([], $this->store, 'A refused command must never write the snapshot option.');
        }

        public function testTheCheckCommandVerifiesItsOwnNonceAndRedirectsToTheOverviewAnchor(): void
        {
            $h = $this->admin();
            $h['admin']->handle($this->payload('check'));

            self::assertSame([ExposedFileAdmin::nonceAction('check')], $h['nonceActions']);
            self::assertSame('bastion_security_wp_exposed_files:exposed_files:check', ExposedFileAdmin::nonceAction('check'));
            self::assertSame('bastion_security_wp_exposed_files', ExposedFileAdmin::POST_ACTION);
            self::assertSame('exposed_files', ExposedFileAdmin::TARGET);
            self::assertSame('manage_options', ExposedFileAdmin::CAPABILITY);
            self::assertSame('bastion_exposed_files_notice', ExposedFileAdmin::NOTICE_QUERY);
            self::assertSame(
                'https://example.test/wp-admin/admin.php?page=bastion-security-wp&tab=overview&bastion_exposed_files_notice=checked#bastion-exposed-files',
                $h['redirects'][0]
            );
            self::assertCount(15, $this->calls, 'The control plus the closed probe set, trying author ids 1 to 3.');
            self::assertSame(1, $h['terminations']);
            self::assertNotNull($h['report']->lastSnapshot());
        }

        public function testTheCheckCommandRedirectsWithPartialUnavailableBusyAndFailedOutcomes(): void
        {
            $partial = $this->admin();
            $partial['control']->http = static fn (string $url, array $args): mixed => str_ends_with($url, '/.env')
                ? self::wpError('cURL error 28: timed out')
                : self::resp(404, '');
            $partial['admin']->handle($this->payload('check'));
            self::assertStringContainsString('&' . ExposedFileAdmin::NOTICE_QUERY . '=partial#bastion-exposed-files', $partial['redirects'][0]);

            $unavailable = $this->admin();
            $unavailable['control']->http = static fn (string $url, array $args): mixed => null;
            $unavailable['admin']->handle($this->payload('check'));
            self::assertStringContainsString('&' . ExposedFileAdmin::NOTICE_QUERY . '=unavailable#bastion-exposed-files', $unavailable['redirects'][0]);

            $busy = $this->admin();
            $busy['control']->lockRead = static fn (string $name): mixed => 'held-token-' . self::NOW;
            $busy['admin']->handle($this->payload('check'));
            self::assertStringContainsString('&' . ExposedFileAdmin::NOTICE_QUERY . '=busy#bastion-exposed-files', $busy['redirects'][0]);
            self::assertSame(0, count($this->calls), 'A busy run probes nothing.');
            self::assertArrayNotHasKey(ExposedFileReport::SNAPSHOT_OPTION_NAME, $this->store);

            $failed = $this->admin(writeSucceeds: false);
            $failed['admin']->handle($this->payload('check'));
            self::assertStringContainsString('&' . ExposedFileAdmin::NOTICE_QUERY . '=check_failed#bastion-exposed-files', $failed['redirects'][0]);
            self::assertArrayNotHasKey(ExposedFileReport::SNAPSHOT_OPTION_NAME, $this->store);
        }

        public function testRenderingNeverProbesOrWritesAndUsesOnlyTheStoredSnapshot(): void
        {
            $snapshot = $this->snapshot();
            $h = $this->admin(stored: $snapshot);
            $before = $this->store;
            $h['control']->http = static function (string $url, array $args): mixed {
                throw new \RuntimeException('Rendering must not probe.');
            };

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertNotSame('', $html);
            self::assertSame(0, count($this->calls), 'Viewing the page must never make a loopback request.');
            self::assertSame($before, $this->store, 'Rendering must not write or delete an option.');

            $malformed = $this->admin(stored: ['schema' => 99, 'broken' => true]);
            ob_start();
            $malformed['admin']->renderToolSection();
            $html = (string) ob_get_clean();
            self::assertStringContainsString('No exposed-files check recorded yet', html_entity_decode($html));
            self::assertSame(0, count($this->calls));
        }

        public function testTheFormCarriesTheOperationBoundNonceAdminPostActionAndExactButtonLabel(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            self::assertStringContainsString('id="bastion-exposed-files"', $html);
            self::assertStringContainsString('name="action" value="bastion_security_wp_exposed_files"', $html);
            self::assertStringContainsString('name="target" value="exposed_files"', $html);
            self::assertStringContainsString('name="command" value="check"', $html);
            self::assertStringContainsString('name="_wpnonce" value="nonce-for-bastion_security_wp_exposed_files:exposed_files:check"', $html);
            self::assertStringContainsString('Check exposed files', $html);
            self::assertStringNotContainsString('<script', $html);
        }

        public function testRenderingShowsStatusesReasonsSuffixesUserCountRemediationsAndNeverPresentsUnverifiedAsSafe(): void
        {
            $h = $this->admin(stored: $this->snapshot([
                ExposedFileReport::PROBE_DEBUG_LOG => ['status' => 'exposed', 'http_code' => 200],
                ExposedFileReport::PROBE_ENV_FILE => ['status' => 'exposed', 'http_code' => 200],
                ExposedFileReport::PROBE_WP_CONFIG_BACKUP => ['status' => 'exposed', 'http_code' => 200, 'suffixes' => ['.bak', '.old']],
                ExposedFileReport::PROBE_GIT_REPOSITORY => ['status' => 'exposed', 'http_code' => 200],
                ExposedFileReport::PROBE_UPLOADS_LISTING => ['status' => 'not_exposed', 'http_code' => 200],
                ExposedFileReport::PROBE_REST_USER_LISTING => ['status' => 'exposed', 'http_code' => 200, 'user_count' => 3],
                ExposedFileReport::PROBE_AUTHOR_ENUMERATION => ['status' => 'unverified', 'http_code' => 0, 'reason' => 'budget'],
            ]));

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            foreach ([
                'Debug log', '.env file', 'wp-config.php backups', '.git repository', 'Uploads directory listing', 'REST users endpoint', 'Author enumeration',
                'Exposed', 'Not exposed', 'Unverified', 'Run budget exhausted',
                '.bak, .old', 'Users listed: 3',
                'Apache', 'nginx',
                'Delete or move debug.log out of the web root',
                'disable WP_DEBUG_LOG or point it outside the web root',
                'Delete or move the .env file out of the web root',
                'leave the live wp-config.php in place',
                'wp-config.php.*',
                'wp-config.php~',
                'Delete or move the .git directory out of the web root',
                'Restrict /wp/v2/users with Cerrojo REST Route Controls',
                'admin.php?page=bastion-security-wp&tab=rest-api',
                '#bastion-rest-route-controls',
                'Delete or move these wp-config.php backups out of the web root',
            ] as $expected) {
                self::assertStringContainsString($expected, $decoded, 'The panel must show: ' . $expected);
            }
            self::assertStringNotContainsString('delete the live wp-config.php', strtolower($decoded));
            self::assertDoesNotMatchRegularExpression('/Delete or move these wp-config\.php backups[^<]*\*\.txt/', $decoded, 'Remediation names wp-config.php.* instead of *.txt, which would block robots.txt.');
            self::assertStringContainsString('bastion-pill--warn', $decoded, 'An unverified probe is presented with a warning pill, never as safe.');
        }

        public function testRenderingShowsPartialWpConfigAndAtLeastUserCount(): void
        {
            $h = $this->admin(stored: $this->snapshot([
                ExposedFileReport::PROBE_WP_CONFIG_BACKUP => [
                    'status' => 'exposed',
                    'http_code' => 200,
                    'suffixes' => ['.bak'],
                    'unchecked_suffixes' => ['.old', '.txt'],
                    'unchecked_reasons' => ['.old' => 'http_status', '.txt' => 'budget'],
                ],
                ExposedFileReport::PROBE_REST_USER_LISTING => [
                    'status' => 'exposed',
                    'http_code' => 200,
                    'user_count' => 6,
                    'user_count_partial' => true,
                ],
                ExposedFileReport::PROBE_AUTHOR_ENUMERATION => ['status' => 'exposed', 'http_code' => 301],
            ]));

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('Exposed suffixes: .bak.', $decoded);
            self::assertStringContainsString('Could not check: .old (HTTP status error), .txt (Run budget exhausted).', $decoded);
            self::assertStringContainsString('Users listed: at least 6.', $decoded);
            self::assertStringContainsString('Block ?author= redirects for front-end requests only', $decoded);
            self::assertStringContainsString('wp-admin', $decoded);
        }

        public function testWpConfigRowShowsLastSeenDateOfUnreachedSuffixWhenAnotherSuffixIsExposed(): void
        {
            $stored = $this->snapshot([
                ExposedFileReport::PROBE_WP_CONFIG_BACKUP => [
                    'status' => 'exposed',
                    'http_code' => 200,
                    'suffixes' => ['.bak'],
                    'unchecked_suffixes' => ['.old'],
                    'unchecked_reasons' => ['.old' => 'timeout'],
                ],
            ]);
            foreach ($stored['requests'] as &$state) {
                if ($state['key'] === 'wp_config_backup:.old') {
                    $state['unanswered'] = true;
                    $state['last_answered_at'] = self::NOW - 100;
                    $state['last_exposed_at'] = self::NOW - 100;
                    if (array_key_exists('last_attempt_at', $state)) {
                        $state['last_attempt_at'] = self::NOW - 50;
                    }
                }
            }
            unset($state);
            $h = $this->admin(stored: $stored);
            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('Exposed suffixes: .bak.', $decoded);
            self::assertStringContainsString('Could not check: .old (Timeout).', $decoded);
            self::assertStringContainsString('Suffix .old was last seen exposed on DATE-' . (self::NOW - 100) . '; not current.', $decoded);
        }

        public function testIntermediatePageReasonIsSaidOnlyOnce(): void
        {
            $h = $this->admin(stored: $this->snapshot([
                ExposedFileReport::PROBE_ENV_FILE => ['status' => 'unverified', 'http_code' => 200, 'reason' => 'front_page'],
            ]));
            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());
            self::assertSame(1, substr_count($decoded, 'An intermediate page answered for the site'));
            self::assertStringContainsString('Check the CDN, firewall or maintenance page', $decoded);
        }

        public function testReadmeMentionsNonceNextToCapabilityCheck(): void
        {
            $readme = (string) file_get_contents(dirname(__DIR__, 2) . '/readme.txt');
            self::assertMatchesRegularExpression('/Check exposed files is an explicit POST action with capability and nonce checks/i', $readme);
        }

        public function testEveryUnverifiedReasonRendersAsAReadableLabelAndPlainSentence(): void
        {
            foreach ([
                'transport' => ['Transport error', 'check that loopback HTTP requests work'],
                'timeout' => ['Timeout', 'check server response time'],
                'blocked' => ['Loopback blocked', 'allow this server to reach its own URL'],
                'budget' => ['Run budget exhausted', 'run the check again'],
                'redirect' => ['Redirect not followed', 'review the redirect'],
                'http_status' => ['HTTP status error', 'unexpected HTTP status'],
                'incomplete' => ['Incomplete answer', 'incomplete or could not be read'],
                'comments' => ['Only comments in the answer', 'returned only comments in the first 4 KB'],
                'front_page' => ['An intermediate page answered for the site', 'Check the CDN, firewall or maintenance page'],
                'not_json' => ['Not a JSON answer', 'not JSON'],
                'empty_partial' => ['Empty partial answer', 'partial response with an empty body'],
                'error' => ['Unexpected answer error', 'Reading this answer failed unexpectedly'],
                'control_signature' => ['The control page matched the signature', 'matched the same signature'],
            ] as $reason => [$label, $sentence]) {
                $h = $this->admin(stored: $this->snapshot([
                    ExposedFileReport::PROBE_ENV_FILE => ['status' => 'unverified', 'http_code' => 0, 'reason' => $reason],
                ]));
                ob_start();
                $h['admin']->renderToolSection();
                $decoded = html_entity_decode((string) ob_get_clean());
                self::assertStringContainsString('Reason: ' . $label, $decoded, $reason);
                self::assertStringContainsString($sentence, $decoded, $reason . ' plain sentence');
            }
        }

        public function testUnverifiedProbePreviouslyExposedShowsLastSeenDateMarkedNotCurrentNeverGood(): void
        {
            $h = $this->admin(stored: $this->snapshot([
                ExposedFileReport::PROBE_DEBUG_LOG => ['status' => 'unverified', 'http_code' => 0, 'reason' => 'budget', 'last_exposed_at' => self::NOW],
            ]));
            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());
            self::assertStringContainsString('Reason: Run budget exhausted', $decoded);
            self::assertStringContainsString('This probe was last seen exposed on DATE-' . self::NOW . '; not current.', $decoded);
            self::assertStringNotContainsString('Last result: good', $decoded);
        }

        public function testNoStoredSnapshotShowsAnEmptyStateThatIsNotProofOfSafety(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            self::assertStringContainsString('No exposed-files check recorded yet', $decoded);
            self::assertStringContainsString('not proof the site is safe', $decoded);
            self::assertSame(0, count($this->calls));
            self::assertSame([], $this->store);
        }

        public function testNoticesAreMappedToTheirOwnMessageAndSeverity(): void
        {
            $h = $this->admin();
            $notices = [
                'checked' => ['The check completed and its outcome is recorded below.', 'success'],
                'partial' => ['some probes could not be verified', 'warning'],
                'unavailable' => ['could not verify any probe', 'warning'],
                'check_failed' => ['The check did not complete and nothing was recorded', 'error'],
                'invalid_request' => ['did not use POST', 'error'],
                'invalid_nonce' => ['could not be verified', 'error'],
                'invalid_command' => ['command is not supported', 'error'],
                'forbidden' => ['not allowed to perform this action', 'error'],
                'busy' => ['Another exposed-files check is already running', 'warning'],
            ];

            foreach ($notices as $notice => [$message, $severity]) {
                ob_start();
                $h['admin']->renderToolSection($notice);
                $html = (string) ob_get_clean();
                $decoded = html_entity_decode($html);
                self::assertStringContainsString($message, $decoded, $notice);
                self::assertStringContainsString('notice notice-' . $severity, $html, $notice);
            }

            ob_start();
            $h['admin']->renderToolSection('unknown_notice');
            $decoded = html_entity_decode((string) ob_get_clean());
            self::assertStringNotContainsString('bastion-notice', $decoded);
        }

        public function testSecretsInResponseBodiesHeadersAndLocationsNeverReachTheStoreRedirectNoticeOrPanel(): void
        {
            $canaries = ['CANARY_ENV_VALUE_111', 'CANARY_DB_PASSWORD_222', 'CANARY_DEBUG_LINE_333', 'CANARY_USER_SLUG_444', 'CANARY_HEADER_555', 'CANARY_LOCATION_666'];
            $h = $this->admin();
            $h['control']->http = static function (string $url, array $args) use ($canaries): mixed {
                $headers = ['Content-Type' => 'text/plain', 'X-Secret' => $canaries[4]];
                if (str_contains($url, '/cerrojo-missing-')) {
                    return self::resp(404, '');
                }
                if (str_ends_with($url, '/debug.log')) {
                    return self::resp(200, 'PHP Warning: ' . $canaries[2] . "\n", $headers);
                }
                if (str_contains($url, '/wp-config.php')) {
                    return self::resp(200, "DB_PASSWORD='" . $canaries[1] . "';\n", $headers);
                }
                if (str_contains($url, '/wp/v2/users')) {
                    return self::resp(200, '[{"slug":"' . $canaries[3] . '"}]', ['Content-Type' => 'application/json']);
                }
                if (str_contains($url, '?author=1')) {
                    return self::resp(302, '', ['Location' => '/author/' . $canaries[5] . '/']);
                }

                return self::resp(200, 'APP_KEY=' . $canaries[0] . "\n", $headers);
            };

            $h['admin']->handle($this->payload('check'));
            $stored = (string) json_encode($this->store);
            $redirect = (string) ($h['redirects'][0] ?? '');
            ob_start();
            $h['admin']->renderToolSection();
            $html = (string) ob_get_clean();

            foreach ($canaries as $canary) {
                self::assertStringNotContainsString($canary, $stored);
                self::assertStringNotContainsString($canary, $redirect);
                self::assertStringNotContainsString($canary, $html);
            }
            self::assertStringContainsString('checked', $redirect);
        }

        public function testThePanelStatesEveryLimitAndExactlyWhatIsChecked(): void
        {
            $h = $this->admin();

            ob_start();
            $h['admin']->renderToolSection();
            $decoded = html_entity_decode((string) ob_get_clean());

            foreach ([
                'from the server itself',
                'a CDN or firewall may answer outside visitors differently',
                'A not exposed result covers only the listed paths',
                'not proof the site is secure',
                'unverified is never presented as safe',
                '5-second timeout',
                'no cookies',
                'Cerrojo-Security-Toolkit',
                'does not follow redirects automatically',
                'Answers 401, 403, 404, 406, 410 and a 2xx whose content is not the resource are not exposed',
                '408, 429, every 5xx and other unexpected codes are unverified; a 206 with an empty body is unverified',
                'file probes send Range: bytes=0-4095 and Accept-Encoding: identity and read only the first 4 KB',
                'author enumeration may read up to 64 KB',
                'Content decides what a body is',
                'after skipping a byte order mark, whitespace, leading HTML comments and printed HTML notice markup, only a doctype or html, head or body tag is an HTML document; raw lines starting with PHP are log content, not skipped noise',
                'a log, .env or wp-config source served as text/html is still exposed',
                'Each run first requests one random missing path with no extension, counted in the run budget and never stored',
                'A probe redirected exactly like the control, and an author probe redirected to the home page or a language home such as /es/ or like the control for ids 1 to 3, is not exposed',
                'a canonical redirect to the same resource by scheme, www or trailing slash is followed and never taken for missing',
                'Redirect targets are compared by status class after resolving the location and ignoring only a requested path echoed in a query parameter such as redirect_to; a redirect whose target path still contains the requested path never matches the control and leaves the probe unverified',
                'a failed control leaves redirects unverified, and a real exposure always wins over control reasoning',
                'When the control is answered 200 with a page and the REST probe also gets an HTML page, every probe answered with such a page is unverified because an intermediate page answered for the site',
                'an ordinary soft-404 site stays not exposed',
                'When the control was answered 2xx and its body matches the same signature as a probe, that signature proves nothing and the probe is unverified',
                'No single answer aborts a run',
                'The run is a queue of single requests: requests left without a definite answer by the previous run go first, ordered by how long ago they were last attempted (answered or not), then the rest ordered by how long ago they were last answered',
                'a probe not reached in this run is unverified for the budget and shows last seen exposed on its last answered date when it was last answered as exposed, marked not current, never as good',
                'Log patterns accept a byte order mark, undated PHP errors, PHP Recoverable fatal error, PHP Core Warning and stack-trace starts',
                '.env variants include export, case, spacing, indentation and BOM',
                'comments-only plain text is unverified',
                'a detached .git/HEAD hash is recognized',
                'directory listings must show Index of / or the IIS host path in the title or heading (Apache, nginx, LiteSpeed and IIS are recognized)',
                'The REST users probe requests _fields=slug and up to 100 users per page through WordPress URL functions, recognizes JSON after a byte order mark or printed PHP notices, recognizes an array or an object of users',
                'reports at least 100 for a full page and at least N for a cut list or object, and marks any other non-JSON 2xx as unverified',
                'Author enumeration tries ids 1 to 3',
                'accepts a redirect revealing an author slug or a 2xx archive with the author body class, author feed or canonical link within 64 KB',
                'follows a custom author base',
                'a page cut before its body tag without either link is unverified',
                'A wp-config.php backup starting with <?php is source code and exposed even without DB_ tags in the first 4 KB',
                'its row shows the real HTTP code, the reason of each unchecked suffix and the last seen date of a suffix last seen exposed and not reached; a partial result lists exposed and unchecked suffixes and makes the run partial',
                'total of 20 seconds',
                'reason budget',
                'never reported as not exposed',
                'Response bodies, header values and secrets are never stored, logged or displayed',
                'last seen exposed date, exposed suffixes or user count with at least marker, unchecked suffixes with their reasons, bounded unverified reason, and each request key with its unanswered flag, last answer date, last exposure date and last attempt date',
                'Prose and HTML pages that merely mention a signature are not exposure',
                'Remediation never breaks the site',
                'names wp-config.php.* and wp-config.php~ instead of *.txt',
                'limits author blocking to the front end so wp-admin filters keep working',
                'Accepted limits: a firewall that answers a fixed JSON 200 to everything reads as not exposed, and a log whose first 4 KB is one undated line is not recognized.',
                'viewing any page or the Site Health test makes no probe',
                'single non-autoloaded option',
                'short-lived lock option prevents overlapping runs',
                'removed on uninstall',
                'On multisite the check and snapshot stay in the current site',
                'Nothing on the site is changed.',
            ] as $expected) {
                self::assertStringContainsString($expected, $decoded, 'The panel must state: ' . $expected);
            }
        }

        public function testReadmesDocumentTheToolBulletLimitsAndCounts(): void
        {
            $root = dirname(__DIR__, 2);
            $readme = (string) file_get_contents($root . '/readme.txt');
            $documentation = (string) file_get_contents($root . '/README.md');
            $description = strstr($readme, '== Description ==');
            self::assertIsString($description);
            $description = explode('== Installation ==', $description, 2)[0];

            self::assertStringContainsString('exposed sensitive file', strtolower($description));
            self::assertStringContainsString('not-exposed', $description);
            self::assertStringContainsString('covers only the listed paths', $description);
            self::assertStringContainsString('Telegram or generic JSON', $description);
            self::assertStringContainsString('package locale', $description);
            self::assertStringContainsString('age in days', $description);
            foreach ([
                'thirteen security tools',
                'fifteen Cerrojo diagnostics',
                'twenty-nine options',
            ] as $expected) {
                self::assertStringContainsString($expected, $documentation, 'README.md must state: ' . $expected);
            }
            self::assertStringContainsString('thirteen security tools', $readme);
            self::assertStringContainsString('twenty-nine options', $readme);

            foreach ([$readme, $documentation] as $text) {
                self::assertStringContainsString('exposed sensitive file', strtolower($text));
                self::assertStringContainsString('bastion_security_wp_exposed_files_snapshot', $text);
                self::assertStringContainsString('from the server itself', $text);
                self::assertStringContainsString('CDN or firewall may answer outside visitors differently', $text);
                self::assertStringContainsString('covers only the listed paths', $text);
                self::assertStringContainsString('not_exposed', $text);
                self::assertStringContainsString('first 4 KB', $text);
                self::assertStringContainsString('5-second timeout', $text);
                self::assertStringContainsString('20-second', $text);
                self::assertStringContainsString('Check exposed files', $text);
                self::assertStringContainsString('Site Health test', $text);
                self::assertStringContainsString('_fields=slug', $text);
                self::assertStringContainsString('Range: bytes=0-4095', $text);
                self::assertStringContainsString('LiteSpeed', $text);
                self::assertStringContainsString('IIS', $text);
                self::assertStringContainsString('detached', $text);
                self::assertStringContainsString('custom author base', $text);
                self::assertStringContainsString('wp-config.php.*', $text);
                self::assertStringContainsString('wp-config.php~', $text);
                self::assertStringContainsString('any probe is', $text);
                self::assertStringContainsString('Accept-Encoding: identity', $text);
                self::assertStringContainsString('64 KB', $text);
                self::assertStringContainsString('control', strtolower($text));
                self::assertStringContainsString('byte order mark', strtolower($text));
                self::assertStringContainsString('PHP notices', $text);
                self::assertStringContainsString('queue of single requests', $text);
                self::assertStringContainsString('last seen exposed on', strtolower($text));
                self::assertStringContainsString('no extension', strtolower($text));
                self::assertStringContainsString('target path still contains the requested path', $text);
                self::assertStringContainsString('401, 403, 404, 406, 410', $text);
                self::assertStringContainsString('leading html comments and printed html notice markup', strtolower($text));
                self::assertStringContainsString('are log content, not skipped noise', $text);
                self::assertStringContainsString('control was answered 2xx and its body matches the same signature', strtolower($text));
                self::assertStringContainsString('ordered by how long ago they were last attempted (answered or not), then the rest ordered by how long ago they were last answered', $text);
                self::assertStringContainsString('last answer date, last exposure date and last attempt date', $text);
                self::assertStringContainsString('cut list or object', $text);
                self::assertStringContainsString('last seen date of a suffix last seen exposed and not reached', $text);
                self::assertStringContainsString('when an unverified probe was last answered as exposed', $text);
                self::assertStringContainsString('disable author archive pages', $text);
                self::assertStringContainsString('object of users', $text);
                self::assertStringContainsString('/es/', $text);
                self::assertStringContainsString('Accepted limits', $text);
                self::assertStringContainsString('fixed JSON 200 to everything reads as not exposed', $text);
                self::assertStringContainsString('log whose first 4 KB is one undated line is not recognized', $text);
                self::assertStringContainsString('No single answer aborts a run', $text);
            }
        }

        public function testGlobalRollbackLeavesTheSnapshotUntouchedBecauseThereIsNoEnabledState(): void
        {
            $snapshot = $this->snapshot();
            $this->store[ExposedFileReport::SNAPSHOT_OPTION_NAME] = $snapshot;
            $before = $this->store;

            $policy = new OnboardingPolicy(
                fileEditor: static fn (): ?\BastionSecurityWP\Security\FileEditorPolicy => null,
                loginProtection: static fn (): ?\BastionSecurityWP\Security\LoginProtectionPolicy => null,
                xmlrpcPingback: static fn (): ?\BastionSecurityWP\Security\XmlRpcPingbackPolicy => null,
                securityHeaders: static fn (): ?\BastionSecurityWP\Security\SecurityHeadersPolicy => null,
                restRouteControls: static fn (): ?\BastionSecurityWP\Security\RestRouteControlsPolicy => null,
                administratorAccountAlerts: static fn (): ?\BastionSecurityWP\Security\AdministratorAccountAlertPolicy => null,
                criticalSettingsAlerts: static fn (): ?\BastionSecurityWP\Security\CriticalSettingsAlertPolicy => null,
                pluginActivityAlerts: static fn (): ?\BastionSecurityWP\Security\PluginActivityAlertPolicy => null,
                fileIntegrityAlerts: static fn (): ?\BastionSecurityWP\Security\FileIntegrityAlertPolicy => null,
                webhookChannels: static fn (): ?\BastionSecurityWP\Security\WebhookChannelsPolicy => null,
                knownVulnerabilityAlerts: static fn (): ?\BastionSecurityWP\Security\KnownVulnerabilityAlertPolicy => null,
                cronClear: static fn (string $hook): mixed => false,
            );
            $result = $policy->rollbackAll();

            self::assertIsArray($result);
            self::assertSame($before, $this->store, 'The global rollback keeps the exposed-files snapshot because this tool has no enabled state.');
            self::assertArrayNotHasKey(ExposedFileReport::SNAPSHOT_OPTION_NAME, $result['results']);
        }

        /**
         * @param array<string, mixed> $options
         * @return array{admin: ExposedFileAdmin, report: ExposedFileReport, control: object, redirects: list<string>, nonceActions: list<string>, terminations: int}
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
                $this->store[ExposedFileReport::SNAPSHOT_OPTION_NAME] = $stored;
            }
            $this->calls = [];
            $store = &$this->store;
            $calls = &$this->calls;
            $control = (object) [
                'http' => static fn (string $url, array $args): mixed => self::resp(404, ''),
                'now' => self::NOW,
                'writeSucceeds' => $writeSucceeds,
                'lockRead' => false,
            ];
            $redirects = [];
            $nonceActions = [];
            $terminations = 0;

            $report = new ExposedFileReport(
                httpGet: static function (string $url, array $args) use (&$calls, $control): mixed {
                    $calls[] = ['url' => $url, 'args' => $args];

                    return ($control->http)($url, $args);
                },
                homeUrl: static fn (string $path = ''): string => 'https://example.test' . $path,
                contentUrl: static fn (string $path = ''): string => 'https://example.test/wp-content/' . ltrim($path, '/'),
                restUrl: static fn (string $path = ''): string => 'https://example.test/wp-json/' . ltrim($path, '/'),
                uploadsUrl: static fn (): string => 'https://example.test/wp-content/uploads',
                clock: static fn (): int => (int) $control->now,
                readOption: static function () use (&$store): mixed {
                    return $store[ExposedFileReport::SNAPSHOT_OPTION_NAME] ?? null;
                },
                writeOption: static function (array $value) use (&$store, $control): bool {
                    if (! $control->writeSucceeds) {
                        return false;
                    }
                    $store[ExposedFileReport::SNAPSHOT_OPTION_NAME] = $value;

                    return true;
                },
                pluginVersion: static fn (): string => '0.9.4',
                sslVerify: static fn (string $url): bool => true,
                lockAcquire: static fn (string $name, string $token): bool => true,
                lockRead: static function (string $name) use ($control): mixed {
                    if (is_callable($control->lockRead)) {
                        return ($control->lockRead)($name);
                    }

                    return $control->lockRead;
                },
                lockRelease: static fn (string $name, string $token): bool => false,
            );

            $admin = new ExposedFileAdmin(
                $report,
                currentUserCan: static fn (string $capability): bool => $authorized && $capability === 'manage_options',
                verifyNonce: static function (string $nonce, string $action) use (&$nonceActions, $nonceValid): bool {
                    $nonceActions[] = $action;

                    return $nonceValid && $nonce === 'valid';
                },
                nonceField: static fn (string $action): string => '<input type="hidden" name="_wpnonce" value="nonce-for-' . esc_attr($action) . '">',
                adminUrl: static fn (string $path): string => 'https://example.test/wp-admin/' . $path,
                requestMethod: static fn (): string => $method,
                safeRedirect: static function (string $url) use (&$redirects): bool {
                    $redirects[] = $url;

                    return true;
                },
                terminate: static function () use (&$terminations): void {
                    ++$terminations;
                },
                formatDate: static fn (int $timestamp): string => 'DATE-' . (string) $timestamp,
            );

            return [
                'admin' => $admin,
                'report' => $report,
                'control' => $control,
                'redirects' => &$redirects,
                'nonceActions' => &$nonceActions,
                'terminations' => &$terminations,
            ];
        }

        /** @return array<string, mixed> */
        private function payload(string $command, array $extra = []): array
        {
            return array_merge([
                '_wpnonce' => 'valid',
                'target' => ExposedFileAdmin::TARGET,
                'command' => $command,
            ], $extra);
        }

        /**
         * @param array<string, array<string, mixed>> $overrides keyed by probe key
         * @return array<string, mixed>
         */
        private function snapshot(array $overrides = []): array
        {
            $probes = [];
            foreach (ExposedFileReport::PROBE_KEYS as $key) {
                $defaults = match ($key) {
                    ExposedFileReport::PROBE_WP_CONFIG_BACKUP => ['key' => $key, 'status' => 'not_exposed', 'http_code' => 404, 'reason' => '', 'last_exposed_at' => 0, 'suffixes' => [], 'unchecked_suffixes' => [], 'unchecked_reasons' => []],
                    ExposedFileReport::PROBE_REST_USER_LISTING => ['key' => $key, 'status' => 'not_exposed', 'http_code' => 404, 'reason' => '', 'last_exposed_at' => 0, 'user_count' => 0, 'user_count_partial' => false],
                    default => ['key' => $key, 'status' => 'not_exposed', 'http_code' => 404, 'reason' => '', 'last_exposed_at' => 0],
                };
                $probes[] = array_merge($defaults, $overrides[$key] ?? []);
            }
            $requests = [];
            foreach (ExposedFileReport::REQUEST_KEYS as $requestKey) {
                $requests[] = ['key' => $requestKey, 'unanswered' => false, 'last_answered_at' => self::NOW, 'last_exposed_at' => 0, 'last_attempt_at' => self::NOW];
            }

            return [
                'schema' => 4,
                'checked_at' => self::NOW,
                'requests' => $requests,
                'probes' => $probes,
            ];
        }

        /** @return array<string, mixed> */
        private static function resp(int $code, string $body = '', array $headers = []): array
        {
            return ['response' => ['code' => $code], 'headers' => $headers, 'body' => $body];
        }

        private static function wpError(string $message): object
        {
            return new class ($message) {
                public function __construct(private string $message)
                {
                }

                public function get_error_message(): string
                {
                    return $this->message;
                }
            };
        }
    }
}
