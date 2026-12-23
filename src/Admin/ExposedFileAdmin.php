<?php

declare(strict_types=1);

namespace BastionSecurityWP\Admin;

use BastionSecurityWP\Security\ExposedFileReport;
use Closure;
use Throwable;

/**
 * Admin panel section of the exposed sensitive file check on the Overview tab.
 *
 * Rendering is read-only: it reads the report's stored snapshot, never probes
 * the site and never writes or deletes an option. The one command (`check`) is
 * capability gated and verified against its own operation-bound nonce before
 * the run starts, then follows the admin-post and redirect shape of the other
 * mutating panels.
 *
 * The copy states every limit: the check runs from the server itself with
 * loopback requests, a CDN or firewall may answer visitors differently,
 * not_exposed covers only the listed paths, file probes read only the first
 * 4 KB and author enumeration up to 64 KB, one canonical redirect by scheme,
 * www or trailing slash is followed once, a run stops after 20 seconds,
 * response bodies, header values and secrets are never stored, logged or
 * displayed, and unverified is never presented as safe.
 */
final class ExposedFileAdmin
{
    public const POST_ACTION = 'bastion_security_wp_exposed_files';
    public const TARGET = 'exposed_files';
    public const CAPABILITY = 'manage_options';
    public const NOTICE_QUERY = 'bastion_exposed_files_notice';

    /** @var list<string> */
    private const COMMANDS = ['check'];

    private Closure $check;
    private Closure $currentUserCan;
    private Closure $verifyNonce;
    private Closure $nonceField;
    private Closure $adminUrl;
    private Closure $requestMethod;
    private Closure $safeRedirect;
    private Closure $terminate;
    private Closure $formatDate;

    public function __construct(
        private readonly ExposedFileReport $report,
        ?callable $check = null,
        ?callable $currentUserCan = null,
        ?callable $verifyNonce = null,
        ?callable $nonceField = null,
        ?callable $adminUrl = null,
        ?callable $requestMethod = null,
        ?callable $safeRedirect = null,
        ?callable $terminate = null,
        ?callable $formatDate = null,
    ) {
        $this->check = Closure::fromCallable($check ?? fn (): string => $this->report->run());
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
        $this->formatDate = Closure::fromCallable($formatDate ?? static fn (int $timestamp): string => (string) \wp_date('Y-m-d H:i', $timestamp));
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

        try {
            $status = ($this->check)();
        } catch (Throwable) {
            $this->redirect('check_failed');

            return;
        }

        $this->redirect(match ($status) {
            ExposedFileReport::RUN_CHECKED => 'checked',
            ExposedFileReport::RUN_PARTIAL => 'partial',
            ExposedFileReport::RUN_UNAVAILABLE => 'unavailable',
            ExposedFileReport::RUN_BUSY => 'busy',
            ExposedFileReport::RUN_NOT_RECORDED => 'check_failed',
            default => 'check_failed',
        });
    }

    public function handleRequest(): void
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- handle() verifies capability, target, command, and the operation-bound nonce before the run.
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

        $snapshot = $this->report->lastSnapshot();

        echo '<section id="bastion-exposed-files" class="bastion-tools bastion-exposed-files">';
        echo '<div class="bastion-card bastion-card--tool">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-media-document"></span></span><h2>' . \esc_html__('Exposed sensitive files', 'cerrojo-security-toolkit') . '</h2></div>';
        $this->renderNotice($notice);
        echo '<p class="bastion-card-subtitle">' . \esc_html__('Cerrojo requests a closed set of sensitive paths on this site from the server itself and reports whether each one answers with an exposure signature. A not exposed result covers only the listed paths, and unverified is never presented as safe.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';
        $this->renderSummary($snapshot);
        $this->renderForm();
        $this->renderLimits();
        echo '</section>';
    }

    /** @param array<string, mixed>|null $snapshot */
    private function renderSummary(?array $snapshot): void
    {
        echo '<div class="bastion-card bastion-card--state">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-chart-bar"></span></span><h3>' . \esc_html__('Last check summary', 'cerrojo-security-toolkit') . '</h3></div>';

        if ($snapshot === null) {
            echo '<div class="bastion-empty"><span class="dashicons dashicons-clock" aria-hidden="true"></span><p>' . \esc_html__('No exposed-files check recorded yet, which is not proof the site is safe.', 'cerrojo-security-toolkit') . '</p></div>';
            echo '</div>';

            return;
        }

        echo '<p class="bastion-card-subtitle">' . \esc_html(\sprintf(
            \__('Last check: %s.', 'cerrojo-security-toolkit'),
            (string) ($this->formatDate)((int) $snapshot['checked_at']),
        )) . '</p>';

        $counts = [
            ExposedFileReport::STATUS_EXPOSED => 0,
            ExposedFileReport::STATUS_NOT_EXPOSED => 0,
            ExposedFileReport::STATUS_UNVERIFIED => 0,
        ];
        foreach ($snapshot['probes'] as $probe) {
            $status = $probe['status'] ?? '';
            if (is_string($status) && isset($counts[$status])) {
                ++$counts[$status];
            }
        }

        echo '<div class="bastion-stats">';
        $this->renderStatTile(\esc_html__('Exposed', 'cerrojo-security-toolkit'), $counts[ExposedFileReport::STATUS_EXPOSED], 'critical');
        $this->renderStatTile(\esc_html__('Not exposed', 'cerrojo-security-toolkit'), $counts[ExposedFileReport::STATUS_NOT_EXPOSED], 'info');
        $this->renderStatTile(\esc_html__('Unverified', 'cerrojo-security-toolkit'), $counts[ExposedFileReport::STATUS_UNVERIFIED], 'warn');
        echo '</div>';

        echo '<div class="bastion-table-wrap"><table class="bastion-table bastion-exposed-files-table">';
        echo '<thead><tr><th>' . \esc_html__('Probe', 'cerrojo-security-toolkit') . '</th><th>' . \esc_html__('Status', 'cerrojo-security-toolkit') . '</th><th>' . \esc_html__('HTTP code', 'cerrojo-security-toolkit') . '</th><th>' . \esc_html__('Details', 'cerrojo-security-toolkit') . '</th></tr></thead><tbody>';
        foreach ($snapshot['probes'] as $probe) {
            $status = (string) $probe['status'];
            $key = (string) $probe['key'];
            echo '<tr><td>' . \esc_html($this->probeLabel($key)) . '</td>'
                . '<td><span class="bastion-pill bastion-pill--code bastion-pill--' . \esc_attr($this->statusTone($status)) . '">' . \esc_html($this->statusLabel($status)) . '</span></td>'
                . '<td class="bastion-mono">' . \esc_html((string) $probe['http_code']) . '</td>'
                . '<td>' . \esc_html($this->probeDetails($probe, $snapshot)) . '</td></tr>';
        }
        echo '</tbody></table></div>';

        foreach ($snapshot['probes'] as $probe) {
            if (($probe['status'] ?? '') === ExposedFileReport::STATUS_EXPOSED) {
                $this->renderRemediation((string) $probe['key']);
            }
        }
        echo '</div>';
    }

    /** @param array<string, mixed> $probe
     *  @param array<string, mixed>|null $snapshot */
    private function probeDetails(array $probe, ?array $snapshot = null): string
    {
        $key = (string) ($probe['key'] ?? '');
        $status = (string) ($probe['status'] ?? '');
        $parts = [];
        if ($key === ExposedFileReport::PROBE_WP_CONFIG_BACKUP && $status === ExposedFileReport::STATUS_EXPOSED) {
            $suffixes = is_array($probe['suffixes'] ?? null) ? array_values(array_map('strval', $probe['suffixes'])) : [];
            $parts[] = (string) \sprintf(\__('Exposed suffixes: %s.', 'cerrojo-security-toolkit'), implode(', ', $suffixes));
        }
        if ($key === ExposedFileReport::PROBE_WP_CONFIG_BACKUP) {
            $unchecked = is_array($probe['unchecked_suffixes'] ?? null) ? array_values(array_map('strval', $probe['unchecked_suffixes'])) : [];
            if ($unchecked !== []) {
                $reasons = is_array($probe['unchecked_reasons'] ?? null) ? $probe['unchecked_reasons'] : [];
                $items = [];
                foreach ($unchecked as $suffix) {
                    $reason = is_string($reasons[$suffix] ?? null) ? $reasons[$suffix] : '';
                    $items[] = $reason === '' ? $suffix : $suffix . ' (' . $this->reasonLabel($reason) . ')';
                }
                $parts[] = (string) \sprintf(\__('Could not check: %s.', 'cerrojo-security-toolkit'), implode(', ', $items));
                if ($status === ExposedFileReport::STATUS_EXPOSED && $snapshot !== null && is_array($snapshot['requests'] ?? null)) {
                    $dates = [];
                    foreach ($snapshot['requests'] as $state) {
                        $requestKey = is_array($state) && is_string($state['key'] ?? null) ? $state['key'] : '';
                        if (! str_starts_with($requestKey, 'wp_config_backup:')) {
                            continue;
                        }
                        $suffix = substr($requestKey, strlen('wp_config_backup:'));
                        $lastExposedAt = is_array($state) ? (int) ($state['last_exposed_at'] ?? 0) : 0;
                        if ($lastExposedAt > 0 && in_array($suffix, $unchecked, true)) {
                            $dates[$suffix] = $lastExposedAt;
                        }
                    }
                    foreach ($unchecked as $suffix) {
                        if (! isset($dates[$suffix])) {
                            continue;
                        }
                        $parts[] = (string) \sprintf(
                            \__('Suffix %1$s was last seen exposed on %2$s; not current.', 'cerrojo-security-toolkit'),
                            $suffix,
                            (string) ($this->formatDate)($dates[$suffix]),
                        );
                    }
                }
            }
        }
        if ($status === ExposedFileReport::STATUS_EXPOSED && $key === ExposedFileReport::PROBE_REST_USER_LISTING) {
            if (($probe['user_count_partial'] ?? false) === true) {
                $parts[] = (string) \sprintf(\__('Users listed: at least %d.', 'cerrojo-security-toolkit'), (int) ($probe['user_count'] ?? 0));
            } else {
                $parts[] = (string) \sprintf(\__('Users listed: %d.', 'cerrojo-security-toolkit'), (int) ($probe['user_count'] ?? 0));
            }
        }
        if ($status === ExposedFileReport::STATUS_UNVERIFIED) {
            $reason = (string) ($probe['reason'] ?? '');
            $parts[] = (string) \sprintf(\__('Reason: %s.', 'cerrojo-security-toolkit'), $this->reasonLabel($reason)) . ' ' . $this->reasonSentence($reason);
            $lastExposedAt = (int) ($probe['last_exposed_at'] ?? 0);
            if ($lastExposedAt > 0) {
                $parts[] = (string) \sprintf(
                    \__('This probe was last seen exposed on %s; not current.', 'cerrojo-security-toolkit'),
                    (string) ($this->formatDate)($lastExposedAt),
                );
            }
        }

        return implode(' ', $parts);
    }

    private function renderRemediation(string $key): void
    {
        echo '<p class="bastion-exposed-files-remediation"><strong>' . \esc_html($this->probeLabel($key)) . ':</strong> ';
        if ($key === ExposedFileReport::PROBE_REST_USER_LISTING) {
            $url = ($this->adminUrl)('admin.php?page=' . FileEditorAdmin::PAGE_SLUG . '&tab=rest-api#bastion-rest-route-controls');
            $link = '<a href="' . \esc_url($url) . '">' . \esc_html__('REST API tab', 'cerrojo-security-toolkit') . '</a>';
            echo \sprintf(
                \esc_html__('Restrict /wp/v2/users with Cerrojo REST Route Controls on the %s.', 'cerrojo-security-toolkit'),
                $link,
            );
            echo '</p>';

            return;
        }

        echo \esc_html($this->remediationText($key));
        echo '</p>';
    }

    private function remediationText(string $key): string
    {
        return match ($key) {
            ExposedFileReport::PROBE_DEBUG_LOG => \__('Delete or move debug.log out of the web root, deny it in your Apache or nginx server configuration, and disable WP_DEBUG_LOG or point it outside the web root.', 'cerrojo-security-toolkit'),
            ExposedFileReport::PROBE_ENV_FILE => \__('Delete or move the .env file out of the web root and deny access to .env files in your Apache or nginx server configuration.', 'cerrojo-security-toolkit'),
            ExposedFileReport::PROBE_WP_CONFIG_BACKUP => \__('Delete or move these wp-config.php backups out of the web root and deny wp-config.php.* and wp-config.php~ backups in your Apache or nginx server configuration; leave the live wp-config.php in place.', 'cerrojo-security-toolkit'),
            ExposedFileReport::PROBE_GIT_REPOSITORY => \__('Delete or move the .git directory out of the web root and deny access to .git paths in your Apache or nginx server configuration.', 'cerrojo-security-toolkit'),
            ExposedFileReport::PROBE_UPLOADS_LISTING => \__('Disable directory indexes (Options -Indexes in Apache and autoindex off in nginx) for the uploads directory.', 'cerrojo-security-toolkit'),
            ExposedFileReport::PROBE_AUTHOR_ENUMERATION => \__('Block ?author= redirects for front-end requests only in your Apache or nginx server configuration and disable author archive pages you do not need, so wp-admin filters keep working.', 'cerrojo-security-toolkit'),
            default => \__('Review this exposed path and remove or deny it in your Apache or nginx server configuration.', 'cerrojo-security-toolkit'),
        };
    }

    private function probeLabel(string $key): string
    {
        return match ($key) {
            ExposedFileReport::PROBE_DEBUG_LOG => \__('Debug log', 'cerrojo-security-toolkit'),
            ExposedFileReport::PROBE_ENV_FILE => \__('.env file', 'cerrojo-security-toolkit'),
            ExposedFileReport::PROBE_WP_CONFIG_BACKUP => \__('wp-config.php backups', 'cerrojo-security-toolkit'),
            ExposedFileReport::PROBE_GIT_REPOSITORY => \__('.git repository', 'cerrojo-security-toolkit'),
            ExposedFileReport::PROBE_UPLOADS_LISTING => \__('Uploads directory listing', 'cerrojo-security-toolkit'),
            ExposedFileReport::PROBE_REST_USER_LISTING => \__('REST users endpoint', 'cerrojo-security-toolkit'),
            ExposedFileReport::PROBE_AUTHOR_ENUMERATION => \__('Author enumeration', 'cerrojo-security-toolkit'),
            default => \__('Unknown probe', 'cerrojo-security-toolkit'),
        };
    }

    private function statusLabel(string $status): string
    {
        return match ($status) {
            ExposedFileReport::STATUS_EXPOSED => \__('Exposed', 'cerrojo-security-toolkit'),
            ExposedFileReport::STATUS_NOT_EXPOSED => \__('Not exposed', 'cerrojo-security-toolkit'),
            ExposedFileReport::STATUS_UNVERIFIED => \__('Unverified', 'cerrojo-security-toolkit'),
            default => \__('Unknown', 'cerrojo-security-toolkit'),
        };
    }

    private function statusTone(string $status): string
    {
        return match ($status) {
            ExposedFileReport::STATUS_EXPOSED => 'critical',
            ExposedFileReport::STATUS_NOT_EXPOSED => 'info',
            ExposedFileReport::STATUS_UNVERIFIED => 'warn',
            default => 'neutral',
        };
    }

    private function reasonLabel(string $reason): string
    {
        return match ($reason) {
            ExposedFileReport::REASON_TRANSPORT => \__('Transport error', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_TIMEOUT => \__('Timeout', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_BLOCKED => \__('Loopback blocked', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_BUDGET => \__('Run budget exhausted', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_REDIRECT => \__('Redirect not followed', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_HTTP_STATUS => \__('HTTP status error', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_INCOMPLETE => \__('Incomplete answer', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_COMMENTS => \__('Only comments in the answer', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_FRONT_PAGE => \__('An intermediate page answered for the site', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_NOT_JSON => \__('Not a JSON answer', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_EMPTY_PARTIAL => \__('Empty partial answer', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_ERROR => \__('Unexpected answer error', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_CONTROL_SIGNATURE => \__('The control page matched the signature', 'cerrojo-security-toolkit'),
            default => \__('Unknown reason', 'cerrojo-security-toolkit'),
        };
    }

    private function reasonSentence(string $reason): string
    {
        return match ($reason) {
            ExposedFileReport::REASON_TRANSPORT => \__('Cerrojo could not reach this site from the server; check that loopback HTTP requests work and try again.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_TIMEOUT => \__('The loopback request timed out; check server response time and hosting or firewall timeouts, then try again.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_BLOCKED => \__('The loopback request was blocked; allow this server to reach its own URL and try again.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_BUDGET => \__('The run budget ran out before this probe was reached; run the check again to retry what was not checked.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_REDIRECT => \__('The request redirected to a page Cerrojo cannot verify; review the redirect in the server or site configuration and run the check again.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_HTTP_STATUS => \__('The server answered with an unexpected HTTP status; check the server, firewall or maintenance configuration and run the check again.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_INCOMPLETE => \__('The answer was incomplete or could not be read; check the endpoint or server response size and run the check again.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_COMMENTS => \__('The .env path returned only comments in the first 4 KB; inspect the file directly or deny access to .env and run the check again.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_FRONT_PAGE => \__('Check the CDN, firewall or maintenance page and run the check again.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_NOT_JSON => \__('The users endpoint answered with something that is not JSON; check REST API blocking, plugin output or the front proxy and run the check again.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_EMPTY_PARTIAL => \__('A partial response with an empty body came back; check the server or proxy range handling and run the check again.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_ERROR => \__('Reading this answer failed unexpectedly; check the server response and run the check again.', 'cerrojo-security-toolkit'),
            ExposedFileReport::REASON_CONTROL_SIGNATURE => \__('The missing-path control matched the same signature, so the signature proves nothing on this site; check the control page or server configuration.', 'cerrojo-security-toolkit'),
            default => \__('The probe could not be verified; review the server configuration and run the check again.', 'cerrojo-security-toolkit'),
        };
    }

    private function renderStatTile(string $label, int $value, string $tone): void
    {
        echo '<div class="bastion-stat bastion-stat--' . \esc_attr($tone) . ($value === 0 ? ' bastion-stat--zero' : '') . '"><span>' . \esc_html($label) . '</span><strong>' . \esc_html((string) $value) . '</strong></div>';
    }

    private function renderForm(): void
    {
        echo '<div class="bastion-card bastion-form-card">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-admin-generic"></span></span><h3>' . \esc_html__('Commands', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<form class="bastion-form-row" method="post" action="' . \esc_url(($this->adminUrl)('admin-post.php')) . '">';
        echo '<input type="hidden" name="action" value="' . \esc_attr(self::POST_ACTION) . '">';
        echo '<input type="hidden" name="target" value="' . \esc_attr(self::TARGET) . '">';
        echo '<input type="hidden" name="command" value="' . \esc_attr('check') . '">';
        echo ($this->nonceField)(self::nonceAction('check'));
        \submit_button(\esc_html__('Check exposed files', 'cerrojo-security-toolkit'), 'secondary');
        echo '</form>';
        echo '<p class="description">' . \esc_html__('Requests the listed paths on this site from the server itself and stores one snapshot. Nothing is installed, changed or deleted; viewing this page makes no probe.', 'cerrojo-security-toolkit') . '</p>';
        echo '</div>';
    }

    private function renderLimits(): void
    {
        echo '<div class="bastion-card bastion-card--limits">';
        echo '<div class="bastion-card-header"><span class="bastion-icon-chip" aria-hidden="true"><span class="dashicons dashicons-info-outline"></span></span><h3>' . \esc_html__('What this check covers and what it does not', 'cerrojo-security-toolkit') . '</h3></div>';
        echo '<ul class="bastion-exposed-files-limits">';
        echo '<li>' . \esc_html__('The check runs from the server itself with loopback GET requests to the site\'s own URLs, so a CDN or firewall may answer outside visitors differently.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A not exposed result covers only the listed paths and signatures; it is not proof the site is secure, and unverified is never presented as safe.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Answers 401, 403, 404, 406, 410 and a 2xx whose content is not the resource are not exposed; 408, 429, every 5xx and other unexpected codes are unverified; a 206 with an empty body is unverified.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Each request has a 5-second timeout, sends no cookies, uses the generic Cerrojo-Security-Toolkit user agent, does not follow redirects automatically, and file probes send Range: bytes=0-4095 and Accept-Encoding: identity and read only the first 4 KB; author enumeration may read up to 64 KB.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Content decides what a body is: after skipping a byte order mark, whitespace, leading HTML comments and printed HTML notice markup, only a doctype or html, head or body tag is an HTML document; raw lines starting with PHP are log content, not skipped noise, so a log, .env or wp-config source served as text/html is still exposed.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Each run first requests one random missing path with no extension, counted in the run budget and never stored.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('One redirect is followed only when it changes nothing but scheme, www or a trailing slash; a canonical redirect to the same resource by scheme, www or trailing slash is followed and never taken for missing.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A probe redirected exactly like the control, and an author probe redirected to the home page or a language home such as /es/ or like the control for ids 1 to 3, is not exposed; a failed control leaves redirects unverified, and a real exposure always wins over control reasoning.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Redirect targets are compared by status class after resolving the location and ignoring only a requested path echoed in a query parameter such as redirect_to; a redirect whose target path still contains the requested path never matches the control and leaves the probe unverified.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('When the control is answered 200 with a page and the REST probe also gets an HTML page, every probe answered with such a page is unverified because an intermediate page answered for the site; an ordinary soft-404 site stays not exposed.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('When the control was answered 2xx and its body matches the same signature as a probe, that signature proves nothing and the probe is unverified.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('No single answer aborts a run: an unexpected error while reading one request leaves only that probe unverified with its own reason and the other requests are still checked and recorded.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('The run is a queue of single requests: requests left without a definite answer by the previous run go first, ordered by how long ago they were last attempted (answered or not), then the rest ordered by how long ago they were last answered; a probe not reached in this run is unverified for the budget and shows last seen exposed on its last answered date when it was last answered as exposed, marked not current, never as good.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A run stops issuing requests after a total of 20 seconds; probes not reached within that budget are unverified with reason budget and never reported as not exposed.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Response bodies, header values and secrets are never stored, logged or displayed; the snapshot keeps only the check time, each probe key, status, HTTP code, last seen exposed date, exposed suffixes or user count with at least marker, unchecked suffixes with their reasons, bounded unverified reason, and each request key with its unanswered flag, last answer date, last exposure date and last attempt date.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Log patterns accept a byte order mark, undated PHP errors, PHP Recoverable fatal error, PHP Core Warning and stack-trace starts; .env variants include export, case, spacing, indentation and BOM; comments-only plain text is unverified; a detached .git/HEAD hash is recognized; directory listings must show Index of / or the IIS host path in the title or heading (Apache, nginx, LiteSpeed and IIS are recognized).', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('The REST users probe requests _fields=slug and up to 100 users per page through WordPress URL functions, recognizes JSON after a byte order mark or printed PHP notices, recognizes an array or an object of users, reports at least 100 for a full page and at least N for a cut list or object, and marks any other non-JSON 2xx as unverified.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Author enumeration tries ids 1 to 3, accepts a redirect revealing an author slug or a 2xx archive with the author body class, author feed or canonical link within 64 KB, and follows a custom author base; a page cut before its body tag without either link is unverified.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Prose and HTML pages that merely mention a signature are not exposure.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('A wp-config.php backup starting with <?php is source code and exposed even without DB_ tags in the first 4 KB; its row shows the real HTTP code, the reason of each unchecked suffix and the last seen date of a suffix last seen exposed and not reached; a partial result lists exposed and unchecked suffixes and makes the run partial.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Remediation never breaks the site: it names wp-config.php.* and wp-config.php~ instead of *.txt, and limits author blocking to the front end so wp-admin filters keep working.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Accepted limits: a firewall that answers a fixed JSON 200 to everything reads as not exposed, and a log whose first 4 KB is one undated line is not recognized.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('The check runs only on the explicit Check exposed files action; viewing any page or the Site Health test makes no probe.', 'cerrojo-security-toolkit') . '</li>';
        echo '<li>' . \esc_html__('Results are one snapshot in a single non-autoloaded option and a short-lived lock option prevents overlapping runs; both are removed on uninstall. On multisite the check and snapshot stay in the current site. Nothing on the site is changed.', 'cerrojo-security-toolkit') . '</li>';
        echo '</ul>';
        echo '</div>';
    }

    private function renderNotice(string $notice): void
    {
        $message = match ($notice) {
            'checked' => \__('The check completed and its outcome is recorded below.', 'cerrojo-security-toolkit'),
            'partial' => \__('The check ran but some probes could not be verified and are reported as unverified, never as not exposed.', 'cerrojo-security-toolkit'),
            'unavailable' => \__('The check could not verify any probe. Nothing is reported as not exposed.', 'cerrojo-security-toolkit'),
            'check_failed' => \__('The check did not complete and nothing was recorded. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_request' => \__('The request was malformed or did not use POST. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_nonce' => \__('The request could not be verified. No change was made.', 'cerrojo-security-toolkit'),
            'invalid_command' => \__('The requested exposed-files command is not supported. No change was made.', 'cerrojo-security-toolkit'),
            'forbidden' => \__('You are not allowed to perform this action. No change was made.', 'cerrojo-security-toolkit'),
            'busy' => \__('Another exposed-files check is already running, so this request made no change. Try again later.', 'cerrojo-security-toolkit'),
            default => null,
        };

        if ($message === null) {
            return;
        }

        $severity = match ($notice) {
            'checked' => 'success',
            'partial', 'unavailable', 'busy' => 'warning',
            default => 'error',
        };
        echo '<div class="notice notice-' . \esc_attr($severity) . ' bastion-notice"><p>' . \esc_html($message) . '</p></div>';
    }

    private function redirect(string $notice): void
    {
        $url = ($this->adminUrl)('admin.php?page=' . FileEditorAdmin::PAGE_SLUG . '&tab=overview&' . self::NOTICE_QUERY . '=' . rawurlencode($notice) . '#bastion-exposed-files');
        ($this->safeRedirect)($url);
        ($this->terminate)();
    }
}
