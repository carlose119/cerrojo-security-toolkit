# Cerrojo Security Toolkit

Cerrojo Security Toolkit provides focused WordPress security posture diagnostics and twelve security tools: six under **Hardening**, plus dedicated **File integrity** (the file change tripwire and WordPress core checksum verification), **Security headers**, **REST API**, **Outdated software report**, and **Known vulnerability check** tools. It reports evidence, not a guarantee of invulnerability.

Available on [WordPress.org](https://wordpress.org/plugins/cerrojo-security-toolkit/).

Source repository: [carlose119/cerrojo-security-toolkit](https://github.com/carlose119/cerrojo-security-toolkit).

## Quick navigation

Open the **Cerrojo Security Toolkit** top-level admin menu as an administrator with `manage_options`, then choose the tab for the job:

| Tab | Purpose |
|---|---|
| **Overview** | The Quick setup card, summary counts, the fourteen Cerrojo diagnostics, the outdated software report, the known vulnerability check, and a link to native WordPress Site Health. |
| **Hardening** | Six reversible tools: the WordPress file-editor lock, Login Protection, XML-RPC Pingback Protection, plugin activity email alerts, Administrator Account Alerts, and URL Change Alerts; plus the opt-in webhook channel settings that deliver those alert events. |
| **Security headers** | Baseline and optional policy state, selected batch actions, individual controls, Apache and nginx server snippets, a Verify command with its last recorded result, coverage guidance, and rollback. |
| **REST API** | Active registered route-template catalog, method checkboxes, selected/stale state, impact guidance, and clear-all rollback. |
| **File integrity** | The file change tripwire on the selected surfaces, with its baseline, delta report, suspicious-code signals, alert recipients, acknowledgement controls, and last-cycle outcome; plus WordPress core checksum verification against the official WordPress.org manifest. |

Only the active tab is rendered. Unknown or malformed tab values fall back to **Overview**.

## Safe activation path

1. Review the fourteen diagnostics on **Overview**.
2. Open **Security headers**, select the conservative baseline, and choose **Enable selected**.
3. Verify final response headers and site behavior in browser developer tools and, when applicable, at the CDN edge.
4. Select only the optional groups you intend to enable. One aggregate acknowledgement covers the selected high-impact groups; it is not required for the baseline or `legacy_cross_domain` alone.
5. Treat HSTS as the final step. If `hsts_trial` is selected, Cerrojo confirms that the current request, WordPress Address, and Site Address all use HTTPS before writing any part of that enable-selected batch.

## Current scope

The plugin adds fourteen deterministic direct tests to WordPress Site Health, in stable order:

1. HTTPS and admin transport posture.
2. File editor posture.
3. Login Protection setting and limitations.
4. XML-RPC Pingback Protection setting and limitations.
5. REST Route Controls configuration and limitations.
6. Plugin activity email alert configuration.
7. Administrator Account Alerts configuration.
8. Security header preset preference.
9. File modification and update posture.
10. Runtime compatibility notice.
11. Read-only pending plugin-update compatibility.
12. Read-only REST surface inventory.
13. Read-only debug-display configuration.
14. Known vulnerability check snapshot and age (read-only, no network request).

The assessments remain request-local and fail open per check. WordPress has no unscored Site Health status, so unavailable or unsupported assessments use its supported `recommended` status rather than reporting a successful security observation. The Cerrojo dashboard presents the same results with Site Health-inspired, accessible `details`/`summary` markup and links to native WordPress Site Health for the full suite.

## Quick setup and global rollback

The Quick setup card on the Overview tab shows diagnostics first, and its copy starts **Diagnostics come first**: review the Cerrojo diagnostics before changing anything and turn on only a control you understand. The suggested safe configuration turns on only four reversible controls — the WordPress file editor lock, Login Protection, XML-RPC Pingback Protection and the HTTP security header baseline; already-enabled controls are left unchanged, and nothing outside the suggested set is touched. The alert tools, webhook channels, REST route blocking and the file change tripwire are intentionally left to the administrator, because they need recipients, endpoints or rules only the administrator can decide; the opt-in known-vulnerability daily check is left there too, because it needs recipients and an explicit opt-in.

The global rollback on the same card requires an explicit acknowledgement checkbox and disables every Cerrojo control on this site: the four suggested controls above, every optional header group, REST route blocks, the five alert tools it manages (including the file change tripwire and the opt-in known-vulnerability daily check, whose scheduled event it clears) and webhook channels. Because rollback disables controls by updating their existing preferences, recipients, watched surfaces, baselines, stored results and metrics are kept, and no option is deleted. It never touches WordPress core, other files or other plugins.

Both actions require the `manage_options` capability, a POST request and an operation-bound nonce tied to the exact command and target; nothing changes on render or on a refused request. The apply action enables only the suggested controls that are still disabled and reports per-outcome counts as applied/unchanged/failed; the rollback reports changed/unchanged/failed. A failed control keeps its prior state. Quick setup and WP-CLI are surfaces, not new tools, and they add no stored option: the plugin still has twelve security tools and twenty-seven options (the core verification lock option is cleaned by the uninstall routine).

## Debug-display configuration boundaries

This read-only diagnostic evaluates `WP_DEBUG` and `WP_DEBUG_DISPLAY` using PHP truthiness (the string `'false'` is truthy; `'0'` is false). WordPress normally defines `WP_DEBUG` before plugins load; the diagnostic honors that value. Only when undefined, it models WordPress's default: enabled when `wp_get_development_mode()` returns a nonempty mode (`core`, `plugin`, `theme`, or `all`) or the environment is `development`, disabled otherwise. On older WordPress versions without that function, only the environment default applies. Undefined `WP_DEBUG_DISPLAY` defaults to true. If a required default cannot be observed, the result is **Not assessed**.

Debug off or explicitly suppressed display is **Good** configuration posture; debug with enabled display is **Recommended**. With debug enabled, a null `WP_DEBUG_DISPLAY` leaves PHP `display_errors` in control and is **Not assessed**, never certified suppressed. Cerrojo intentionally does not inspect PHP configuration, logging, or actual error output. Observation failures also remain **Not assessed**. These results are not runtime proof: later changes and request-specific suppression are outside the assessment. There are no debug controls or configuration writes; remediation belongs to the site owner or host.

## Plugin update compatibility boundaries

The diagnostic reads WordPress's existing plugin-update site transient and installed plugin metadata. It performs no network request, update check, install, update, package retrieval, plugin callback, or cache/option write, and it provides no update button or action.

Inventory is shown only to users who can update plugins. On multisite, the user must also be able to manage network plugins. Without those permissions, Cerrojo does not read or render plugin names or versions. The cache must be structurally complete, no more than 12 hours old, not implausibly future-dated, and consistent with installed versions; otherwise the result is **Not assessed**. Cache age describes freshness only and does not prove that a remote check succeeded.

Each installed plugin with a cached pending update receives exactly one conservative classification based only on the target update's declarations:

- **Declared requirements met:** valid WordPress and PHP minimums are present and met, and the publisher's tested-through WordPress version covers the current version. This does not guarantee compatibility or absence of conflicts.
- **Blocked by declared requirements:** the current WordPress or PHP version is below a valid declared minimum. Every failed minimum is named.
- **Compatibility unknown:** required metadata is missing or malformed, or the current WordPress version is newer than the publisher-tested-through value. Tested-through is not treated as a maximum.

Installed plugin headers are not used as fallback target requirements. Results are deterministically sorted, limited to 50 displayed updates, and report total, shown, and omitted counts. Cached entries that do not match an installed plugin are ignored without exposing their identifiers.

## Reversible tools

### WordPress file-editor lock

An administrator with `manage_options` can enable or disable a per-site plugin-owned preference through a nonce-protected POST action. When enabled, Cerrojo defines `DISALLOW_FILE_EDIT` as `true` early in each request only if the constant is not already defined. The lock works on both single-site and multisite installations; the runtime `DISALLOW_FILE_EDIT` definition applies only to requests of the site where the Cerrojo preference is enabled, so on a network each site stores its own preference and enabling it on another site changes nothing on this one.

Cerrojo writes only its own WordPress option, stored per site; it never edits `wp-config.php` or another file. If another source defines `DISALLOW_FILE_EDIT`, Cerrojo preserves that value, reports its effective result, and does not claim it can override or roll it back. Because the Cerrojo preference is stored per site, enabling it on another site changes nothing on this one. Without an external definition in `wp-config.php`, the constant Cerrojo defines disappears when the plugin is disabled or deleted. The Site Health diagnostic reports the effective state and no longer reports multisite unavailability.

### Login Protection

Login Protection is an opt-in, per-site, best-effort throttle for failed WordPress authentication. Enable it under **Cerrojo Security Toolkit > Hardening** only after acknowledging that legitimate users can be temporarily blocked, especially when they use a shared proxy address. Disabling it stops enforcement and advances an internal generation so prior temporary buckets are abandoned. **Reset temporary blocks** also advances that generation, preserves the enabled setting, and preserves aggregate failed/throttled metrics.

Within a 15-minute rolling window, the policy uses these progressive thresholds:

| Dimension | Failures | Cooldown |
|---|---:|---:|
| Normalized username or email | 5 / 8 / 12 | 60 seconds / 5 minutes / 15 minutes |
| Resolved client address | 50 / 100 / 200 | 60 seconds / 5 minutes / 15 minutes |

There are no permanent locks or sleeps. A successful, non-blocked authentication clears only that normalized identity bucket; it never clears the shared address bucket. The same generic error is returned for either dimension so the response does not identify which bucket matched.

Bucket keys are HMAC SHA-256 values derived with the WordPress authentication secret. Raw usernames, email addresses, and IP addresses are not stored in buckets or rendered in the UI. Rotating that secret naturally abandons the old transient namespace.

Coverage includes standard `wp-login.php` and every flow through `wp_authenticate()`, including ordinary XML-RPC authentication. REST Application Password authentication is explicitly not covered. Final enforcement runs after normal authentication work, so it does not avoid WordPress user lookup or password hashing and is not pre-authentication cost protection.

The direct peer is `REMOTE_ADDR`. An optional **trusted proxies** list, configured in the panel as one IPv4 address, IPv6 address, or CIDR range per line (at most 32 entries, saved in the existing Login Protection option, and counted but never displayed), decides whether forwarded headers are honored. Forwarded headers are read only when the direct peer address is inside a configured trusted range: Cerrojo looks at `CF-Connecting-IP` first, then at the right-most `X-Forwarded-For` entry that is not itself a trusted address, inspecting at most 20 `X-Forwarded-For` entries. From any other peer, forwarded headers are ignored completely and the direct peer is the address bucket, so caller-controlled forwarding data is never trusted from an unconfigured peer. When a trusted proxy yields no valid client address, address throttling is skipped for that request and only identity throttling applies, and the panel states the current mode: direct peer, trusted proxy with a resolved client address, or trusted proxy without a resolvable client address. A shared proxy address that is not listed as trusted still places many users in one address bucket. Thresholds and windows are unchanged, so confirm the deployment topology and retain independent recovery access before enabling the tool.

Enforcement uses expiring WordPress transients and read-modify-write updates. Transient eviction or concurrent requests can weaken enforcement, while aggregate metrics can undercount. Login Protection is not a WAF, DDoS defense, availability guarantee, or general security guarantee.

#### Safe smoke check

1. Keep a separate recovery path available, such as hosting control-panel or CLI access; do not test against the only administrator session.
2. Enable Login Protection and confirm its diagnostic changes to **Good**, meaning only that the setting is enabled.
3. Use a disposable non-administrator identity for any failed-login check, and stop before reaching a threshold unless you intentionally have recovery access.
4. Confirm **Reset temporary blocks** preserves metrics, then disable Login Protection to verify rollback.

### XML-RPC Pingback Protection

XML-RPC Pingback Protection is an opt-in, per-site control under **Cerrojo Security Toolkit > Hardening**. Enable it only after confirming that the site does not depend on native inbound pingbacks. No acknowledgement checkbox is required, but native pingback consumers stop working while the setting is enabled.

When enabled, Cerrojo registers surgical filters at `PHP_INT_MAX` with one accepted argument:

- `xmlrpc_methods` removes exactly `pingback.ping` and `pingback.extensions.getPingbacks`. Every other method key, callback/value, and order remains unchanged.
- `wp_headers` removes every case-insensitive `X-Pingback` key. Every other WordPress-filtered header spelling, value, and order remains unchanged.

Malformed filter inputs and unreadable or malformed option state fail open without exposing read or write exceptions. A **Good** Site Health result means only that the readable per-site setting is enabled; it is not proof of absolute enforcement. A later filter at the same priority can re-add a method or header. Theme-authored pingback links, RSD metadata, and headers emitted directly or supplied by a server, proxy, cache, or CDN are outside this filter boundary.

This tool does not disable `xmlrpc.php`, authenticated XML-RPC methods, REST, Application Passwords, trackbacks, outbound pings, theme-authored pingback links, or RSD metadata. It performs no request inspection, logging, counting, rate limiting, firewall action, or network-wide enforcement, and it does not provide WAF or DDoS protection.

On multisite, the option remains local to the current site. Cerrojo does not call `switch_to_blog`, fan out changes, provide a network setting, or claim network-wide enforcement.

#### Safe compatibility check

1. Confirm that no publishing workflow or integration requires inbound WordPress pingbacks.
2. Enable XML-RPC Pingback Protection and confirm its diagnostic changes to **Good**, meaning only that the setting is enabled.
3. Verify the site's authenticated XML-RPC, REST, and Application Password workflows that must remain available, and inspect final headers at every serving edge.
4. Disable the setting to stop Cerrojo filtering. Components other than Cerrojo may still remove the methods or header, so disabling cannot restore their changes.

### REST Route Controls

Open **Cerrojo Security Toolkit > REST API** to load the active WordPress REST registry and select route-template/method pairs with checkboxes. The catalog includes effective core, plugin, hidden, and non-index routes registered for the current request. Namespaces are collapsed by default, selected namespaces open automatically, and browser Find is the initial search path. Unsupported-only templates remain visible with no configurable methods.

Catalog loading is intentionally active and admin-only. Calling `rest_get_server()->get_routes()` can initialize the request-local REST server, fire `rest_api_init` and `rest_endpoints`, and materialize route options. It does not execute endpoint callbacks or permission callbacks. Overview, Hardening, Security headers, Site Health, passive REST inventory, and request-time policy enforcement never load this catalog.

The supported methods are `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, and `DELETE`; `OPTIONS` is intentionally omitted. When a template registers `GET`, the catalog also shows synthesized `HEAD` to reflect WordPress core fallback, but the two remain independent selections. At most 100 method/template rules can be selected.

Templates are preserved exactly as registered and matched using WordPress-equivalent anchored, case-insensitive route regex semantics. A dynamic template such as `/wp/v2/posts/(?P<id>[\d]+)` therefore blocks every matching concrete post URL for its selected method. Users cannot submit arbitrary patterns, wildcards, or namespace-prefix rules: each saved selection must belong to the current catalog or be a previously stored stale rule.

A match returns HTTP 403 with `bastion_rest_route_disabled` before permission and endpoint callbacks. WordPress may already have completed authentication, validation, and sanitization. The block applies to **all users and integrations**, including administrators, cookie-authenticated requests, and Application Password clients. There are no identity or capability exemptions.

Selected rules that disappear from the active registry are shown in a separate open stale group. Keep them selected to preserve them or uncheck them to remove them. Adding any rule requires the compatibility acknowledgement; removal-only, equal, and empty saves do not. Only checked values are submitted, and invalid, duplicate, unknown, tampered, or oversized submissions reject the whole save.

Routes remain registered and discoverable because Cerrojo does not filter `rest_endpoints` or remove route metadata. Earlier `rest_pre_dispatch` responses, `OPTIONS`, later or after-filters, direct PHP callback calls, server/proxy/CDN/cache responses, and non-REST code are outside the guarantee. This is not a global REST switch, WAF, firewall, logger, rate limiter, or DDoS control. Application Password, JSONP, XML-RPC, cron, AJAX, and endpoint registration behavior are unchanged.

The canonical option is `bastion_security_wp_rest_route_controls`, with schema version 1 and sorted `method`/`route_pattern` rules. Missing state is an assessed empty configuration. Malformed, unreadable, noncanonical, or non-compiling state is **Not assessed** and enforcement fails open. Site Health reports only the readable selected-rule count and never loads the catalog or reveals patterns.

Use the distinct **Clear all REST Route Controls** form for emergency rollback. It does not load the catalog, so it remains available when discovery fails. Keep a tested non-REST recovery path able to clear `bastion_security_wp_rest_route_controls` if authenticated REST clients are blocked. Deactivating the plugin stops enforcement but preserves the option.

### Plugin activity email alerts

Plugin activity email alerts are opt-in and configured per-site under **Cerrojo Security Toolkit > Hardening**. Select **Enable plugin activity email alerts**, enter at least one recipient separated by a comma or newline, and save. Every token must be a valid email address or Cerrojo rejects the entire write. Duplicate addresses are removed case-insensitively while the first valid spelling is preserved. Cerrojo never silently falls back to the WordPress administration email.

For recipient privacy, Cerrojo sends one plain-text email per recipient with one `wp_mail` call each; addresses are not placed together in a shared recipient field. Each message is limited to the event, plugin display name, version, basename, site name and URL, WordPress-local timestamp, and—for activation—the network-wide Yes/No value. Metadata may be unavailable, in which case the message uses a safe fallback.

The event semantics are exact:

- **Plugin installations:** observed through WordPress's completed upgrader hook only for plugin install actions. Plugin updates are excluded.
- **Activations:** every observed successful plugin activation produces an alert and records whether WordPress reported it as network-wide.
- **Install plus activation:** installing and then activating a plugin intentionally produces two separate notifications. There is no cross-event deduplication or exactly-once claim.

On multisite, configuration remains per-site. Cerrojo does not call `switch_to_blog`, query other sites, or fan out notifications. A network-wide activation produces at most one email per configured recipient from the current site context and marks the activation as network-wide.

Enabled means Cerrojo will attempt to send. It does not prove delivery: delivery depends on `wp_mail` and the site's mail transport. Cerrojo must be active when WordPress emits a supported hook. Cerrojo keeps one record for the most recent send cycle and shows it in this section: whether the mail transport accepted the message, did not accept it, or raised an error, with the recorded date and the per-outcome recipient counts for that single cycle. The record holds counts and a timestamp only — never recipients, subjects, bodies, or transport details — and every new cycle overwrites it. There is no attempt history and no attempt counter, and a record that does not validate is not displayed. There are no historical events, no event-type toggles, no queue, no retry, no delivery receipt, no audit log, no attachments, and no HTML email. Hook observability depends on the installation or activation path reaching the standard WordPress hooks, and plugin metadata may be unavailable. Mail failures and integration errors fail open without reverting the plugin lifecycle or changing configuration.

**Send test email** makes one `wp_mail` attempt to the saved recipients — one plain-text message per recipient, the shape this tool's real alerts use — and refuses with no attempt when no recipient is saved. The notice states whether the mail transport accepted the message, did not accept it, or raised an error; acceptance by the mail transport is not proof of delivery. It does not change the stored alert result.

To roll back, clear the enable checkbox and save. Disabling preserves the configured recipient list for a later re-enable and stops future Cerrojo attempts; it cannot retract email already handed to the mail transport.

### Administrator Account Alerts

Administrator Account Alerts are opt-in and configured independently per site under **Cerrojo Security Toolkit > Hardening**. Select **Enable administrator account alerts**, enter at least one recipient separated by a comma or newline, and save. Each token must be a valid address, at most 254 bytes; the list is limited to 50 recipients. Any invalid token rejects the entire write. Duplicates are removed case-insensitively while preserving the first spelling. Cerrojo never falls back to `admin_email` and never reuses the Plugin activity email alert recipients.

The exact observed events are:

- **Administrator role granted:** the `add_user_role` hook with the exact `administrator` role.
- **Administrator role removed:** the `remove_user_role` hook with the exact `administrator` role.
- **Administrator account deleted:** the post-delete `deleted_user` hook only when its supplied deleted-user snapshot contains the exact `administrator` role.

Cerrojo intentionally does not observe `set_user_role`, `user_register`, or `delete_user`. In ordinary WordPress flows, role addition and removal hooks precede `set_user_role` and cover standard role transitions; administrator creation reaches `add_user_role` before `user_register`. Registering the later hooks would duplicate alerts. This is hook-based observation, not an exactly-once guarantee.

Each message includes only the event, target user ID, a bounded and control-character-stripped target login or **Unavailable**, the `administrator` role where applicable, contextual current WordPress user ID and login or **Unavailable**, current site name and URL, and WordPress-local timestamp. It excludes target and actor email addresses, display names, IP addresses, user agents, passwords, capability lists, deletion reassignment, and arbitrary metadata. The current user is contextual and may be absent; it does not prove who caused an event.

Cerrojo makes one plain-text `wp_mail` call per recipient with empty headers, preventing recipient-address disclosure. A failed or throwing send does not stop later recipients or the account lifecycle. There is no delivery claim: Cerrojo records only the observed result of the most recent send cycle and shows it in this section, with the recorded date and the per-outcome recipient counts for that single cycle. The record describes what the mail transport answered about one cycle; it is not a statement about the next one. There is no attempt history, no attempt counter, no retry, no queue, no audit log, no rollback, no enforcement, and no account blocking.

On multisite, the option and observation remain in the current-blog context. Ordinary administrator grants through `add_user_to_blog` may reach the observed role-addition hook. `remove_user_from_blog` can call `remove_all_caps` and bypass `remove_user_role`; super-admin grant/revoke, network deletion, cross-site fan-out, and network settings are outside scope. Cerrojo does not call `switch_to_blog`.

**Send test email** makes one `wp_mail` attempt to the saved recipients — one plain-text message per recipient, the shape this tool's real alerts use — and refuses with no attempt when no recipient is saved. The notice states whether the mail transport accepted the message, did not accept it, or raised an error; acceptance by the mail transport is not proof of delivery. It does not change the stored alert result.

To roll back, clear the enable checkbox and save. Disabling preserves recipients for a later re-enable and stops future attempts; it cannot recall email already handed to the mail transport or reverse account changes. Delete the `bastion_security_wp_administrator_account_alerts` option to remove its saved configuration completely.

### URL Change Alerts

URL Change Alerts are an independent, opt-in setting under **Cerrojo Security Toolkit > Hardening**. Select **Enable URL Change Alerts**, enter one to 50 recipients separated by commas or new lines, and save. Every recipient must be a valid email address or Cerrojo rejects the whole write. The tool never falls back to an administrator email address or to recipients configured for another alert tool.

Cerrojo observes only successful WordPress `update_option_home` and `update_option_siteurl` hooks for the existing `home` and `siteurl` settings in the current local-blog context. These are separate settings: a successful update to each produces a separate event. It does not observe option additions or deletions, network options, direct SQL or file changes, or scheduled scans. On multisite it does not call `switch_to_blog` or fan out notifications to other sites.

A changed raw string is the event condition, even when its redacted or truncated display reference is identical to the prior reference. Alert displays remove user information, query strings, and fragments; invalid values display as **Unavailable**. Paths are retained when available and may be sensitive, so configure recipients accordingly.

Cerrojo makes one plain-text `wp_mail` attempt per configured recipient. An attempt does not prove delivery. Cerrojo keeps and shows only the observed result of the most recent attempt, with its recorded date, and overwrites it on the next attempt. Mail failures do not block the WordPress setting update, and Cerrojo performs no automatic rollback. Disabling alerts preserves recipients for a later re-enable and stops future attempts; it cannot recall email already handed to the mail transport.

**Send test email** makes one `wp_mail` attempt to the saved recipients — one plain-text message per recipient, the shape this tool's real alerts use — and refuses with no attempt when no recipient is saved. The notice states whether the mail transport accepted the message, did not accept it, or raised an error; acceptance by the mail transport is not proof of delivery. It does not change the stored alert result.

### File change tripwire

The file change tripwire lives under **Cerrojo Security Toolkit > File integrity**. It is opt-in per site: select **Enable file change email alerts**, enter at least one recipient separated by commas or new lines, and save. Every recipient must be a valid email address, at least one watched surface must stay selected, or Cerrojo rejects the whole write. The watched surfaces are chosen with the four checkboxes under **Watched surfaces** (`plugins`, `mu-plugins`, `themes`, and `uploads`); a save that selects none of them is refused without writing anything. Disabling preserves recipients and clears the scheduled daily check.

What it watches and reports:

- Watched surfaces are the files whose extension can decide execution — `php`, `phtml`, `php5`, `php7`, `php8`, `pht`, `phtm`, `phps`, `phar`, `inc`, `htaccess`, `ini` — under `wp-content/plugins`, `wp-content/mu-plugins`, `wp-content/themes`, and, when selected, `wp-content/uploads`. The `pht`, `phtm` and `phps` extensions are PHP-executable on common Apache configurations, `phar` is an archive PHP can load and run, and `htaccess`/`ini` are the per-directory files that decide whether anything runs at all, so a backdoor needs no `.php` of its own to be watched. A file the server serves as data — `js`, `css`, `svg` — is deliberately outside the list: watching those would spend the byte budget on files that change with every plugin update. You select which of the four surfaces are watched; only the selected surfaces are enumerated, hashed, and compared. `uploads` is a fourth selectable surface and the same extension list applies there, plus one rule for double extensions: a file whose basename carries an inner dot-separated segment in that watched list before its final extension, such as `shell.php.jpg`, `x.phtml.png` or `y.htaccess.gif`, is enumerated as a candidate even when its final extension is not watched; the other surfaces keep last-extension matching only. A file the server serves as data, such as an uploaded image, document or archive whose name carries no watched extension segment, is never enumerated, hashed or reported, while an uploaded `.php` or `.htaccess` is. The walker applies that extension filter while enumerating, so a non-executable file never reaches the candidate list and never costs a size probe or a hash. WordPress core files are still not watched by this tripwire (they are compared separately by core checksum verification below), and no other content is watched.
- `uploads` is watched only while its checkbox is selected. Deselecting it stops watching it and its stored hashes are kept like any other surface's. A stored selection saved before `uploads` existed stays as stored, so a site that had already chosen its surfaces does not start watching `uploads` on its own. A configuration with no stored selection reads as all four surfaces. A surface watched for the first time — including `uploads` after upgrading, and a surface absent from an older manifest's recorded selection — is absorbed into the manifest on its first cycle: its current files are stored with the hash that cycle produced (or `null` until their turn) instead of reported as one burst of additions, and files added there in later cycles are reported normally. The manifest records the watched-surface selection it covers; a manifest signed before that field existed treats a surface as already covered only when it holds entries.
- Every directory under a watched surface is enumerated, hidden ones included: a payload dropped in `plugins/acme/.cache/shell.php` is installed code, so a dot in the directory name no longer hides it. The only exclusion is a directory that proves it is a version-control checkout by carrying the marker file its tool writes at the root (`HEAD` in `.git`, `wc.db` or `entries` in `.svn`, `requires` in `.hg`, `branch` in `.bzr`). Naming a folder `.git` is not enough: without the marker the directory is walked. The remaining limit is stated: a directory that carries the marker and also holds a payload is not enumerated.
- A cycle with findings while alerting is enabled also fires the WordPress action `cerrojo_security_toolkit_file_integrity_findings` once, whether the site's mail transport accepted the message or not, so a site can deliver the same findings through a transport `wp_mail` does not reach (a chat webhook, a log shipper, a monitoring endpoint). The payload is a single array with `checked_at`, `recipients`, `delivered`, `findings`, `delta`, `coverage`, and `surfaces`. A subscriber that throws does not change the recorded outcome, the acknowledgement bookkeeping, or the pending retries, and a cycle with no findings dispatches nothing.
- The stored baseline is signed: an HMAC-SHA256 over the manifest's own bytes, keyed by the site's `auth` salt (`wp_salt('auth')`). A manifest rewritten by someone who can only write options does not pass as the stored one.
- A manifest written before signing reads as **unsigned**; one whose signature does not verify, and one whose stored option holds something the schema cannot validate at all, read as **tampered**. All three refuse the cycle: nothing is compared and the manifest is not overwritten, because re-capturing over an untrusted manifest would launder it into a freshly signed one. Each sends one mail per untrusted state, not one per cycle, and a pre-signing manifest mails too, because silence there would make a schema downgrade the cheapest way to stop the tripwire. That once-per-state property depends on the stored result being written: when that write fails, the next cycle alerts again.
- A present manifest whose shape cannot be validated is refused rather than re-seeded. Nothing distinguishes a deleted manifest from a site that never captured one, so a deletion is not covered by this: the next cycle creates a baseline and reports nothing. That is why the panel states when the stored baseline was captured — a baseline captured minutes ago on a site that has run for months is the only visible trace of that deletion. Signing protects a rewrite, not a deletion.
- A capture carries a path's previous hash forward only from a manifest whose signature verifies. After an upgrade or a tamper, capturing a new baseline stores `null` for every path outside the current hash slice, so the next full pass re-hashes the watched files.
- A bounded suspicious-code heuristic runs over the content of a **changed** file, reading at most 512 KiB. A changed file that cannot be read, does not exist or exceeds that bound is reported as **content not verified**, never as clean, and an added or removed finding carries no signals. The closed signal set is `eval()`, `base64_decode()`, `assert()`, `gzinflate()`, `create_function()`, `preg_replace /e` (a `preg_replace` call whose quoted pattern literal carries the `/e` modifier), a remote include (an `include`, `include_once`, `require` or `require_once` whose argument references a URL or a superglobal), and an obfuscated blob (a single quoted literal of at least 300 base64 or hex characters). The signals appear as pills in the panel, as a `signals:` suffix on the finding line of the alert email, and on each finding of the `cerrojo_security_toolkit_file_integrity_findings` action payload. A signal is a reason to review the file, not malware detection and not proof of a compromise. Pending email retries keep their three-key shape and are not rescanned, and stored cycle results moved to schema version 5; a schema-3 result reads back with empty signals, and a schema-3 or schema-4 result reads back with no refusal cause.
- **Honest limits of the signature.** The key lives in `wp-config.php`, not in the database. On a site whose `wp-config.php` defines no salts, WordPress generates that value and stores it in the database, and the signature then only guards against a rewrite by someone who cannot read the database. Changing the salts — including the deliberate rotation a compromised site needs — invalidates the signature, and the panel then asks for a new baseline.
- **Run a check now** performs one bounded capture and compares it with the stored baseline, reporting files **added**, **changed**, or **removed** since that baseline. If no baseline exists, the first cycle creates one from the current scan and alerts nobody.
- **Capture a new baseline** replaces the stored baseline with the current enumeration and the next rotation slice of hashes: it continues where the last cycle's hashing stopped and carries the other watched paths forward without re-hashing them, so it does not freshly verify every watched file. Finding reports against the replaced baseline stop, so capture deliberately, for example after reviewing and accepting the current files.
- One alert is attempted per change until that exact change (identified by path and its current hash) is acknowledged. **Acknowledge reported changes** marks every listed finding that has a content hash as known; a listed finding without a content hash cannot be acknowledged. **Forget acknowledgements** clears them, forgetting which changes were acknowledged: a file that changes again alerts again, and a change that the rolling reference already absorbed is not re-reported. Acknowledging states that you reviewed a change and consider it expected; it is not a statement that the file is safe.

Honest limits:

- This is a tripwire, not an integrity guarantee. A change is not proof of a compromise, and a report with no findings is not proof that the site is clean.
- Cerrojo never writes, moves, deletes, quarantines, or repairs a watched file and never uploads content.
- Every cycle enumerates all watched paths, so a file that appears or leaves the watched set is reported in the cycle it changes. When every watched surface exists and enumerates no watched file at all, that empty enumeration is honest evidence of a wipe: every stored entry of the watched surfaces is reported as removed, and the panel states that the surfaces enumerated no watched file. The refusal instead of a comparison remains for captures that cannot prove anything: a surface whose walk threw, a selected surface that is absent while the manifest still holds entries of it (an absent surface with no stored entries does not block the comparison of the other surfaces), and a scan that returns no path set. Each refused cycle stores its cause and, when surfaces are involved, those surfaces: the panel states the reason and `wp cerrojo scan` prints a matching `Reason:` line, while a result stored before the cause existed falls back to the generic sentence. A surface that is not selected is never reported removed. Content hashing rotates with a cursor: each cycle hashes a bounded slice (also bounded per file), continuing where the previous cycle stopped, so a content change is detected when that file's turn comes. A file's first turn only records its hash, and comparisons for that file start from the turn after it. The stored manifest keeps up to 10000 paths; beyond that, the delta is scoped to the paths the manifest can hold, so movements of untrackable paths are never reported and never alerted — a path beyond the bound no longer re-appears as an addition on every cycle — and the panel states how many watched paths cannot be tracked at that footprint. The panel states when coverage was incomplete, and a file whose contents Cerrojo could not read is reported as unverifiable, never as matching the baseline.
- Deselecting a surface stops watching it: its changes are not detected while it is deselected, and its paths are neither reported removed nor compared. Its stored hashes are kept in the manifest, so a change made while it was deselected is reported as a change or a removal at the first cycle after it is selected again, with no phantom additions.
- Delivery depends on the site's mail transport. An accepted message is not proven delivery, and a failed send stays unacknowledged and is retried on the next cycle. The rotation no longer freezes while mail fails: the manifest still rolls and each cycle still hashes its next slice, the undelivered findings are kept in the stored result as a pending list (bounded at 50 and deduplicated by fingerprint), and every cycle attempts them again until they are delivered or acknowledged; a delivered cycle leaves nothing pending. With alerting disabled the change is recorded in that cycle's result and no pending retry chain stays open.
- The panel shows the outcome of the cycle that Cerrojo stored. Nothing else that changed on the site outside the watched surfaces is covered by this tool.
- The suspicious-code heuristic is a bounded pattern scan, not a malware scanner. It reads at most 512 KiB of a changed file, never executes anything, keeps no state of its own beyond the cycle result, and its closed signal set misses most malicious code as readily as it flags benign code. A clean scan is not proof that the file is safe.

**Send test email** makes one `wp_mail` attempt with the saved recipients — one message to the list, the shape a real tripwire alert uses — and refuses with no attempt when no recipient is saved. The notice states whether the mail transport accepted the message, did not accept it, or raised an error; acceptance by the mail transport is not proof of delivery. It does not change the stored alert result.

While tripwire alerting is enabled, Cerrojo registers its daily scheduled task: a check that runs the same bounded cycle. Disabling the tool clears that schedule. That daily schedule runs through WP-Cron, which only runs when the site receives traffic unless a real cron is configured; a real cron can run the hook `bastion_security_wp_file_integrity_check` directly, for example through `wp cron event run bastion_security_wp_file_integrity_check`, and **Run a check now** in the panel runs a cycle immediately. The panel warns while alerting is enabled and the last recorded cycle is older than 36 hours or no cycle has been recorded yet, because a schedule that never runs is the failure that warning names.

### Webhook channels

Webhook channels are an opt-in, per-site delivery surface on the **Hardening** tab, stored in the option `bastion_security_wp_webhook_channels`. They deliver the events of the five alert tools to Slack, Discord, Telegram or a generic JSON endpoint you configure. No endpoint or credential is preconfigured, and nothing is sent to any third party you did not configure.

Enter at most eight channels, one per line, as `type | target | credential`; blank lines are ignored and fields are trimmed. Saving with at least one channel line replaces the whole list; leaving the channel textarea empty keeps the stored channels and only applies the enable checkbox, and a separate acknowledged clear form erases the stored channels and disables delivery. The credential is the Telegram bot token and is empty for the other types. Channel targets must use `https`; a line that is not a valid channel, or a list of more than eight, rejects the whole save without changing the stored state.

- `slack`: the target is an `https://hooks.slack.com/...` incoming-webhook URL. The request body is JSON with a `text` field.
- `discord`: the target is an `https://discord.com` or `https://discordapp.com` URL under `/api/webhooks/`. The request body is JSON with a `content` field and `allowed_mentions` set to `{"parse":[]}`.
- `telegram`: the target is the chat ID and the credential is the bot token. Cerrojo posts to `https://api.telegram.org/bot<token>/sendMessage` as a form-encoded request with the `chat_id` and `text` fields.
- `json`: the target is any `https` URL. The request body is JSON with `source`, `event`, `text`, `site` and `timestamp`.

Configured endpoints and tokens are counted per type and are never displayed in the panel, in notices or in stored display text.

The five alert tools call webhooks after the email attempt, delivered or not, on real alert events, so a mail outage does not silence the channels either. A throwing webhook sink never changes the stored alert result, the acknowledgement bookkeeping, the pending retries or the email path. Each alert makes one `https` POST attempt per channel with a 10-second timeout, no retries, redirection not followed and TLS verification on; the message is bounded, and payloads carry the event summary and may include file paths, so configure only channels you would trust with that. A 2xx answer means the endpoint accepted the request, not that a person read it. Nothing is sent while the tool is disabled. A single webhook run shares a 15-second total time budget across its channels: a channel that cannot start with at least one second left makes no request and is counted as failed. The panel shows the most recent automatic delivery outcome (recorded date, outcome, sent and failed counts); it is what this server observed at that time, nothing is retried, and Send test leaves that record untouched.

**Send test** sends one `event=test` message to every saved channel and reports whether every channel accepted, some accepted, or none did. It saves nothing, and nothing is sent while the tool is disabled.

### Outdated software report

The outdated software report is on-demand only, under **Cerrojo Security Toolkit > Overview**. It compares the installed WordPress core, plugins and themes against the latest versions published on WordPress.org and reports what is outdated with the age of the last published release. Its one command is **Check now**; there is no scheduled task, no cron event and no automatic refresh.

- WordPress core is compared against `https://api.wordpress.org/core/version-check/1.7/`, each plugin against `https://api.wordpress.org/plugins/info/1.0/<slug>.json`, and each theme against `https://api.wordpress.org/themes/info/1.2/?action=theme_information&request[slug]=<slug>`.
- At most 25 plugins and 10 themes are queried per run, in slug order; the remainder is counted as skipped and never queried.
- Each item is one `https` request from this server with a 10-second timeout, so a run makes one request for core plus one per queried plugin and theme.
- An item whose answer is unreachable, non-200, unparsable or lacking a valid version is reported as unknown, never as up to date. The run status is `checked`, `partial` or `unavailable`: `partial` when some items are unknown, `unavailable` when the core check failed or no installed item could be classified.
- The age in days comes from the last-updated date the API returns and is unknown when that date is absent or does not parse.
- The result is a snapshot stored in the option `bastion_security_wp_outdated_software_report` until the next run. Nothing is installed, updated or deleted, and the only write is that snapshot.

This is not a vulnerability feed and it does not say whether a vulnerability exists. A run stops querying after a total of 20 seconds; items not queried within that budget are reported as unknown, never as up to date. A plugin or theme that is not listed as outdated is not proof that it is safe, and a run with no findings is not proof that everything is up to date.

### Known vulnerability check

The known vulnerability check lives under **Cerrojo Security Toolkit > Overview** right after the outdated software report. Its command is **Check known vulnerabilities**; viewing any page or the Site Health test makes no outbound request. The opt-in setting **Check daily and alert** (default off) adds one daily WP-Cron event (`bastion_security_wp_known_vulnerabilities_check`): enabling stores the setting and schedule without making a request, and disabling, plugin deactivation or uninstall clears the schedule. While the setting is off a stale event makes no request. WP-Cron only runs when the site receives traffic unless a real cron is configured; a real cron can run `wp cron event run bastion_security_wp_known_vulnerabilities_check`. Each scheduled run performs the same bounded check with the same budget, 12-hour cache and lock option (so it never overlaps a manual run) and stores the same snapshot. The same lock covers alert evaluation, so an overlapping manual check sends one alert. A failed write of the alerted set after a delivery is reported in the panel as an error, from both manual and scheduled runs, and recorded in the `bastion_security_wp_known_vulnerabilities_alert_result` marker until a later successful write clears it.

- It queries the installed WordPress core, every installed plugin (slug is the plugin directory name) and every installed theme (slug is the stylesheet) against the WPVulnerability community API at `https://www.wpvulnerability.net/`: `GET /core/<version>/`, `GET /plugin/<slug>/` and `GET /theme/<slug>/`.
- Each component is one HTTPS GET from this server with a 10-second timeout, a generic `Cerrojo-Security-Toolkit/<plugin version>` user agent (never the WordPress default user agent, which embeds the site URL), no cookies, and a 2 MiB response cap; an answer cut by that cap is `unverified`, never parsed as complete. Only the installed component slugs and the WordPress core version are sent; no site URL, credentials or content are sent.
- Core is tracked when `data.core` is a non-empty string, and every well-formed core entry returned for the queried version applies as-is: core entries carry no operator and the affected range is then simply not shown. A single-file plugin without a directory is `not_tracked` and is never queried.
- Version matching for plugins and themes is local by `version_compare` (`gt`/`ge` and `lt`/`le`, a null bound is open). An entry without any usable bound applies to every version only when `unfixed` is set; otherwise it is malformed. A version without its operator, or an operator without its version, is malformed. API flags such as `unfixed` and `closed` accept `1`, `"1"` and `true`.
- Each component ends in exactly one closed status: `vulnerable` (at least one applicable entry), `no_known` (tracked, nothing applies), `not_tracked` (the database does not know it, or it is a single-file plugin without a directory) or `unverified` (transport error, timeout, non-2xx, invalid JSON, `error` other than 0, the run budget ran out, a truncated answer, a plugin or theme without an installed version, or an answer whose entries were all malformed). A plugin or theme without an installed version is not queried. `not_tracked` and `unverified` are never presented as safe, and a component whose entries were all malformed is never `no_known`.
- Each applicable entry shows its name, the CVE ids among its sources (capped at 10 per entry), the CVSS 3 score and severity when present (an unusable score is dropped while the entry is kept), the affected range as the data states it (including the `≥` lower bound) and `No fixed version known` when `unfixed` is 1, plus up to 10 source links restricted to `https://` URLs. Core entries are titled with their first source name when they have one, and no affected range line is rendered for an entry without bounds, except an unfixed plugin or theme entry, which reads `all versions`. A plugin flagged closed by the API also shows `Closed on WordPress.org` with its reason.
- API data is untrusted: invalid UTF-8 is cleaned before storage, strings are escaped on output and truncated without cutting a multibyte character (names at 200 characters), at most 20 applicable entries are listed per component, ordered by CVSS 3 score with the highest first, unscored last and a deterministic tie-breaker before the cap (the total count is still shown), malformed entries are skipped and counted, never fatal, and whatever the parser stores is accepted by the snapshot validator. The snapshot carries every applicable finding compactly for alert evaluation, bounded at 250 findings per component and 1000 overall; when capacity is short the most severe findings are kept first and the rest are counted as unrecorded. Snapshots stored by schema 1 or 2 still read back and display; a legacy vulnerable component lacking the complete finding list is queried once more on the next run, and its alerted set is kept. The first run after updating from a version that recorded only the displayed findings can send one summary naming or counting the remaining applicable findings. A run never reports `checked` for a snapshot that does not read back.
- A run stops issuing requests after a total wall budget of 20 seconds; components not queried within that budget are `unverified` with reason `budget`. Answered components are reused for 12 hours when the installed version is unchanged, so a rerun only queries components that are still `unverified`, stale, or whose installed version changed. Pending components are queried never-answered or unanswered longest first by last attempt time, so neither a cadence above 12 hours nor a component that always times out can starve the rest.
- Alerts are decided over every applicable finding, never only the 20 entries kept for display. Alerts are sent only through one plain-text email summary to the saved recipients and the existing opt-in webhook channels, only when a vulnerability applies to an installed version and was not previously alerted. The identity is component plus `uuid` for plugins and themes, all source ids for core (already alerted when any of them was recorded), and name plus description when an entry has no ids, so nothing is skipped; two core entries sharing a source id are both named in the first message. A finding leaves the alerted set only when its component is answered and the finding no longer applies, or the component is no longer installed; `unverified` and `not_tracked` keep the set. The same finding is never alerted twice: leaving or re-entering the displayed 20, a reordered answer, adding or reordering a source within a core entry, or a core update under which the same finding still applies never alerts again; upgrading a plugin or theme past the range drops it so a later downgrade alerts again. The alert names the component, installed version, vulnerability names and CVE ids, and links to the panel, with no other site data.
- The first run after enabling, and the first run after re-enabling, sends one fresh summary with everything currently applicable, not one message per finding; the panel says so. Each new finding is named in the message or counted in its stated omitted total, and is then recorded. Messages are plain text, bounded in length and state how many findings were omitted. Every API-derived alert field is neutralized per character without deleting text: `<` before a non-space character becomes a look-alike unless it is `<=` or before a digit, every `@` is followed by a zero-width space, `://` is written as `[:]//`, and `](` is broken, so Slack, Discord and Telegram cannot rebuild mentions or links while `< 5.3.2`, `<= 6.9.1` and the plugin own panel link stay readable and intact; control characters become spaces. A delivery failure on every enabled channel keeps the finding new and retries it on the next run, never recording it as alerted. Following the tripwire precedent, the webhook hand-off runs after the email attempt whether email succeeded or not, and an accepted email records the alerted set even when a webhook fails or throws. The alerted set is bounded at 500 identities; when capacity is short the most severe findings are recorded first, and whenever the number of unrecorded findings grows a message states it. While a component has omitted findings above 0, its recorded identities missing from the stored list are kept, so findings pushed past the 250 bound and back never alert again; growth is compared with the count from the last answered run, so timeouts do not reset or repeat it. A normal site with a badly outdated core (over 100 findings) stays far below the bound.
- The Site Health test `bastion_security_wp_known_vulnerabilities` reads only the stored snapshot and makes no network request: it is `critical` when a component is `vulnerable`, `recommended` when no check ever ran or the stored check is older than 7 days, otherwise `good`, and its description states how many components were `not_tracked` or `unverified`.
- The result is one snapshot stored in the non-autoloaded option `bastion_security_wp_known_vulnerabilities_snapshot`, holding the check time, the source and the per-component results, until the next check. The opt-in daily check keeps its recipients and bounded alerted set in the non-autoloaded option `bastion_security_wp_known_vulnerabilities_alerts`, records a failed alerted-set write after a delivery in `bastion_security_wp_known_vulnerabilities_alert_result`, and uses a short-lived lock option `bastion_security_wp_known_vulnerabilities_lock` to prevent overlapping runs; uninstall removes all four. Nothing is installed, updated, deleted or changed.

The limits in plain words: the data comes from a third-party community database (WPVulnerability) that Cerrojo does not maintain; a component with no known vulnerabilities is not proof of safety; premium, custom and private components are usually not tracked by the database; and the check covers only the information the service answers at that time. The opt-in scheduler depends on WP-Cron unless a real cron runs the hook; the alerted set bound is 500 identities and overflow is reported, not hidden; and mail acceptance is not proof of delivery.

External service: WPVulnerability (`https://www.wpvulnerability.net/`, documentation at `https://www.wpvulnerability.com/`, operator legal page `https://www.robotstxt.es/legal/`). Cerrojo sends requests only when the administrator presses **Check known vulnerabilities** or when the opt-in daily schedule is enabled (and makes no request while it is off). Each request carries the component slug or core version, the plugin user agent and no cookies. Nothing else about the site is sent.

### WordPress core checksum verification

WordPress core checksum verification also lives under **Cerrojo Security Toolkit > File integrity** and needs no configuration. It compares the core files installed on the site against the official WordPress.org checksum manifest for the exact WordPress version and the installed core package's locale: the global `$wp_local_package` when it is a non-empty string, otherwise `en_US`. The site or interface locale (`get_locale()`) never selects the manifest. Its only command is **Verify core files now**.

- Only files listed in that manifest are compared, and entries under `wp-content/` are not compared, counted in the total, or reported: the file change tripwire watches the executable files there instead. A file the manifest does not name is never reported, extra files are not reported, and a matching manifest file is not proof that the site is clean.
- When the core package locale is not `en_US` and WordPress.org answers `checksums: false` for it, the same run requests the `en_US` manifest once. Only `checksums: false` triggers that fallback; a transport failure, non-200 status, or unusable body keeps its status and makes no second request. On that fallback `wp-includes/version.php` is not compared and is reported as skipped (not verified), never as changed and never as a match, because its hash carries the package's `$wp_local_package`.
- One click on **Verify core files now** completes the whole pass with JavaScript: the page repeats steps against `admin-ajax.php` (`action=bastion_security_wp_core_integrity_step`), each step runs a time-budgeted run of about 3 seconds, and the page shows a native progress element with "X of Y files" and the findings so far; each step request aborts after 45 seconds as a network failure, and **Stop** ends after the current step when its answer arrives or abandons a hung request after about 5 seconds, keeping the progress and ignoring any late answer, while a new click starts with a full retry allowance. The endpoint is logged-in only (no `nopriv`), POST only, requires `manage_options` and its own operation-bound nonce, and answers only status, cursor, total, the completion flag and the four finding counts (no paths, hashes or raw errors); refusals answer 4xx and change nothing. Busy and network or 5xx failures retry with a short wait at most five consecutive times, then stop and keep the progress; manifest failures, an expired nonce, lost permission or a step that does not advance the cursor stop at once with their own message, and an unfinished or failed pass is never shown as complete or clean. On completion the page reloads to the server-rendered result. Without JavaScript the same form still works by POST with a budget of about 20 seconds, so one click usually completes the pass; otherwise the notice says how far it got and that another click continues.
- Each slice still visits at most 150 manifest entries and hashes at most 8 MiB. A time-budgeted run holds the existing lock for its whole duration, downloads the manifest once for all its slices (never once per slice), checks the budget between slices, persists the state after every slice so an interruption loses at most one slice, and stops when the current pass completes instead of crossing into a new one. The existing single-slice run remains available for the verifier.
- The manifest is fetched from `api.wordpress.org` once per run for all its slices and nothing is cached. The request uses a 15-second timeout and TLS verification. When the manifest is unreachable, answers with a status other than 200, or is not a usable checksum manifest, no comparison happens and no local file is probed: the previous progress and findings of the pass are left untouched, and the panel reports the failure with its run timestamp. When WordPress.org publishes no usable manifest for the version, including the `en_US` answer for a non-English package locale, the run reports that instead of blaming the site's locale.
- Each visited entry is classified once: changed (expected and found md5 shown), missing, unreadable (the size or md5 probe failed), skipped (larger than 8 MiB, or `wp-includes/version.php` on the `en_US` fallback, and therefore unverifiable — never a match), or hashed, which is a match when its md5 equals the manifest's. The panel lists changed, missing, unreadable and skipped findings; each list keeps its real total but shows at most 50 entries and states the remainder. A skipped or unreadable file is never counted as a match.
- Findings accumulate during a pass and reset when a new pass starts. A change of core version, manifest locale actually used, or manifest size restarts the pass, because the stored cursor would no longer name the same entry; so does a completed pass, which is why the run after a completed pass starts a fresh one.
- Nothing is repaired, quarantined, deleted, or restored. This is a comparison, not a repair and not an integrity guarantee.
- The only stored state is the pass cursor, the locale of the manifest actually used and the findings accumulated in the current pass, in the option `bastion_security_wp_core_integrity_state`; a state stored under an older locale restarts the pass on the next successful run. A lock option prevents two overlapping verification runs: a run that finds the lock held stops without fetching or probing anything and reports that another run is in progress, and the lock is released only by the run that took it; a time-budgeted run holds that one lock across all its slices. A stored value that does not validate completely reads as absent and starts a fresh pass instead of being trusted, and the panel states that no verification run has been recorded yet, which is not proof that the core files are unmodified.
- The File integrity tab enqueues one dependency-free script from `assets/js/` on that tab only, versioned with the plugin; it makes no external requests, installs listeners instead of inline handlers, and inserts every translated string it shows as text.

### HTTP security-header policies

Cerrojo provides one backward-compatible baseline toggle and seven independent optional groups. All optional groups are **off by default**. They remain independent of the baseline, and the UI provides both selected batch actions and individual controls.

The selected batch form accepts only the baseline and seven allowlisted group IDs. Choose **Enable selected** or **Disable selected**; there is intentionally no enable-all action. Selections must be non-empty and unique, and Cerrojo canonicalizes them into policy order before writing. Optional groups are updated in one option write, while the baseline remains a separate option for backward compatibility.

The baseline adds exactly:

```text
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
```

The optional groups add these exact values, in this deterministic order when enabled:

| Group | Header emitted | Primary breakage risk |
|---|---|---|
| `framing` | `X-Frame-Options: SAMEORIGIN` | Breaks legitimate cross-origin iframe embedding. |
| `browser_capabilities` | `Permissions-Policy: camera=(), microphone=(), geolocation=()` | Disables those browser capabilities, including integrations that need them. |
| `legacy_cross_domain` | `X-Permitted-Cross-Domain-Policies: none` | Breaks any remaining legacy Adobe cross-domain policy dependency. |
| `mixed_content_upgrade` | `Content-Security-Policy: upgrade-insecure-requests;` | HTTPS-upgraded subresources fail when no HTTPS resource exists. |
| `hsts_trial` | `Strict-Transport-Security: max-age=86400` | Returning browsers can become unable to reach a site with broken HTTPS. |
| `opener_isolation` | `Cross-Origin-Opener-Policy: same-origin-allow-popups` | Changes popup/opener relationships used by authentication, payment, or integrations. |
| `resource_isolation` | `Cross-Origin-Resource-Policy: same-site` | Blocks intentional cross-site consumers of this site's resources. |

#### Activation and rollback rules

Enabling `framing`, `browser_capabilities`, `mixed_content_upgrade`, `hsts_trial`, `opener_isolation`, or `resource_isolation` requires an explicit risk acknowledgement. A selected batch uses one aggregate acknowledgement for any of those six groups. Disabling selected policies never requires acknowledgement or transport readiness.

HSTS enablement is also blocked unless the current administration request uses SSL and both the configured WordPress Address and Site Address begin with HTTPS. When an enable-selected batch includes `hsts_trial`, that readiness check is an all-or-nothing preflight: no selected baseline or group write begins unless it passes. Cerrojo skips HSTS emission on every non-HTTPS request even when its preference is enabled. Disabling HSTS stops future Cerrojo emission immediately, but browsers may retain the 24-hour policy until it expires; disabling the plugin cannot erase policy already remembered by a browser.

**Disable all Cerrojo headers** is a separate rollback action. It requires neither acknowledgement nor HSTS readiness and disables optional groups before the baseline. Because groups and baseline use two independent WordPress options, a mixed selected action or disable-all action is not transactional: one option write can succeed while the other fails. Cerrojo reports that partial failure and displays the resulting state instead of claiming a rollback or transaction. Individual baseline and group controls remain available for focused changes and recovery.

The behavior is deliberately add-only:

- A disabled baseline adds neither baseline header; disabled optional groups add nothing.
- Enabled policies append only missing header names in baseline-then-group order.
- Existing names are detected case-insensitively. Their original spelling, values, and ordering are preserved without removal or override.
- Applying the policies repeatedly does not duplicate a header.
- Preferences remain per-site on multisite; Cerrojo does not claim network-wide enforcement.

#### Intentionally omitted behavior

The optional set is limited to policies with a bounded, site-specific contract. Cerrojo intentionally avoids direct-header and multi-hook emission, along with policies that cannot be configured safely without additional site context.

Cerrojo does not emit `Access-Control-Allow-Methods`, `Access-Control-Allow-Headers`, or `Access-Control-Allow-Origin` because no explicit origin contract is configured. It also omits `Cross-Origin-Opener-Policy: unsafe-none`, `Cross-Origin-Resource-Policy: cross-origin`, HSTS `includeSubDomains` and `preload`, and `Content-Security-Policy-Report-Only` without a configured reporting endpoint. Deprecated headers and other permissive or no-op values are excluded.

#### Coverage and edge verification

Cerrojo emits only through WordPress's `wp_headers` filter and never calls PHP's `header()` directly. `wp_headers` is applied by `WP::send_headers()`, so coverage is limited to standard PHP front-end responses that pass through that WordPress path. It is not guaranteed for wp-admin, wp-login, REST responses, redirects, static files, cache hits, CDN responses, or headers emitted by a proxy or web server.

To cover what PHP cannot reach, the panel renders in a collapsed block an Apache `.htaccess` snippet (requiring `mod_headers`) and an nginx snippet. Both contain exactly the headers Cerrojo's PHP policy would add for the current state, because both are resolved by the same policy code, so a snippet cannot promise a header the policy would not emit. When no Cerrojo header is configured for the current state, the block says so instead of printing an empty snippet. The snippets are read-only text for you to copy to your server: Cerrojo writes no server configuration. The PHP policy keeps its own behavior and still adds only missing header names, never overwriting an existing one.

**Verify headers** makes one GET request from this server to the site home URL (10-second timeout, redirects not followed, TLS verification on) and reports per expected header whether the response matched, differed, or was missing, with the observed value. The last result is stored in the option `bastion_security_wp_security_headers_last_verification`. Verification is refused without any request when Cerrojo is not currently emitting a header, and a 3xx response is reported with its status and is not followed.

The honest limits of that check: it is one request made by this server, not by a browser and not from the visitor's location; a page cache or CDN may answer instead of the origin; PHP-set headers do not reach HTML served by a page cache, which is what the server snippet is for; and a header missing in the result is what a visitor receives unless another edge adds it. A transport failure is reported as unreachable with no header observed.

The single **Cerrojo: Security header preset** diagnostic reports baseline state and active optional group names. A Good result means only that at least one Cerrojo preference is configured; configuration is not end-to-end delivery proof. Check final headers and behavior in the browser and at the CDN edge when a CDN is present.

## WP-CLI

The plugin registers a `cerrojo` command group only when WP-CLI is present and loaded; the commands do not exist outside WP-CLI, and nothing is output when WP-CLI is absent. The commands use the same WordPress options and policies as the admin panels and print bounded plain text.

- `wp cerrojo status` — read-only: prints one line per Site Health report plus the total count, and writes no option; it returns exit code 0 on success and exit code 1 when the reports cannot be read.
- `wp cerrojo scan` — runs one tripwire cycle, the same stored effect as **Run a check now**. It refuses when tripwire alerting is disabled and does not run a cycle, returning exit code 1. It prints the cycle status and added/removed/changed counts, and when the stored result carries a refusal cause it prints a `Reason:` line naming the cause and, when present, the surfaces involved. Exit status uses exit code 0 for a compared or seeded cycle (`checked`, `baseline_created`, `no_recipients`, `mail_failed`) and exit code 1 for a refused or unusable cycle (`scan_unavailable`, `baseline_unavailable`, `baseline_unsigned`, `baseline_tampered`) or a thrown cycle.
- `wp cerrojo baseline --yes` — mutating: refuses without `--yes` and exits 1 before reading, scanning or capturing anything. With `--yes` it reads the stored rotation cursor, scans the selected surfaces and captures the baseline in the same sequence as **Capture a new baseline** in the panel, then prints `Baseline captured.`; it returns exit code 0 on success and exit code 1 on a refused or failed capture.
- `wp cerrojo headers` — read-only: makes at most one HTTPS verification request with the same expected-header set as the panel, including the HSTS HTTPS-readiness check, and writes no option. It prints the HTTP status and each expected header's state with its expected and observed values. It exits 1 without making a request when nothing is configured, exits 1 when the site is unreachable or any expected header is missing or different, and exits 0 only when the site is reachable and every expected header matches.

Every command exits 0 on success and 1 on failure or refusal. Only `scan` and `baseline --yes` mutate the stored tripwire state that the panel also uses; `status` and `headers` never write an option.

## REST inventory boundaries

The inventory exposes only registered namespaces, route patterns, and sorted unique HTTP methods. It reads only required fields from an already initialized REST server registry; incompatible layouts are not assessed. It never initializes REST or invokes route callbacks.

Output is escaped, capped at 100 deterministically sorted routes, and reports omitted routes. Callback metadata, arguments, schemas, options, request data, credentials, paths, exceptions, and arbitrary configuration are never rendered.

The inventory now also reports permission-callback exposure. Each registered handler is classified structurally from the registered value alone: `absent` when the key is missing, `null`, or any empty value such as `false`, which WordPress skips because dispatch runs a permission callback only when `! empty()`, so the route is callable without an authorization check; `public` for `__return_true`; `denied` for `__return_false`; and `opaque` for every other non-empty value, whose authorization behavior is unknown. Cerrojo never invokes a permission callback to find out, so `opaque` is a structural label and not a conclusion.

The REST Exposure Findings section on the REST API tab compares the registered surface against an administrator-captured baseline. The baseline is one plugin option holding only the capture time, the recorded WordPress version, a sorted map of `METHOD route` keys to exposure classes, and a truncation flag; it never stores callbacks, arguments, or configuration values. Capture and clear are the only writes, both capability and nonce gated. The diff reports registered route keys that appeared, disappeared, or changed exposure class, ordered by severity and capped at 100 rendered rows with an announced remainder.

The diff is bounded and structural. It compares at most the first 500 sorted route keys, so a larger surface is compared partially and says so. It observes the registry available at that request only: routes registered later, or by code that runs after the page is built, are not seen. It says nothing about whether any callback is correct, whether an authorization decision is sound, whether a route is reachable through a proxy, cache, or CDN, or whether an empty diff means the site is secure.

## Explicit non-goals

Cerrojo includes no public mutation endpoint, user-authored regex/wildcard/namespace-prefix REST policy, global REST shutdown, route removal, general audit log, filesystem writes, permanent login locks, or allowlists. Alerting is limited to five independent, opt-in tools described above: plugin installation/activation notices, administrator account lifecycle notices, URL Change Alerts, file change tripwire alerts, and known vulnerability alerts. The settings UI and database writes are limited to the Cerrojo Security Toolkit page and the plugin-owned file-editor preference, Login Protection configuration/metrics/transients, plugin activity alert configuration, Administrator Account Alerts configuration, URL Change Alert configuration, XML-RPC pingback preference, REST Route Controls rules, header baseline, enabled-group state, the last header verification result, the file change tripwire configuration, watched-surface selection, baseline, and last result, the webhook channel configuration, the outdated software report snapshot, the known vulnerability check snapshot, known vulnerability alert configuration, bounded alerted set, alert result marker and lock, and the core checksum pass state. The **Send test email** controls make one mail attempt and store nothing, and the webhook **Send test** control makes one attempt per saved channel and stores nothing. Cerrojo registers two scheduled tasks at most, each only while its own opt-in setting is enabled: the daily file change tripwire check and the daily known-vulnerability check. Administrator Account Alerts add no enforcement, role blocking, account rollback, logs, counters, history, retries, queues, REST/AJAX/cron endpoints, network settings, IP capture, or user-agent capture. Admin mutations require WordPress administrative capability, strict target allowlists, and operation-bound nonce protections; the only AJAX endpoint is the logged-in-only core integrity step action with its own nonce, and there is no REST mutation path. The only command-line surface is the WP-CLI command group described above, which does not exist outside WP-CLI and whose mutating baseline capture requires explicit `--yes`.

## Compatibility target

- WordPress 6.8 through 7.2
- PHP 8.1 through 8.4 where those WordPress versions and upstream dependencies support it

Compatibility is a validation target, not a claim that unsupported upstream combinations are safe.

## Translations

Cerrojo ships a neutral Spanish (`es_ES`) catalogue in `languages/`: `cerrojo-security-toolkit-es_ES.po` with its compiled `cerrojo-security-toolkit-es_ES.mo`, loaded on `init` from the plugin's own directory. A site whose locale is `es_ES` reads the bundled catalogue; for any other Spanish locale, a translation served by WordPress.org takes precedence when one exists, so the bundled file is a fallback, never an override.

The template comes from the source, not from a hand-maintained list. After changing a panel string, regenerate the template and recompile the catalogue:

```shell
php tools/make-pot.php
msgfmt --check -o /dev/null languages/cerrojo-security-toolkit-es_ES.po
msgfmt -o languages/cerrojo-security-toolkit-es_ES.mo languages/cerrojo-security-toolkit-es_ES.po
```

A test enforces that the catalogue translates every string the extractor finds, that no entry is left fuzzy or empty, and that no translation drops or invents a placeholder. Translation is never a licence to soften a claim: a Spanish string that states a limit has to state the same limit.

Every alert body is part of that catalogue, including the file-integrity tripwire's: the subject and every label the body states are translation strings, so an `es_ES` site receives those messages in Spanish. Values inside a message — a plugin's name, a site's address, a user's login — are site data and are reported as the site stores them, never translated.

## Development

Run commands from this plugin directory:

```shell
composer install
composer check
```

CI runs the same validation, full PHPUnit suite, dependency audit, and PHP syntax checks on Ubuntu with PHP 8.1, 8.2, 8.3, and 8.4. A separate hosted job installs WordPress, verifies its schema, activates both plugins, and runs the non-interference assertions on PHP 8.4, WordPress 7.2, WooCommerce 11.0.1, and MariaDB 11.4.7. The evidence behind the compatibility target above is a local verification on PHP 8.4.4 with MariaDB 10.11.9, where WordPress 7.2 was installed, the plugin activated and the integration scripts passed; the hosted job above has since passed that same install on PHP 8.4, WordPress 7.2, WooCommerce 11.0.1, and MariaDB 11.4.7. The PHP 8.1 through 8.3 jobs run only the unit suite and did not exercise the install. This is evidence for those exact tuples, not a general WooCommerce compatibility claim.

## Build

**Build output in this checkout:** `.build/` is gitignored scratch output of `tools/build.php`, not a preserved artifact. A full test run rebuilds it, because `PackagingTest` executes the builder, so the directory always holds whatever the last build produced — currently a 0.5.0 archive — and a rebuild overwrites whatever was there before. Never distribute it and never treat it as release provenance: use the [official release](https://github.com/carlose119/cerrojo-security-toolkit/releases) and the recorded release evidence under `odd/tasks/` instead. The local 0.2.2 archive this paragraph used to describe was overwritten by such a rebuild and is not byte-recoverable; the `v0.2.2` tag still rebuilds a 45-file archive that serves the same purpose.

Build and verify the installable ZIP locally (not in this checkout while preserving its archive):

```shell
composer package
composer package:verify
```

The artifact is written to `.build/cerrojo-security-toolkit.zip`, rooted at `cerrojo-security-toolkit/`. The distribution contains `cerrojo-security-toolkit.php`, `readme.txt`, `LICENSE`, a sanitized production `composer.json`, `src/`, and a production-only authoritative `vendor/` generated in disposable staging. The packaged Composer manifest contains only runtime package identity, the PHP requirement, and the PSR-4 autoload mapping; `composer.lock`, development metadata, and development dependencies are excluded from the final ZIP.

Archive entries are sorted, use normalized `/` separators, fixed permissions, and the fixed local archive date 1981-01-01. The build creates that date with local-time calendar components so ZIP's DOS date remains stable across timezones. Identical bytes are expected with the same PHP, Composer, libzip, dependency lockfile, and source; ZIP compression implementations can differ across environments, so cross-toolchain byte identity is not claimed.

For release validation and deployment, extract the production ZIP first. Run WordPress.org Plugin Check and prepare the WordPress.org SVN submission from that extracted artifact, never from the development checkout.

## Rollback

- **Header policies:** open **Cerrojo Security Toolkit > Security headers**, then disable selected policies, use an individual control, or use the isolated **Disable all Cerrojo headers** action. Recheck the displayed state if a two-option operation reports a partial failure. Cerrojo immediately stops future emission for preferences that were disabled. HSTS may remain in browsers for up to 24 hours after its last received policy. Headers supplied by WordPress, another plugin, a cache, CDN, proxy, or web server remain unchanged. The exported server snippets are read-only text you copy to your server; Cerrojo writes no server configuration. **Verify headers** is read-only apart from storing its last result in the option `bastion_security_wp_security_headers_last_verification`, which you can delete to remove it.
- **File-editor lock:** open **Cerrojo Security Toolkit > Hardening** and disable it to stop Cerrojo from defining the constant on the next request; the preference is stored per site. Externally defined values remain unchanged, and without an external definition in `wp-config.php` the Cerrojo constant disappears when the plugin is disabled or deleted.
- **Login Protection:** open **Cerrojo Security Toolkit > Hardening** and disable it. Disabling advances the generation and invalidates prior temporary blocks; aggregate metrics remain. Use **Reset temporary blocks** to invalidate blocks without disabling or clearing metrics. Saving an empty trusted-proxy list clears the configured trusted ranges, after which forwarded headers are ignored from every peer.
- **XML-RPC Pingback Protection:** open **Cerrojo Security Toolkit > Hardening** and disable it. Cerrojo stops removing the two pingback methods and WordPress-filtered `X-Pingback` headers on later requests, but it cannot restore removals made by another component or headers outside `wp_headers`.
- **REST Route Controls:** open **Cerrojo Security Toolkit > REST API** and use the separate **Clear all REST Route Controls** action. This non-REST admin-post rollback does not load the catalog, so it remains available if catalog loading fails. Cerrojo stops blocking configured routes on later requests, but clearing its rules cannot restore behavior blocked by another component.
- **Plugin activity email alerts:** open **Cerrojo Security Toolkit > Hardening**, clear the enable checkbox, and save. Disabling preserves recipients and stops future attempts; already handed-off email cannot be recalled.
- **Administrator Account Alerts:** open **Cerrojo Security Toolkit > Hardening**, clear the enable checkbox, and save. Disabling preserves recipients and stops future attempts; it does not reverse account changes or recall handed-off email. Delete `bastion_security_wp_administrator_account_alerts` to remove this saved configuration.
- **URL Change Alerts:** open **Cerrojo Security Toolkit > Hardening**, clear the enable checkbox, and save. Disabling preserves recipients and stops future mail attempts; it does not roll back a WordPress URL update or recall handed-off email. Delete `bastion_security_wp_critical_settings_alerts` to remove this saved configuration.
- **File change tripwire:** open **Cerrojo Security Toolkit > File integrity**, clear the enable checkbox, and save. Disabling preserves recipients, clears the scheduled daily check, and stops future mail attempts; it cannot recall handed-off email. **Forget acknowledgements** makes every current change alert again, and **Capture a new baseline** replaces the stored baseline. Deselecting a surface stops watching it while its stored hashes are kept, so selecting it again reports what changed while it was off. The suspicious-code heuristic keeps no state of its own beyond the stored cycle result. Delete the `bastion_security_wp_file_integrity_alerts`, `bastion_security_wp_file_integrity_surfaces`, `bastion_security_wp_file_integrity_baseline`, and `bastion_security_wp_file_integrity_alert_result` options to remove the saved configuration completely.
- **Webhook channels:** open **Cerrojo Security Toolkit > Hardening** and clear the enable checkbox, leaving the channel textarea empty, then save: delivery stops while the stored channels are kept. Saving with at least one channel line replaces the whole list, and the separate acknowledged clear form erases every stored channel and disables delivery. Already handed-off requests cannot be recalled. **Send test** stores nothing. Delete `bastion_security_wp_webhook_channels` to remove this saved configuration completely.
- **Outdated software report:** a run changes nothing on the site and stores one snapshot in the option `bastion_security_wp_outdated_software_report`; delete that option to discard the last report. There is no scheduled task to clear.
- **Known vulnerability check:** a run changes nothing on the site and stores one snapshot in the non-autoloaded option `bastion_security_wp_known_vulnerabilities_snapshot`. The opt-in daily check stores its configuration and bounded alerted set in `bastion_security_wp_known_vulnerabilities_alerts`, records a failed alerted-set write after delivery in `bastion_security_wp_known_vulnerabilities_alert_result`, and clears its scheduled event when disabled from the panel or by the global rollback; deleting the plugin or deactivating it clears the schedule too. Delete the snapshot and alert options to discard the last check and alert state.
- **WordPress core checksum verification:** repairs, quarantines, deletes, and restores nothing. It stores one option, `bastion_security_wp_core_integrity_state`, holding the pass cursor and the findings accumulated in the current pass; delete that option to discard them, and the next run starts a fresh pass.
- **Send test email:** available in each of the five alert tools. It stores nothing, makes one mail attempt to the saved recipients, and cannot recall a message already handed to the mail transport.
- **Quick setup and global rollback:** the **Apply suggested safe configuration** action on the **Quick setup** card is reversible per control from each control's own panel or with the global rollback. The global rollback requires the acknowledgement checkbox and disables every Cerrojo control on this site: the four suggested controls, every optional header group, REST route blocks, the five alert tools it manages including the file change tripwire and the opt-in known-vulnerability daily check (whose scheduled event it clears), and webhook channels. Recipients, watched surfaces, baselines, stored results and metrics are kept, and no option is deleted. It never touches WordPress core, other files or other plugins. Both actions are capability and nonce gated and report per-outcome counts; a failed control keeps its prior state.
- **WP-CLI:** `wp cerrojo scan` and `wp cerrojo baseline --yes` mutate the same stored state as their panel equivalents (the tripwire cycle result and manifest, and the stored baseline for the selected surfaces). `wp cerrojo status` and `wp cerrojo headers` are read-only and write no option. The commands are only registered under WP-CLI and require the same WordPress state as the panels.
- **Plugin:** deactivate Cerrojo to remove its fourteen Site Health tests and future runtime enforcement and alert attempts. Plugin-owned configuration, metrics, and transient state remain in the database for later reactivation. Deleting the plugin runs its uninstall routine, which removes the twenty-seven options Cerrojo stores and, where the site keeps transients as options rows, the temporary login-protection blocks it created; it removes nothing it does not own. With a persistent object cache those blocks are cache entries and expire with their own timeout instead. The routine runs against the site WordPress is uninstalling the plugin from, and the plugin writes no network options. When another copy of the plugin is already loaded from a different directory, it removes nothing and reports it, because that state belongs to the running copy. Transient deletion is bounded to twenty statements of 500 rows plus one confirming statement, and reports when it stops there, which only happens with more than ten thousand matching temporary rows waiting at once.

Cerrojo creates no queue, audit-log, or filesystem state requiring cleanup. Its only scheduled tasks are the daily file change tripwire check and the daily known-vulnerability check, each registered only while its own opt-in setting is enabled and cleared when it is disabled, on deactivation and on uninstall. Login Protection transients are temporary and best-effort.

## License

GPL-2.0-or-later.
