=== Cerrojo Security Toolkit ===
Contributors: carlose119
Tags: security, hardening, login security, security headers, rest api
Requires at least: 6.8
Tested up to: 7.2
Stable tag: 0.6.1
Requires PHP: 8.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Review security diagnostics and apply reversible WordPress hardening controls with explicit compatibility guidance.

== Description ==

Cerrojo Security Toolkit adds focused security diagnostics and reversible, opt-in controls under Tools > Cerrojo Security Toolkit.

Current tools include:

* Security posture diagnostics with links to native WordPress Site Health.
* A WordPress file-editor lock that defines DISALLOW_FILE_EDIT at runtime on single-site installs while the plugin is active, without editing wp-config.php or any other file.
* Best-effort login protection with temporary, progressive throttling.
* XML-RPC pingback protection that removes native inbound pingback methods and the WordPress-filtered X-Pingback header.
* Staged HTTP security header policies with baseline, optional groups, compatibility warnings, and rollback controls.
* Email alerts for supported plugin installation and activation events.
* Email alerts for supported administrator account lifecycle events.
* URL Change Alerts for supported successful local WordPress Address and Site Address updates.
* Selective REST API blocking by HTTP method and registered route template. Matching rules apply to all callers, including administrators and authenticated integrations.
* Structural REST exposure findings: each registered route handler is classified by its registered permission callback, including the routes with no effective check, plus a baseline diff of routes added, removed, or changed in exposure class since the baseline was captured. Cerrojo never invokes a permission callback to classify it.
* A file change tripwire: the executable files of plugins, mu-plugins and themes are compared against a stored baseline; files added, changed or removed are reported by email and in the panel until acknowledged.

Controls are designed to be reviewed, enabled, verified, and reversed individually. Coverage depends on the WordPress hooks and serving paths described in each tool. Login throttling is best-effort, email delivery depends on the site's mail transport, and headers must be verified at every cache, proxy, CDN, and origin edge.

Cerrojo Security Toolkit is not a web application firewall or malware scanner. It does not certify a site or guarantee complete protection. Use it as one layer in a broader security and recovery plan.

Saved settings remain until you change them or delete the plugin. Deactivation stops the plugin's runtime behavior but preserves its settings, metrics, and temporary state. Deleting the plugin runs a cleanup routine that removes the state Cerrojo stored, and nothing else.

== Installation ==

1. Upload the plugin files to `/wp-content/plugins/cerrojo-security-toolkit/`, or install the plugin through the WordPress Plugins screen.
2. Activate Cerrojo Security Toolkit through the Plugins screen.
3. Open Tools > Cerrojo Security Toolkit.
4. Review the diagnostics before enabling controls.
5. Enable one control at a time, verify site behavior and integrations, and keep an independent recovery path available.

== Frequently Asked Questions ==

= Does Cerrojo Security Toolkit guarantee that my site is secure? =

No. It provides diagnostics and bounded hardening controls. It is not a WAF, malware scanner, certification, or complete protection guarantee.

= Can I reverse the settings? =

Yes. The settings UI provides controls to disable or clear plugin-managed policies. Some effects outside WordPress, such as an HSTS policy already remembered by a browser or email already handed to a mail server, cannot be recalled immediately.

= Who is affected by a blocked REST route? =

Every caller whose request matches the selected HTTP method and registered route template. There are no administrator, capability, cookie, or Application Password exemptions.

= What does the file change tripwire watch? =

The tripwire is configured under Tools > Cerrojo Security Toolkit > File integrity. Watched surfaces are chosen with three checkboxes (plugins, mu-plugins, themes); a save that selects none is refused. It compares the PHP files under the selected surfaces with a stored baseline and reports files that are added, changed, or removed. One alert is attempted per change until that exact change is acknowledged; acknowledging tells Cerrojo you reviewed a change, it does not certify the file as safe, and the "Forget acknowledgements" command clears every acknowledgement, forgetting which changes were acknowledged: a file that changes again alerts again, and a change that the rolling reference already absorbed is not re-reported.

The honest limits: uploads, WordPress core files, and files the server serves as data rather than executes (`js`, `css`, `svg`) are not watched; Cerrojo never repairs, quarantines, or deletes anything and never uploads content. Every directory under a watched surface is enumerated, hidden ones included, so a payload dropped in `plugins/acme/.cache/shell.php` is watched code; the only exclusion is a directory that proves it is a version-control checkout by carrying the marker file its tool writes at the root (`HEAD` in `.git`, `wc.db` or `entries` in `.svn`, `requires` in `.hg`, `branch` in `.bzr`), which means naming a folder `.git` does not hide it, while a directory that carries the marker and also holds a payload is not enumerated. Every cycle enumerates all watched paths on the selected surfaces, so newly added and removed files are reported in the cycle they change; when every watched surface exists and enumerates no watched file at all, that empty enumeration is reported as a wipe — every stored entry of the watched surfaces is reported as removed and the panel says the surfaces enumerated no watched file — while the refusal-instead-of-a-comparison remains for a surface whose walk threw, a selected surface that is absent, and a scan that returns no path set. Deselecting a surface stops watching it: its changes are not detected while it is deselected, but its stored hashes are kept, so a change made while it was off is reported as a change or a removal at the first cycle after it is selected again. Content hashing rotates with a cursor: each cycle hashes a bounded slice of the watched files, continuing where the previous cycle stopped, so a content change is detected when that file's turn comes; a file's first turn only records its hash, and comparisons for that file start from the turn after it. The stored manifest keeps up to 10000 paths; beyond that, the delta is scoped to the paths the manifest can hold, movements of untrackable paths are never reported and never alerted, and the panel states how many watched paths cannot be tracked at that footprint. The panel states incomplete coverage, including files that could not be read, which are unverifiable rather than matching the baseline. A report with no findings is not proof that the site is clean. The stored baseline is signed with an HMAC-SHA256 keyed by the site's auth salt, which lives in wp-config.php and not in the database, so a stored baseline rewritten outside Cerrojo fails its check: a manifest written before signing reads as unsigned and one whose signature does not verify reads as tampered, and in both cases the cycle refuses to compare and does not overwrite the manifest, because re-capturing over an untrusted manifest would launder it. Each of those three states sends one mail per state rather than once per cycle, including a pre-signing manifest, because silence there would make a schema downgrade the cheapest way to stop the tripwire; that once-per-state property depends on the stored result being written, and a manifest whose shape cannot be validated at all is refused the same way instead of being re-seeded over. The panel states each state with the remedy, capture a new baseline. A capture carries a path's previous hash forward only from a manifest that verifies, so after an upgrade or a tamper the next full pass re-hashes the watched files. Two honest limits: on a site whose wp-config.php defines no salts WordPress generates that value and stores it in the database, so the signature then only guards against a rewrite by someone who cannot read the database, and changing the salts invalidates it, which the panel reports as a tamper; and deleting the stored manifest option is not covered at all, because the next cycle creates a baseline and reports nothing — which is why the panel states the baseline's capture date. Signing protects a rewrite, not a deletion. Delivery depends on the site's mail transport: an accepted message is not proven delivery, and a failed send is retried on the next cycle until the change is acknowledged. Because that delivery is not guaranteed, a cycle with findings while alerting is enabled also fires the WordPress action `cerrojo_security_toolkit_file_integrity_findings` once, delivered or not, with a single array holding `checked_at`, `recipients`, `delivered`, `findings`, `delta`, `coverage`, and `surfaces`, so a site can hand the same findings to a chat webhook, a log shipper, or a monitoring endpoint; a subscriber that throws changes neither the recorded outcome nor the pending retries, and a cycle with no findings dispatches nothing. A failed send does not freeze the rotation either: the manifest still rolls and each cycle still hashes its next slice, the undelivered findings are kept in the stored result as a pending list (bounded at 50 and deduplicated by fingerprint), every cycle attempts them again until they are delivered or acknowledged, and a delivered cycle leaves nothing pending.

= What do URL Change Alerts observe? =

URL Change Alerts are independently opt-in under Tools > Cerrojo Security Toolkit > Hardening. Enable the tool, enter one to 50 valid recipient addresses separated by commas or new lines, and save. There is no administrator-email fallback and no reuse of recipients from another alert tool. Disabling preserves recipients for a later re-enable.

The tool observes only successful update_option_home and update_option_siteurl hooks for the existing home and siteurl settings in the current local-blog context. They are separate settings, so each successful update is a separate event. It does not observe option additions, deletions, network options, direct SQL or file changes, or scheduled scans, and it does not switch sites or fan out on multisite.

A changed raw string is observed even when redaction or truncation makes the displayed references identical. Displayed values remove user information, query strings, and fragments; invalid values are Unavailable. Paths are retained when available and may be sensitive. Cerrojo makes one plain-text wp_mail attempt per recipient; an attempt is not delivery. Cerrojo keeps and shows only the observed result of the most recent attempt, with its recorded date, and overwrites it on the next attempt; there is no attempt history and no attempt counter. Mail failures do not block a WordPress update or trigger automatic rollback.

= Is the interface available in Spanish? =

Yes. Cerrojo ships a neutral Spanish (es_ES) catalogue inside the plugin, and WordPress loads it on a site set to that locale. On any other Spanish locale, a translation served by WordPress.org takes precedence when one exists, so the bundled catalogue is a fallback rather than an override. Every string the interface and the alert emails pass through the plugin text domain is translated, while the values inside a message (a plugin name, a site address, a login) are site data and are reported as stored; a string that states a limit states the same limit in Spanish. Changing a panel string requires regenerating the template with php tools/make-pot.php and recompiling the catalogue with msgfmt.

= Does uninstalling remove saved data? =

Yes. Deleting the plugin runs a cleanup routine that removes the eighteen options Cerrojo stores: its tool configuration, its login-protection metrics, the last observed alert result of each alert tool, and the REST surface and file-integrity baselines. It also removes the temporary login-protection blocks Cerrojo created, when the site stores transients as options rows. On a site with a persistent object cache those blocks are cache entries rather than options rows, so they are not removed and expire with their own timeout, which is at most 30 minutes. The transient deletion is bounded: at most twenty statements of 500 rows plus one confirming statement, and it reports when it stops there, a case only reachable when more than ten thousand matching temporary rows are waiting at once. Nothing else is removed, because the routine only deletes keys Cerrojo owns. It runs against the site WordPress is uninstalling the plugin from, and the plugin writes no network options. When another copy of the plugin is already loaded from a different directory, the routine removes nothing and reports it, because that state belongs to the copy that is running. Deactivating the plugin keeps all of this so a later reactivation finds its configuration intact.

== Changelog ==

= 0.6.1 =

* Hardened the file change tripwire. A baseline is now signed, and the tripwire refuses to compare against one it cannot authenticate: a baseline that was edited by hand, or one written by a version of the plugin that did not sign, is reported once by email and in the panel instead of being compared and instead of being silently re-captured, because re-capturing would launder an attacker's edit into a trusted snapshot. The signing key is the site's own authentication salt, which lives in `wp-config.php` rather than in the database. On a site whose configuration defines no salts, WordPress generates that value and stores it in the database, so on that site the signature only guards against a rewrite by someone who cannot read it.
* Upgrading a site that already had a baseline: the first check cycle after the update reports the existing unsigned baseline once and compares nothing. Capture a baseline from the tools page to start comparing again. This happens once, not once per cycle.
* Hidden directories are enumerated. The previous walk skipped every path that began with a dot, which excluded a plugin directory named with a leading dot from the watch; now only a directory that proves it is a version control checkout (`.git`, `.svn`, `.hg`, `.bzr`, each recognised by its own marker file) is skipped.
* The watched executable extensions now include `pht`, `phtm`, `phps`, `phar`, `htaccess` and `ini`, which decide whether a file executes or how a directory is served. `js`, `css` and `svg` stay out on purpose: they do not execute, and watching them would spend the hashing budget on data.
* Added the `cerrojo_security_toolkit_file_integrity_findings` action, which fires on every cycle that produced findings, with the cycle result, even when the email could not be sent. A subscriber that throws does not break the cycle or suppress the email.
* The plugin activity, administrator account and URL change alert emails are translated: their subjects and body labels now follow the site locale, so a site running the bundled Spanish catalogue receives them in Spanish. Values inside a message, such as a plugin name or a site address, are reported as the site stores them.
* Fixed the tripwire baseline's age, which the panel rendered as a date that was never stored, and an unreadable baseline, which was treated as absent and therefore re-captured without a word.
* Declared and verified compatibility with WordPress 7.2: the compatibility target and the hosted integration fixture now declare and install WordPress 7.2, and a real 7.2 install was exercised on PHP 8.4 with MariaDB 11.4.7 in CI and locally on PHP 8.4.4 with MariaDB 10.11.9, through plugin activation, the full integration script set, and a deprecation-aware check that surfaced none from this plugin.

= 0.6.0 =

* Added the file change tripwire: it keeps a baseline of the code files under the selected surfaces (plugins, mu-plugins and themes), compares it on a scheduled check and reports files that were added, changed or removed, by email and in a section of the tools page. It never writes, moves, deletes or repairs a watched file, and it is a tripwire, not an integrity guarantee.
* Paths that appear or vanish are reported on the cycle they change. Content hashing rotates: each cycle hashes a bounded slice and continues after a stored cursor, so a file's content change is detected at that file's next turn, and a full pass over a large site takes several cycles. The panel states how many files were hashed, how many remain before a full pass, and that limit.
* The watched surfaces are chosen with checkboxes, at least one. A deselected surface is not enumerated or compared and its stored hashes are kept, so a change made while it was deselected is reported when it is turned back on. Disabling alerting is never blocked by the selection.
* A change alerts once. An undelivered alert is kept and retried on every cycle until it is delivered or acknowledged, and clearing the acknowledgements re-arms only changes the rolling baseline has not already absorbed.
* Coverage is stated honestly: an unreadable surface, a capture that cannot enumerate, or a watched set beyond the stored footprint bound is reported as unverifiable or bounded coverage instead of a clean result, and a total wipe of the watched surfaces is reported as removals rather than as an empty but healthy capture.
* Added a neutral Spanish translation for the whole plugin, shipped in the package and loaded automatically for `es_ES` sites.
* Fixed the REST exposure panel, which `Bootstrap` never constructed and therefore never rendered.

= 0.5.0 =

* Added uninstall cleanup: deleting the plugin removes the fourteen options it stores. That covers every tool configuration, the login-protection metrics, the last observed alert result of each alert tool and the REST surface baseline, together with the temporary login-protection blocks the plugin created.
* The cleanup removes nothing it does not own. It deletes the temporary blocks with an escaped, case-sensitive comparison the database cannot widen by collation, in bounded batches, and it leaves neighbouring options of any name alone.
* The cleanup reports what it could not finish, through `error_log()` and `wp_trigger_error()`, instead of passing as a clean uninstall. Deleting a duplicate copy of the plugin removes nothing and reports which copy owns the state, because that state belongs to the copy that is running.
* Deactivating the plugin still preserves all of it, so a later reactivation finds its configuration intact.

= 0.4.0 =

* Added structural REST exposure findings to the REST inventory: every registered handler is classified by its registered permission callback as having no effective check, as `__return_true`, as `__return_false`, or as unknown, and the counts are reported without invoking any callback.
* Added a REST surface baseline and diff on the REST API tab, showing routes added, removed, or changed in exposure class since the baseline, with explicit capture and clear actions.
* Added the observed result of the most recent alert send cycle to the three alert tools, stating whether the mail transport accepted the message, did not accept it, or raised an error, without claiming delivery.
* Clarified that the file-editor lock defines DISALLOW_FILE_EDIT at runtime rather than only storing a preference.

= 0.3.1 =

* Raised the published compatibility declaration to WordPress 7.1.4 and pinned the hosted integration fixture to that release.
* Verified integration smoke on WordPress 7.1.4 with PHP 8.4.

= 0.3.0 =

* Added a read-only debug-display diagnostic.
* Expanded runtime compatibility reporting to include WordPress 7.1.
* Verified integration smoke on WordPress 7.1.2 with PHP 8.4.

= 0.2.2 =

* Includes URL Change Alerts, which have been available on master since 0.2.1.
* Sanitized nonce input, scoped enqueued admin CSS, and replaced URL parsing with wp_parse_url().
* Renamed the plugin entrypoint and packaged plugin assets. Existing installations may need reactivation after the entrypoint rename.

= 0.2.1 =

* Corrected the public name, text domain, and package slug to avoid an existing WordPress update identity collision.

= 0.2.0 =

* Added an actionable security dashboard and staged HTTP security header policies.
* Added login protection and XML-RPC pingback protection.
* Added plugin activity and administrator account alerts.
* Added selective REST API blocking by HTTP method and registered route template.
* Improved WordPress.org packaging and directory compliance.

= 0.1.0 =

* Initial release.
