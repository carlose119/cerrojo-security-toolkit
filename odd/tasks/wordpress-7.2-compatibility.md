# WordPress 7.2 compatibility — verified locally, declared

WordPress 7.2 is public (wordpress.org offers it as the upgrade) and the plugin now declares it. The compatibility was verified against the real 7.2 release on a local install and it passes; the hosted job runs the same assertions on every push, and at the time this record was written it had not yet run for 7.2. The section below states what that means and what is left unexercised.

Risk: item 3 (a compatibility claim is a contract the WordPress.org directory and the site owner consume) and item 5 (the CI pin decides what a release is verified against).

## Specs

- S1 (verbatim, user): "verifica compatibilidad del plugin con el WordPress 7.2" — establish compatibility, not move the declaration.
- S2 (decision, user, **superseded**): wait for 7.2.1 and bump mechanically. Superseded by S5.
- S5 (decision, user, supersedes S2): declare 7.2 now, accepting the guardrail change that costs, rather than waiting for a patch release.
- S6 (constraint): the declaration is a contract three places carry together — the readme header, the release archive the CI integration job installs, and the literal the smoke run asserts — and `CompatibilityDeclarationTest` fails if any one of them drifts from the header, so all of them move in one unit.
- S7 (constraint): relaxing the pattern to accept a two-part version must not make the guard accept nonsense. The pattern still requires at least `x.y`, and a value that is not a version must still fail.
- S3 (evidence, verifier): the verification ran the repository's own compatibility mechanism against the official archives; nothing in it was invented for this document.
- S4 (scope): no change to the plugin's runtime code, no change to any declaration site, no release. This document records the verification and the decision.

## Tasks

- T1 — Verify 7.2 with the repository's mechanism: control on 7.1.5, then 7.2, then API drift. Route: independent verifier. Done.
- T2 — Record the result and the decision here. Route: parent. Done.
- T3 — Declare `Tested up to: 7.2` across the six sites and relax the three declaration patterns to accept a two-part version, with the download pinned to `wordpress-7.2.zip` and its sha256. Route: worker. Done under S5.
- T4 — Remove the verifier's scratch directory once the process holding it exits. Route: parent, done for the subtree the verifier created.

## Progress and evidence

- T1, control on 7.1.5: the official archive passed the pinned `sha256`, `ArchiveValidator` reported `BASTION_ARCHIVE_OK` with no symlink entries, `InstallWordPress` reported `BASTION_WP_INSTALL_OK`, and `FixtureLifecycle verify`, `FixtureLifecycle activate`, `WordPressSmoke`, `WooCommerceRestInventory` and `UninstallSmoke` all exited 0. The environment was PHP 8.4.4, MariaDB 10.11.9, Windows.
- T1, 7.2: `wp-includes/version.php:19` reads `$wp_version = '7.2'`, the booted site reports `get_bloginfo('version') = 7.2`, and `wp_db_version` moved from `61833` to `64486`. Archive authenticity was checked against the official `wordpress.org/wordpress-7.2.zip.sha1` (`9f3496c6e1d8f6a7d7fe14fffaf9d67af2cb8e17`), and the file is 44,133,768 bytes over 4,704 entries.
- T1, 7.2 results: `ArchiveValidator` `BASTION_ARCHIVE_OK`, `InstallWordPress` `BASTION_WP_INSTALL_OK`, `FixtureLifecycle verify` exit 0, `FixtureLifecycle activate` exit 0 with the plugin active and no fatal, `WooCommerceRestInventory` `BASTION_WC_COMPAT_OK`, `UninstallSmoke` `BASTION_UNINSTALL_OK`. `WordPressSmoke.php` exits 255 at its pinned literal `'7.1.5'` (`Unexpected WordPress version.`) — the guard, not the plugin — and passes with the literal set to `7.2`.
- T1, deprecations: the workflow's default settings hide them because `wp_debug_mode()` lowers `error_reporting`, so the whole sequence was re-run for both versions with `WP_DEBUG`, `WP_DEBUG_DISPLAY` and `WP_DEBUG_LOG` on and fresh databases. Both produced identical output shapes, containing only WooCommerce-environment noise (`wp_woocommerce_attribute_taxonomies` and `wp_wc_webhooks` missing, plus the `_load_textdomain_just_in_time` notice). No deprecation, warning or error came from Cerrojo on either version, and none at activation.
- T1, API drift: of the 70 WordPress functions the plugin calls, all are defined in 7.2, none was removed, none changed signature, and none is marked `@deprecated`. All 18 hook names the plugin uses still fire there. Spot citations in the 7.2 tree: `wpdb::prepare` `wp-includes/class-wpdb.php:1485`, `wp_mail` `wp-includes/pluggable.php:195`, `wp_salt` `:2620`, `wp_schedule_event` `wp-includes/cron.php:257`, `get_transient` `wp-includes/option.php:1433`, `rest_get_server` `wp-includes/rest-api.php:647`, and the permission-callback dispatch at `wp-includes/rest-api/class-wp-rest-server.php:1459` that `RestExposureClassification` reasons about.
- T1, hosted run: hosted CI run `48704893814` on `56cbcf8` concluded success on `test (8.1)`-`(8.4)` and `woocommerce-compatibility`. The integration job installed WordPress 7.2 from the checksum-verified pinned archive, activated the plugin and passed the smoke asserting `7.2` on PHP 8.4 with MariaDB 11.4.7 and WooCommerce 11.0.1; the `test (8.1)`-`(8.3)` jobs run only the unit suite and did not exercise the install. Still unexercised: browser and proxy paths, and of the 13 registered Site Health diagnostics only registration was asserted. The local run was PHP 8.4.4, MariaDB 10.11.9, Windows.
- T2: the decision was S2 (wait for 7.2.1 and bump mechanically), and it was superseded before any bump by S5: 7.2 was declared immediately, with the declaration patterns relaxed to accept a two-part version so the patch-less release could be pinned (T3). The reason S2 existed stays true and is why the relaxation was needed: `https://downloads.wordpress.org/release/wordpress-7.2.0.zip` returns 404 — only `wordpress-7.2.zip` exists.
- T4: the verifier's databases (`bastion_verif_715`, `bastion_verif_72`, `bastion_dbg_715`, `bastion_dbg_72`) were dropped and 0 remain. Its scratch directory under the system temp dir is still held by a process and is pending removal.

## The bump when 7.2.1 ships

Six sites move together; a partial move is what the declaration test exists to catch.

1. `readme.txt` — `Tested up to: 7.2.1`
2. `.github/workflows/ci.yml` — the download URL `wordpress-7.2.1.zip` and `WP_SHA256` derived from the published `wordpress.org/wordpress-7.2.1.zip.sha1`, the same way `odd/tasks/wordpress-7.1.2-compatibility.md` derived its own
3. `tests/Integration/WordPressSmoke.php` — the literal `'7.2.1'`
4. `tests/Unit/WordPressOrgMetadataTest.php` — the asserted `Tested up to` value
5. `README.md` — the requirements list, the compatibility sentence, and the Development sentences that carry the tuple (the hosted-job sentence and the evidence sentence)
6. `openspec/config.yaml` — `wordpress_compatibility`

Sites that also carry a 7.2 literal but do not move with this bump:

- The workflow's exact grep of the smoke success marker in `.github/workflows/ci.yml`. It grepped `BASTION_WP_714_SMOKE_OK`, a 7.1.x-era name, until the marker was renamed to `BASTION_WP_SMOKE_OK`; a success marker must not encode a version (S4), so the name needs no edit on a bump and the version the smoke asserts moves only with item 3.
- The 0.6.1 changelog bullet in `readme.txt`, which is a historical record, not a declaration.
- The runtime compatibility bound in `src/SiteHealthDiagnostics.php` and its assertion in `tests/Unit/SiteHealthDiagnosticsTest.php`: runtime behavior tied to the compatibility target, which moves only if the runtime target itself changes, not with a 7.2.x patch bump.
- The example literals in `tests/Unit/CompatibilityDeclarationTest.php`, which are pattern fixtures, not declarations.

If a release is cut at the same time, `Version`, `Stable tag`, the first changelog entry and `EXPECTED_VERSION` move with them, per S5 of `odd/tasks/release-0.6.1.md`.

## Log

- L1 (verbatim, user): "verifica compatibilidad del plugin con el WordPress 7.2".
- L2 (verbatim, user, decision): the answer to the declaration question was to wait for 7.2.1 and bump mechanically.
- L3 (evidence, verifier): the two harness-only deviations it had to make live in its scratch copy and are worth knowing for the next run: `WordPressSmoke.php` and `UninstallSmoke.php` compare `realpath()` output (`C:\...`) against an `RUNNER_TEMP` path built with forward slashes, so both abort with `Invalid isolated WordPress fixture root.` on Windows by construction. Normalising separators in the scratch copies let them run. This is a harness portability gap, not a plugin finding, and CI on Linux never sees it.
- L4 (decision, parent): this record lives in the repository rather than in the session because the next person to ask "does it work on 7.2" needs the answer and the exact recipe, and because the decision not to declare is itself information.
- L5 (verbatim, user): "Coloca el Tested up to 7.2" — the opposite of L2, and taken as the later decision. S2 is superseded rather than deleted, so the record shows the reversal and its cause: the compatibility was proven, and the only reason to wait was mechanical convenience, which the user chose to spend instead.
- L6 (decision, parent): the version does not move with the declaration. `Version`, `Stable tag` and `EXPECTED_VERSION` stay at 0.6.1 because 0.6.1 is prepared and unpublished, so it can ship declaring 7.2; the changelog entry gains one bullet recording the verification instead of a new release entry.
