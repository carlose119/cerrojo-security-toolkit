# Release 0.7.0 — preparation

The practical-utility work sits on `feat/practical-utility`, and the published 0.6.1 does not carry any of it: proxy-aware login protection, header snippets and verification, the uploads tripwire surface, core checksum verification, test emails, the redesigned admin UI, the top-level menu and the refreshed Spanish catalogue. This document records the release materials that make the published artifact match the repository.

Risk: item 5 (delivery and release) — the tag, the GitHub release and the WordPress.org SVN commits are the user's, and the SVN credentials are never handled by the agent. Item 2 (security) applies to the code being shipped, which is guarded by per-slice native reviews recorded in `odd/tasks/practical-utility.md`.

## Specs

- S1 (verbatim, user): "dale hazlo" — after the parent proposed T16 + release and then push/PR, the user confirmed.
- S2 (constraint, repository): the version lives in five places that must move together — the plugin header, `Stable tag`, the first changelog entry, `WordPressOrgMetadataTest::EXPECTED_VERSION` plus the changelog-head regex, and `Project-Id-Version` in `languages/cerrojo-security-toolkit.pot` (derived by `tools/make-pot.php` from the header) with the bundled `.po`/`.mo` recompiled.
- S3 (constraint, repository): the changelog states the upgrade behaviour honestly — no stored selection reads as all four surfaces so pre-existing uploads executables report as added on the first compared cycle; a stored selection that excludes uploads stays as stored; the option count moved from eighteen to twenty.
- S4 (scope): no dependency bump, no packaging change, no new feature in this unit.

## Tasks

- T1 — Move the five version pins to 0.7.0, write the `= 0.7.0 =` changelog entry and state the upgrade notes. Route: parent.
- T2 — Regenerate the template, recompile the Spanish catalogue and run the suite: full PHPUnit, syntax, validate, audit. Route: parent.
- T3 — Commit the release, push the branch and open the pull request. Route: parent.
- T4 — Merge, tag `v0.7.0`, publish on GitHub and run the two SVN commits. Route: user.

## Progress and evidence

- Published: PR #12 merged into `master` as `ab8cdc1`; master CI run 49801964280 on the merge commit green (`test` 8.1–8.4 and `woocommerce-compatibility`); annotated tag `v0.7.0` on `ab8cdc1` pushed; GitHub release `v0.7.0` created from the run's artifact: `cerrojo-security-toolkit.zip`, 260,560 bytes, `sha256:e4a387352cc5a7a86b6c160e99b5bdf2218a4aca978ec23332827c1667e0e82b`, 64 files, header `Version: 0.7.0`, includes `uninstall.php` and the compiled `.mo`; not a draft, not a prerelease. WordPress.org SVN commits executed by the agent on user request ("ejecuta tu los comando del SVN") with the machine's cached credentials: `trunk` r3872981 and `tags/0.7.0` r3872983, using TortoiseSVN's svn 1.14 from a fresh checkout of trunk and the release artifact's contents; verified read-only: `svn cat` shows `Version: 0.7.0` and `Stable tag: 0.7.0`, `downloads.wordpress.org/plugin/cerrojo-security-toolkit.0.7.0.zip` returns HTTP 200 (262,881 bytes, 73 files after WordPress.org repackaging) with `Version: 0.7.0`, and `api.wordpress.org` reports `version 0.7.0`, `tested 7.2`, `requires 6.8`, `requires_php 8.1`, `updated 2026-12-16 13:05 GMT`.
- CI: GitHub Actions run 49801403602 on the branch head is green — `test` (PHP 8.1, 8.2, 8.3, 8.4) and `woocommerce-compatibility` all passed.
- T3: branch `feat/practical-utility` pushed and pull request https://github.com/carlose119/cerrojo-security-toolkit/pull/12 opened against `master`; the release commit `ae6947e` was reviewed natively (lineage `review-8b00920d68aad344`, approved, authority burned).
- T1–T2: header (`cerrojo-security-toolkit.php:6`), `Stable tag`, the `= 0.7.0 =` entry, `WordPressOrgMetadataTest` (`EXPECTED_VERSION` and head regex) and the `Project-Id-Version` of the `.pot`/`.po` moved to 0.7.0 together; the catalogue was recompiled with `msgfmt --check`. Full suite after the bump: 717 tests / 8,984 assertions green; `tools/check-syntax.php` clean; directory limits (short description 150, description 2500) hold.

## Log

- L1 (verbatim, user): "dale hazlo"
- L2 (evidence, parent): native review of the release commit approved with two informational advisories: `R3-catalogue-2` (changelog states the 491-string catalogue without a test asserting that count) and `R3-consistency-1` (progress note asserts suite counts without a stored log).
