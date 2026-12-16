# Release 0.8.0 — preparation

The v0.8 detection and channels work sits on `feat/v0.8-detection-channels`: webhook channels, suspicious-code heuristic signals, the outdated software report, docs and the Spanish catalogue. This document records the release materials that make the published artifact match the repository.

Risk: item 5 (delivery and release) — the tag, GitHub release and WordPress.org SVN commits follow the user's release precedent; item 2 applies to the code being shipped, guarded by per-slice native reviews recorded in `odd/tasks/detection-channels.md`.

## Specs

- S1 (verbatim, user): "ya cambie el perfil, reintenta" — after the reviewer profile change, continue v0.8 through review, release and pull request.
- S2 (constraint, repository): the version lives in five places that move together — the plugin header, `Stable tag`, the first changelog entry, `WordPressOrgMetadataTest::EXPECTED_VERSION` plus the changelog-head regex, and `Project-Id-Version` in `.pot`/`.po` with the `.mo` recompiled.
- S3 (constraint, repository): the changelog states every new capability and its limits honestly (2xx is not delivery proof, unknown is never up to date, signals are not malware detection, twenty-two options after uninstall).
- S4 (scope): no feature beyond v0.8 in this unit.

## Tasks

- T1 — Move the five version pins to 0.8.0, write the `= 0.8.0 =` changelog entry, regenerate the template (line refs after the slice-3 correction) and recompile the `.mo`. Route: parent.
- T2 — Full checks: PHPUnit, syntax, `composer validate --strict`, `composer audit`, packaging inside the suite. Route: parent.
- T3 — Native review of the release commit, then push, pull request, CI, merge, tag, GitHub release and WordPress.org SVN as in 0.7.0. Route: parent.

## Progress and evidence

- T3: PR #13 merged into `master` as `ec18973`; master CI run 49865905675 green (`test` 8.1–8.4 and `woocommerce-compatibility`); annotated tag `v0.8.0` on `ec18973` pushed; GitHub release `v0.8.0` created from the run's artifact: `cerrojo-security-toolkit.zip`, 300,623 bytes, `sha256:789b8e99f1d74fba33a12993d2f53f9911c7800e79d378467519417e44cb69fd`, 70 files, header `Version: 0.8.0`, includes `uninstall.php` and the compiled `.mo`; not a draft, not a prerelease. WordPress.org SVN executed by the agent on the user's instruction: `trunk` r3873565 and `tags/0.8.0` r3873566, verified with `svn cat` showing `Version: 0.8.0` and `Stable tag: 0.8.0`. Public availability verified read-only: `downloads.wordpress.org/plugin/cerrojo-security-toolkit.0.8.0.zip` returns HTTP 200 (303,163 bytes, 79 files after WordPress.org repackaging) with `Version: 0.8.0`, and `api.wordpress.org` reports `version 0.8.0`, `tested 7.2`, `updated 2026-12-16 18:01 GMT`. The GitHub push initially required rewriting the webhook test fixtures (Slack/Discord/Telegram-secret-shaped placeholders neutralized) and re-reviewing the rewritten candidates; all were approved or assessed not-due before the push.
- T1: header, `Stable tag`, changelog, metadata test pins and `.pot`/`.po` headers moved to 0.8.0; template regenerated (msgids unchanged after the correction, line refs refreshed) and `.mo` recompiled with `msgfmt --check`. Full suite: 819 tests / 10,292 assertions green.

## Log

- L1 (verbatim, user): "ya cambie el perfil, reintenta"
