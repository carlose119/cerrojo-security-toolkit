# Release 0.9.0 — preparation

The v0.9 automation work sits on `feat/v0.9-automation`: multisite support for the file-editor lock, the WP-CLI surface, Quick setup with global rollback, docs and the Spanish catalogue. This document records the release materials that make the published artifact match the repository.

Risk: item 5 (delivery and release) — tag, GitHub release and WordPress.org SVN commits; item 2 applies to the shipped code, guarded by the per-slice native reviews recorded in `odd/tasks/automation.md`.

## Specs

- S1 (verbatim, user): "inicia" — continue the approved roadmap with v0.9.
- S2 (constraint, repository): the version lives in five places that move together — plugin header, `Stable tag`, first changelog entry, `WordPressOrgMetadataTest::EXPECTED_VERSION` plus the changelog-head regex, and `Project-Id-Version` in `.pot`/`.po` with the `.mo` recompiled.
- S3 (constraint, repository): the changelog states every new capability and its limits honestly; no new stored options were added (uninstall still removes twenty-two options).
- S4 (scope): no feature beyond v0.9 in this unit.

## Tasks

- T1 — Move the five version pins to 0.9.0, write the `= 0.9.0 =` changelog entry, regenerate the template and recompile the `.mo`. Route: parent.
- T2 — Full checks: PHPUnit, syntax, `composer validate --strict`, `composer audit`, packaging inside the suite. Route: parent.
- T3 — Native review of the release commit, then push, pull request, CI, merge, tag, GitHub release and WordPress.org SVN as in 0.7.0 and 0.8.0. Route: parent.

## Progress and evidence

- T3: PR #14 merged into `master` as `f39af05`; master CI run 49876427455 green; annotated tag `v0.9.0` on `f39af05` pushed; GitHub release `v0.9.0` created from the run's artifact: `cerrojo-security-toolkit.zip`, 319,053 bytes, `sha256:bc599aa3e5a7d71b29144157a110023836cef359b59527decefc55d518f2a4b0`, 73 files, header `Version: 0.9.0`; not a draft, not a prerelease. WordPress.org SVN executed by the agent: `trunk` r3873638 and `tags/0.9.0` r3873639, verified with `svn cat` showing `Version: 0.9.0` and `Stable tag: 0.9.0`. Public availability verified read-only: `downloads.wordpress.org/plugin/cerrojo-security-toolkit.0.9.0.zip` returns HTTP 200 (321,847 bytes after WordPress.org repackaging) with `Version: 0.9.0`, and `api.wordpress.org` reports `version 0.9.0`, `tested 7.2`, `updated 2026-12-16 18:52 GMT`.
- T1: header, `Stable tag`, changelog, metadata test pins and `.pot`/`.po` headers moved to 0.9.0; template regenerated and `.mo` recompiled with `msgfmt --check`. Full suite: 864 tests / 10,968 assertions green.

## Log

- L1 (verbatim, user): "inicia"
