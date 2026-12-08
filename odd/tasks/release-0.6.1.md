# Release 0.6.1 — preparation

The tripwire hardening sits on `feature/tripwire-hardening` and the published 0.6.0 still carries the defects it fixes: a dot-directory walker that skipped every hidden directory, an unsigned baseline whose age the panel reported as a date, and a degraded manifest that silenced the alarm. This release makes the published artifact match the repository.

Risk: item 5 (delivery and release) — the tag, the GitHub release and the two WordPress.org SVN commits are the user's, and the SVN credentials are never handled by the agent. Item 2 (security) applies to the code being shipped, which is guarded by two independent verification rounds recorded in the feature log; this document inherits that verdict rather than replacing it.

## Specs

- S1 (verbatim, user): "ok dale, luego seguimos con los otros puntos" — ship the hardening as a release; the remaining technical debt is a later conversation.
- S2 (decision, parent): 0.6.1 rather than 0.7.0. The new findings action is an integration point, not a capability of the tool, and the baseline format change migrates by itself, so the release is hardening plus an upgrade note, not a feature.
- S3 (constraint, repository): the version lives in four places that must move together — the plugin header, `Stable tag`, the first changelog entry, and `WordPressOrgMetadataTest::EXPECTED_VERSION` plus the changelog-head regex.
- S4 (constraint, repository): the changelog states what the tripwire detects and what it does not, and it states no capability the code does not have.
- S5 (constraint, provider): `svn commit` and the `v0.6.1` tag need the site owner; the agent stops before publishing and reports what is ready.
- S6 (scope): no changelog entry for anything not on this branch, no dependency bump, no packaging change, no new feature.

## Tasks

- T1 — Author this document. Route: parent.
- T2 — Move the four version pins to 0.6.1 and write the `= 0.6.1 =` entry, including the upgrade note for a pre-signing baseline. Route: parent.
- T3 — Run the full suite, syntax, `composer validate --strict`, `composer audit` and `package:verify`. Route: parent.
- T4 — Commit the release, push the branch and open the pull request. Route: parent.
- T5 — Merge, tag `v0.6.1`, publish on GitHub and run the two SVN commits. Route: user.

## Progress and evidence

- T1: this document.
- T2: `cerrojo-security-toolkit.php:6`, `readme.txt` `Stable tag`, the readme changelog head and `tests/Unit/WordPressOrgMetadataTest.php` (`EXPECTED_VERSION` and the head regex) moved to 0.6.1 together. The entry covers the hidden-directory walk, the signed baseline and its refusal states, the watched executable extensions, the findings action and the translated alert emails, and it states the upgrade behaviour: the first cycle after upgrading reports the pre-signing baseline once and compares nothing until a baseline is captured again.

## Log

- L1 (verbatim, user): "ok dale, luego seguimos con los otros puntos".
- L2 (evidence, parent): the branch holds five commits over `master` — `9ff0b70` (hidden directories and watched extensions), `52cfb68` (signed baseline, refusal states, findings action, translated tripwire email), `6c77735` (documentation), `f5df08c` (the three remaining alert emails translated) and `74f9b2e` (unused constant and stale docblock). Suite at `74f9b2e`: 596 tests, 6139 assertions, green.
- L3 (decision, parent): the release is prepared on the feature branch and delivered as a pull request, not pushed straight to `master`. The previous release commit went to `master` directly because nothing else was in flight; here a review surface is worth the extra step.
