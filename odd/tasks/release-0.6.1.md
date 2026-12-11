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
- T2: `cerrojo-security-toolkit.php:6`, `readme.txt` `Stable tag`, the readme changelog head and `tests/Unit/WordPressOrgMetadataTest.php` (`EXPECTED_VERSION` and the head regex) moved to 0.6.1 together. The entry covers the hidden-directory walk, the signed baseline and its refusal states, the watched executable extensions, the findings action and the translated alert emails, and it states the upgrade behaviour: the first cycle after upgrading reports the pre-signing baseline once and compares nothing until a baseline is captured again. Two clauses were corrected after verification (L6): the entry claimed the panel states the salt limit and the reason a checkout is skipped, and the panel states neither, so both sentences now state the limit and the rule themselves. A fifth pin, the one `tools/make-pot.php` derives from the header, was stale at 0.6.0 and is regenerated.
- T3: suite 598 tests / 6143 assertions green after the verification fixes and the template guard; `tools/check-syntax.php` clean; `composer validate --strict` valid; `composer audit` no advisories; `PackagingTest` 9 tests / 900 assertions green; `tools/build.php` produced 59 files carrying 0.6.1 in the header, in `Stable tag` and as the changelog head, with `uninstall.php` and the `.mo` inside.
- T4: release commit `da8d808`, branch renamed from `feature/tripwire-hardening` to `fix/tripwire-hardening` to match the repository's branch convention, pushed, and pull request https://github.com/carlose119/cerrojo-security-toolkit/pull/5 opened against `master`.

## Log

- L1 (verbatim, user): "ok dale, luego seguimos con los otros puntos".
- L2 (evidence, parent): the branch held six commits over `master` when the release was prepared — `9ff0b70` (hidden directories and watched extensions), `52cfb68` (signed baseline, refusal states, findings action, translated tripwire email), `6c77735` (documentation), `f5df08c` (the three remaining alert emails translated), `74f9b2e` (unused constant and stale docblock) and `da8d808` (this release). Suite at `74f9b2e`: 596 tests, 6139 assertions, green.
- L3 (decision, parent): the release is prepared on the feature branch and delivered as a pull request, not pushed straight to `master`. The previous release commit went to `master` directly because nothing else was in flight; here a review surface is worth the extra step.
- L4 (decision, parent): one pull request rather than chained slices. The branch is 1985 changed lines, above the ~400-line advisory, but the six commits are already coherent work units, so the PR body gives the reviewer a commit-by-commit reading order instead of re-cutting history that exists. Most of the volume is tests and the regenerated catalogue.
- T4: release commit `da8d808`, branch renamed from `feature/tripwire-hardening` to `fix/tripwire-hardening` to match the repository's branch convention, pushed, and pull request https://github.com/carlose119/cerrojo-security-toolkit/pull/5 opened against `master` with the version pins, the changelog entry and this document in it.
- T3: see Progress and evidence.
- T5 is the owner's: merge, tag `v0.6.1`, GitHub release from the CI artifact and the two SVN commits. Nothing is published while this document says so.
- L5 (verification, independent): `gentle-ai-verify` over `master...HEAD` returned C4 (suite and checks), C5 (package), C6 (nothing published) and C7 (document honesty) holding, and found defects in C1, C2 and C3. All are fixed in the commit that follows this entry:
  - The translation template still named 0.6.0. It is a fifth version pin that no release step names explicitly, because `tools/make-pot.php` derives `Project-Id-Version` from the plugin header. Regenerated to 0.6.1, the `.po` header (stale at 0.5.0) corrected with it, and `TranslationCatalogueTest::testTheTemplateNamesTheCurrentVersion` now fails any bump that forgets the template.
  - Two changelog clauses attributed statements to the panel that no panel string makes: the salt limit and the reason a version-control checkout is skipped. Both sentences now state the limit and the rule themselves instead of claiming a panel line that does not exist. S4 is why this matters: the entry may not promise a capability the code lacks.
  - `FileIntegrityAdmin` told the operator that non-PHP files are not watched, false since `htaccess` and `ini` entered the watched set; the sentence and its Spanish translation are corrected.
  - Six `Unavailable` literals in `AdministratorAccountAlertPolicy` and `CriticalSettingsAlertPolicy` stayed in English, so a Spanish site read "Target login: Unavailable" and a redacted URL read the same. They now go through the text domain.
  - The verifier also corrected this verification task, not the code: `vendor/` must ship, because the plugin requires `vendor/autoload.php`; its absence would be the defect.
- L6 (incident, parent): while adding the corrected admin string to the catalogue, a helper script that still carried the previous 29-entry map appended 30 blocks, duplicating 29 msgids. Detected immediately by `msgfmt`, repaired by deduplicating on msgid and keeping the first occurrence, and the end state is verified as 402 translated messages, 0 untranslated, 0 fuzzy, 0 obsolete. No duplicate reached a commit.
- L7 (evidence, parent): CI run `47981296575` on this branch concluded success on `test (8.1)`, `test (8.2)`, `test (8.3)`, `test (8.4)` and `woocommerce-compatibility` before the verification fixes; CI run `47983528577` repeated that success on the corrected head `da71c2c`, and CI run `47988106609` on `192442e` — the head carrying the fixes, the template guard and this record — is the one to publish from. This document does not record the CI result of the commit that records it; that would be a claim observed after the fact, and the publish step reads the run for whatever head is merged.
- L8 (verification, independent, second round): `gentle-ai-verify` re-audited the four fixes at `da71c2c` and returned D1-D6 holding, including the guard test observed RED with the header bumped to 0.6.2 and GREEN after restoring, `msgmerge` idempotence (regenerating leaves the template byte-identical), the packaged template naming 0.6.1, and the refusal states re-probed. Two non-blocking advisories: the version guard dumped the whole 59 KB template on failure, and lower-case `unavailable` fallbacks in `src/PluginUpdateCompatibility.php:222-224,268` are display strings outside this release's scope.
- L9 (decision, parent): the round suggested two regression tests. The template comparison was added (`MakePotTest::testTheCommittedTemplateMatchesAFreshExtraction`), because nothing tied the committed template to the tree and the stale version pin was one instance of that class; the version guard now compares the single pinned line instead of the whole file. The other suggestion, a test asserting that a literal sits inside `__()` and that a changelog sentence is absent, was rejected: it asserts how the source is written rather than what the code does, and a rename would fail it while changing nothing.
- L10 (discovery, parent): the built package embeds the build commit in `vendor/composer/installed.php` (`reference`), so a local build is not byte-identical to the CI artifact even with identical content, and two builds of different commits never match. S4 already says the canonical artifact is the one CI builds; this is the mechanism behind it, and it means byte-identity is only claimable per commit, never across them. The package publishes no `tests/`, so a test-only commit cannot alter what ships.
