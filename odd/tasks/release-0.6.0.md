# Release 0.6.0 — preparation

The file change tripwire and the neutral Spanish catalogue are on `master` but no published version carries them: `Stable tag` still reads 0.5.0 and the changelog ends at that entry. This release makes the published artifact match what the repository already documents.

Risk: item 5 (delivery and release) — the tag, the GitHub release and the two WordPress.org SVN commits are the user's, and the SVN credentials are never handled by the agent.

## Specs

- S1 (verbatim, user): "ok dale" — prepare the 0.6.0 release after the tripwire work was pushed.
- S2 (decision, parent): 0.6.0 rather than 0.5.1, because the tripwire is a new capability and not a fix.
- S3 (constraint, provider): `svn commit` requires the site owner's WordPress.org credentials. The agent must never request, store or handle that password, so the SVN commits stay human-run.
- S4 (constraint, repository): the canonical artifact is the one CI builds, never a local build, and the SVN trunk and tag must be byte-identical to it.
- S5 (constraint, repository): the version lives in four places that must move together — the plugin header, `Stable tag`, the first changelog entry, and `WordPressOrgMetadataTest::EXPECTED_VERSION` plus its changelog-shape regex.
- S6 (scope): no changelog entry for any change that is not on `master` at this commit, no version bump of any dependency, no packaging change beyond what the tripwire already required.

## Tasks

- T1 — Author this document from the 0.5.0 release template. Route: parent.
- T2 — Move the four version pins to 0.6.0 and write the `= 0.6.0 =` changelog entry that states what the tripwire detects and what it does not. Route: parent.
- T3 — Run the full suite, syntax, `composer validate --strict`, `composer audit` and `package:verify`. Route: parent.
- T4 — Commit the release and push `master`, then observe CI on that commit. Route: parent (RDD is off for this clone by explicit user decision).
- T5 — Tag `v0.6.0` on the commit whose CI artifact was verified. Route: user, together with the publish.
- T6 — GitHub release with the CI artifact as the asset. Route: user, together with the tag.
- T7 — The two SVN commits (trunk, then the tag) and a read-only verification of the published state. Route: user for the commits, parent for the verification once the state exists.

## Progress and evidence

- T1: this document.
- T2: `cerrojo-security-toolkit.php:6`, `readme.txt:6`, the readme changelog head and `tests/Unit/WordPressOrgMetadataTest.php` moved to 0.6.0 together. The changelog entry covers the tripwire, its rotation and footprint limits, the watched-surface selection, the retry and acknowledgement rules, the wipe and unreadable-coverage behaviour, the Spanish catalogue and the REST exposure panel fix; it states no capability the code does not have.
- T3: full suite 573 tests / 5,705 assertions green; `tools/check-syntax.php` clean; `composer validate --strict` valid; `composer audit` no advisories; `package:verify` 9 tests / 900 assertions green, and the built archive carries 59 files with 0.6.0 in the header, in `Stable tag` and as the changelog head. The FAQ's "eighteen options" still matches `Uninstall::OPTIONS` (18 keys, all pinned by `UninstallTest`).

## Log

- L1 (verbatim, user): "ok dale" — prepare the 0.6.0 release so only the publish step is left.
- L2 (evidence, parent): `git log v0.5.0..HEAD` shows 40 commits, all of them the tripwire feature, its corrections, the Spanish catalogue and the REST exposure panel fix; the diff touches `src/Admin/FileIntegrityAdmin.php`, `src/FileIntegrityBaseline.php`, `src/FileIntegrityDelta.php`, `src/FileIntegrityScanner.php`, `src/Security/FileIntegrityAlertPolicy.php`, `src/Bootstrap.php`, `src/Uninstall.php`, `languages/*`, `README.md` and `readme.txt`.
- L3 (decision, parent): the release ships no native review receipt for `5070c96..91170e3`. That range was pushed with RDD disabled for this clone at the user's explicit decision, because the provider escalated the earlier lineage on an id mismatch (gentle-ai#6282) and the host relay's reviewer model exhausted its output budget twice without a verdict. The release does not claim a review it does not have.
- L4 (verbatim, user): "ejecuta tu los comandos" — after the user's own `git tag`/`git push` succeeded and the `gh release create` line failed in PowerShell (the `<notas>` placeholder was read as a redirection operator), the agent created the release with a real notes file and the verified CI artifact as its only asset. The two SVN commits then ran with the user's credentials, which the agent never handles.
- L5 (evidence, parent): published state — `trunk` `r3843508` and `tags/0.6.0` export byte-identical to the CI artifact; `downloads.wordpress.org` serves 0.6.0 with identical files; `api.wordpress.org` reports 0.6.0 with the requirements the header declares.
- T4: release commit `6298975`, pushed to `origin/master`. CI run `47211211084` concluded success on `test (8.1)`, `test (8.2)`, `test (8.3)`, `test (8.4)` and `woocommerce-compatibility`.
- T5: tag `v0.6.0` created on `6298975` and pushed by the user; local and `origin` both point at that commit. GitHub release `v0.6.0` published by the agent with the CI artifact as its only asset, not a draft and not a prerelease.
- T6 artifact: the CI artifact of run `47211211084`, `cerrojo-security-toolkit-6298975b3b08802839880233860236840ef094fd-1`, is `cerrojo-security-toolkit.zip`, 200180 bytes, `sha256:e0ece44707eba041b3c91b824db9ee30324ae110f84bff6bc927daff4cabd50f`, 59 entries with no directory entries, carrying 0.6.0 in the plugin header, `Stable tag` and the changelog head, and containing both `uninstall.php` and `languages/cerrojo-security-toolkit-es_ES.mo`. GitHub reports the same digest for the uploaded asset. A local build was never used: `PackagingTest` rebuilds `.build/` and deletes it first.
- T7: the user ran the two SVN commits after the agent staged the working copy from that same artifact (anonymous checkout of `trunk` at r3843501, mirrored, `svn add` for the nine new paths). `trunk` is `r3843508` and `tags/0.6.0` exists.
- Published state verified read-only: exporting `trunk` and `tags/0.6.0` gives 59 files each, byte-identical to the CI artifact and to each other, with 0.6.0 in the header and in `Stable tag`. `downloads.wordpress.org/plugin/cerrojo-security-toolkit.0.6.0.zip` returns HTTP 200, 202258 bytes, and its extracted 59 files are identical to the artifact file by file; the container hash differs (`07ac760d…`) because WordPress.org repackages. `api.wordpress.org` reports `version 0.6.0`, `requires 6.8`, `requires_php 8.1`, `last_updated 2026-12-03 22:44 GMT`.
- The directory reports `tested 7.1.5` while every copy of the readme, including the published download, says `Tested up to: 7.1.4`. The same discrepancy was observed and left unexplained for 0.5.0; it is on the directory side, not in this repository, and no local change is implied.
