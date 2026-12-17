# Release 0.9.4 — tripwire follow-ups

Patch release shipping the four file-change tripwire advisories from the v0.7 practical-utility reviews (feature document `odd/tasks/tripwire-followups.md`, S1-S9). Risk: item 2 (security) and item 3 (contract) for the stored result and manifest schemas; both the committed range review and the release commit review were assessed.

## Evidence

- Feature delivered through PR #20 (merged as `abe4aa9`); commits `03f4cf6` (refusal counts test), `82acc41` (result schema 5 with `cause`/`cause_surfaces`, panel and CLI reason), `30b5f6f` (manifest schema 5 recording the watched-surface selection, first-watch absorption), `15b443e` (uploads double-extension watch), `85375c3` (docs and catalogue).
- Native review of the range `b301a7b..85375c3` approved with the receipt burned (lineage `review-53565b40f632fed9`); five non-blocking advisories recorded as later work: walker derives the uploads rule from the directory basename while `enumerate()` keys on surface identity (theoretical today, the scanner hard-codes `<content>/uploads`), document the two coverage cases of the first-watch block, deduplicate the cause-surface normalization across admin and CLI, and drive the generic `scan_unavailable` fallback sentence from a test.
- Independent verification (`gentle-ai-verify`) returned holds on S3-S9 with no concrete defect; full suite 920 tests / 11591 assertions; `composer check` green; `msgfmt --check` clean with the committed `.mo` byte-identical to a fresh compile.
- Version bump PR #21 (commit `0.9.4` pins, changelog, catalogue header recompiled) merged to `master` as `a78908dd0fd30dcfeef1486b8be0eb979d315fa3`; master CI run 50122974898 green on all five jobs (test 8.1-8.4 and woocommerce-compatibility).
- GitHub release `v0.9.4` published from that run's artifact: `cerrojo-security-toolkit.zip`, 334,150 bytes, `sha256:6206d85503face61dd03c904b8f1dd51dce8226178583c166f7118cba675dc63`, 73 files, single `cerrojo-security-toolkit/` root, `Version: 0.9.4`, `Stable tag: 0.9.4`.
- WordPress.org SVN: `trunk` committed at r3875735 from the artifact (11 modified paths, no additions or deletions; 73/73 file parity before commit) and `tags/0.9.4` created at r3875736; `svn cat` shows `Version: 0.9.4` and `Stable tag: 0.9.4` on both.
- Public availability verified read-only: `api.wordpress.org` reports version 0.9.4, tested 7.2, requires 6.8; `downloads.wordpress.org/plugin/cerrojo-security-toolkit.0.9.4.zip` returns HTTP 200 (337,167 bytes after repackaging) with 73/73 files byte-identical to the CI artifact (the first GET right after the tag returned 404 while the CDN refreshed; HEAD and API had already reported 0.9.4).

## Log

- L1 (verbatim, user): "merge y la release"
