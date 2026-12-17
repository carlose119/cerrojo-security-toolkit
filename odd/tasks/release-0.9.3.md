# Release 0.9.3 — concurrency and diagnosis

Patch release: the webhook last-delivery record is written against a fresh re-read of the stored configuration, core checksum verification gained an add_option ownership lock with a 600-second staleness recovery, the core panel now reports `manifest_not_served` as its own cause when WordPress.org publishes no manifest for the exact version and locale, and the lock option joins the uninstall inventory. Risk: item 2 (security) for the shipped code; reviews recorded per slice.

## Evidence

- Slices on `fix/advisory-race-lock`: `0d00d2b`/amended `150a8352` (webhook fresh record + ownership lock; reviews `review-538cbb25e1e78ceb`, `review-c515004ecab5455b`), `8d99532` uninstall, `9ede030` manifest_not_served, `778c4b2` docs.
- Published: PR #17 merged to `master` as `86e4f60` (CI run 50053117902 green incl. woocommerce-compatibility, which had failed externally on Docker Hub in the previous release); PR #18 (version bump, release commit `6f85844`) merged as `af7251d`; master CI run 50055547061 green; tag `v0.9.3` on `af7251d`; GitHub release `v0.9.3` from that run's artifact: `cerrojo-security-toolkit.zip`, 329,652 bytes, `sha256:619836e208e6b830db959315829fbc096f46f85e46933707bcabca454e4405a5`, 73 files, `Version: 0.9.3`; WordPress.org SVN `trunk` r3875086 and `tags/0.9.3` r3875087, verified with `svn cat` showing `Version: 0.9.3` and `Stable tag: 0.9.3`. Release process correction: the first release attempt published an artifact still labeled 0.9.2 because the version bump was committed after the merge; the release was deleted, the bump merged through PR #18 and the tag/release recreated from the correct run.
- Publication correction (round two): the native full-range review (lineage `review-784c5693fb8a558f`) corroborated with the refuter that the merged `86e4f60` did not contain the staleness recovery (2 CRITICALs, `unknown_causality` escalation, stop `native_stop_required`). Investigation: the amended correction commit `150a8352` was never merged — the amended slice was lost during the session's commit choreography and PR #17 carried the pre-correction `0d00d2b`. PR #19 (`chore/restore-staleness`) merged `150a8352` plus merge-completion commits (test pins for the timestamped token, `manifest_not_served` translations) as `dcf616d`; master CI run 50066553488 green and the release asset re-uploaded with `--clobber` (330,173 bytes, `Version: 0.9.3`, `LOCK_STALE_SECONDS` present in the shipped source). The GitHub release notes were edited to state the corrected content.

## Log

- L1 (verbatim, user): "dale"
