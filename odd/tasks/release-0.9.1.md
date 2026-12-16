# Release 0.9.1 — follow-up fixes

Patch release for the v0.9 native-review advisories: per-site multisite copy, webhook save/unslash/keep/clear, onboarding rollback preserving webhook channels byte-for-byte and naming failed controls, catalogue update. Risk: item 5 (delivery) and item 2 for the shipped code, reviewed in `odd/tasks/automation.md` follow-ups.

## Evidence

- Slices on `fix/followups`: `d7b2c51` code+docs (review `review-953eb3814a61b3b8`, approved), `36bb696` template (`review-1b0a4a9538b18da0`), `8221cbb` catalogue (`review-b5794cd8f1616aa1`).
- Version 0.9.1 in the five pins; template regenerated; `.mo` recompiled.
- Release commit `1561dca` reviewed and burned (`review-02531013e9c2d130`).
- Published: PR #15 merged to `master` as `7108e35`; master CI run 49884502195 green; tag `v0.9.1`; GitHub release `v0.9.1` from the CI artifact: `cerrojo-security-toolkit.zip`, 322,196 bytes, `sha256:cbc60ffda242a964ae7578ee628c03eac2b591d60206349bdc47a74d5e1e04a9`, 73 files, `Version: 0.9.1`; WordPress.org SVN `trunk` r3873698 and `tags/0.9.1` r3873699, verified with `svn cat` showing `Version: 0.9.1` and `Stable tag: 0.9.1`. Public availability verified read-only: `downloads.wordpress.org/plugin/cerrojo-security-toolkit.0.9.1.zip` returns HTTP 200 (325,102 bytes after repackaging) with `Version: 0.9.1`, and `api.wordpress.org` reports `version 0.9.1`, `tested 7.2`, `updated 2026-12-16 19:30 GMT`.

## Log

- L1 (verbatim, user): "dale"
