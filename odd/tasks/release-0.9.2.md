# Release 0.9.2 — advisory fixes

Patch release for the latency and concurrency advisories: 15 s webhook run budget with persisted last delivery outcome, 20 s outdated-report budget leaving unqueried items unknown, and a 120 s transient lock in core checksum verification. Risk: item 5 (delivery) and item 2 for the shipped code.

## Evidence

- Slices: `0588e7c` code+docs (review `review-ea453ad237dd1f7f`, approved), `93dc4ec` template (`review-af6c1e48a9c34c0e`), `d81b581` catalogue (`review-d9b64bf6b43db9c7`).
- Version 0.9.2 in the five pins; template regenerated; `.mo` recompiled; suite 894 tests / 11,333 assertions.
- Release commit `0b4e73c` reviewed and burned (`review-64d24405ada7bddc`).
- Published: PR #16 merged to `master` as `da14768`; annotated tag `v0.9.2`; GitHub release `v0.9.2` from CI run 49896775554 artifact: `cerrojo-security-toolkit.zip`, 327,806 bytes, `sha256:50fc0a8e9f5726b4d7d25811fc48838acec09eedf0f4843f50ea69c656de9e88`, 73 files, `Version: 0.9.2`. The `test` matrix (PHP 8.1–8.4) passed; the `woocommerce-compatibility` job failed because Docker Hub refused the pinned `mariadb:11.4.7` pull with an authentication error, and a rerun reproduced the same external failure — not a code failure. WordPress.org SVN `trunk` r3873801 and `tags/0.9.2` r3873803, verified with `svn cat` showing `Version: 0.9.2` and `Stable tag: 0.9.2`. Public availability verified read-only: `downloads.wordpress.org/plugin/cerrojo-security-toolkit.0.9.2.zip` returns HTTP 200 (330,668 bytes after repackaging) with `Version: 0.9.2`, and `api.wordpress.org` reports `version 0.9.2`, `tested 7.2`, `updated 2026-12-16 20:29 GMT`.

## Log

- L1 (verbatim, user): "dale"
