# Release 0.10.0 — known vulnerability alerts, exposed file check, one-click core verification

Minor release shipping PR #22. Specifications and accepted limits: `odd/tasks/vulnerability-and-exposure-checks.md`, `odd/tasks/alert-hardening.md`, `odd/tasks/core-integrity-one-click.md`, `odd/tasks/fix-core-manifest-locale.md`. Risk: item 5 (delivery), and items 1, 2 and 4 for the shipped code, covered by the reviews and verifications recorded in those documents.

## Evidence

- PR #22 merged to `master` as `65691b8`. Its first CI run failed because the WordPress smoke test still expected 13 diagnostics instead of 15; corrected in `c9bcca3`, run 51401200281 green.
- Version bump PR #23 (commit `a4ca2d7`, native review approved) merged as `b626c34`; master CI run 51403418306 green on all five jobs.
- Annotated tag `v0.10.0` on `b626c34`; GitHub release from that run's artifact: `cerrojo-security-toolkit.zip`, 470,674 bytes, `sha256:e916204bc419f581b28f7a308b69bdceb3a4c6b9b0ccbd3aaf14549548fa5202`, 81 files.
- WordPress.org SVN: `trunk` committed at r3888219 (9 added and 17 modified entries) and `tags/0.10.0` created at r3888221, run by the agent at the user's request with the SVN login already cached on the machine. Exports of both are identical to the CI artifact.
- Public download verified: `api.wordpress.org` reports 0.10.0 and the public ZIP (474,776 bytes after repackaging) has the same 81 files, byte-identical. Both alternated with 0.9.4 and 404 for under a minute while the directory refreshed.
- Not verified before publishing: the exposed file check through WordPress' own HTTP API, WP-CLI, and a persistent object cache.

## Log

- L1 (verbatim, user): "Fusionar y publicar"
- L2 (verbatim, user): "sube tu a wordpress"
