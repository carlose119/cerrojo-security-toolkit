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

- T1: header, `Stable tag`, changelog, metadata test pins and `.pot`/`.po` headers moved to 0.8.0; template regenerated (msgids unchanged after the correction, line refs refreshed) and `.mo` recompiled with `msgfmt --check`. Full suite: 819 tests / 10,292 assertions green.

## Log

- L1 (verbatim, user): "ya cambie el perfil, reintenta"
