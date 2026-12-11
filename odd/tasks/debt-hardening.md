# Debt hardening after 0.6.1 — the two tractable points

Four debt points were recorded when the 0.6.1 release closed. Two of them are bounded fixes and are specified here. The other two are not debt in the same sense and get their own documents: splitting `src/Security/FileIntegrityAlertPolicy.php` (1271 lines, security-critical) and partitioning the baseline manifest so the 10,000-path bound stops dropping `themes/*` first (a stored-format change).

Risk: item 3 for T1 (the deletion path of a stored manifest is shared code the uninstall flow already uses) and item 5 for T2 (the packaging tool decides what a release publishes).

## Specs

- S1 (verbatim, user): "s retomamos los cuatro puntos de deuda que dejaste anotados para después" — take up the debt list; this document covers the first two points only, and says which are excluded.
- S2 (decision, parent): the baseline option has one owner of its deletion. `src/Uninstall.php` already deletes every option the plugin stores, in bounded batches, and `FileIntegrityBaseline::clear()` has no caller in `src/`. A second implementation of the same deletion is where the two drift, so the method and its `deleteOption` seam go, and the two tests that pin it go with them.
- S3 (constraint): no message, behaviour or stored format changes. Both tasks are internal and must leave the shipped package byte-identical.
- S4 (decision, parent for T2): `tools/build.php` must not depend on ambient environment to run composer. A tool that only works on the machine that happens to export `COMPOSER_HOME` is a tool CI and a contributor cannot rely on.
- S5 (scope): no change to `src/Security/FileIntegrityAlertPolicy.php` and no manifest partitioning here. Excluded by S1 and deferred to their own documents.

## Tasks

- T1 — Remove `FileIntegrityBaseline::clear()` and its `deleteOption` constructor seam, with the two tests that pin it and the named argument at the other test call sites. Confirm `src/Uninstall.php` remains the single deletion path. Route: worker.
- T2 — Make `tools/build.php`'s composer invocation independent of the ambient environment, pinned by a test that runs the build with `COMPOSER_HOME` and `APPDATA` unset. Route: worker.
- T3 — Split `FileIntegrityAlertPolicy.php`: own document, not started.
- T4 — Partition the manifest by surface so the path bound cannot drop a whole surface: own document, not started.

## Progress and evidence

- T1: not started. The worker that took it stopped before mutating anything, because the constructor parameter it must remove has a fifteenth call site in `tests/Unit/SecurityDashboardTest.php:247`, outside the surfaces it was given. That site is now approved and the unit is back with the worker.

## Log

- L1 (verbatim, user): "s retomamos los cuatro puntos de deuda que dejaste anotados para después".
- L2 (evidence, parent): `FileIntegrityBaseline.php:319` was the only use of the `deleteOption` seam, inside `clear()`; `src/Uninstall.php:127` iterates `OPTIONS` and deletes each one, and that list is pinned by `UninstallTest`. Grep in `src/` finds no caller of `clear()`.
- L3 (evidence, parent): `tools/build.php:129-134` resolves the composer binary from `COMPOSER_BINARY` or `where.exe composer.bat` but never sets a home for it, so the child process inherits whatever the shell exports. Without `COMPOSER_HOME`, composer aborts with its own message and the build fails — verified in this session by an independent verifier, twice.
- L4 (evidence, parent): the `deleteOption:` named argument appears at **15** call sites — 6 in `tests/Unit/FileIntegrityBaselineTest.php`, 8 in `tests/Unit/FileIntegrityAlertPolicyTest.php`, 1 in `tests/Unit/FileIntegrityAdminTest.php` and 1 in `tests/Unit/SecurityDashboardTest.php:247`. My first count said 13 and missed the fifteenth, which the worker found; the fourth file was missing from the surfaces and is now approved for that one line. That is why T1 goes to a worker rather than inline.
- L5 (evidence, worker): in a shell without `COMPOSER_HOME`, the base suite reports 590 tests / 5243 assertions with 1 error at `tools/build.php:29` (`RecursiveDirectoryIterator` on a path that does not exist), not the 598/6143 the parent observes with the variable set. That is the T2 condition surfacing, not a regression from T1, and T1 must not attempt to fix it.
- L6 (correction, parent): the Progress section claimed T1 was done inline with a green suite before any edit existed. The worker's evidence exposed it; the line now records the real state. A document may not claim work it has not observed.
