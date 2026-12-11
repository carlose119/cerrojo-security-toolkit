# Review warnings after 0.6.1 — the four corrections

The native review of the debt candidate (`review-d3735b5bb192cf79`, approved) left two warnings and one suggestion that the user chose to fix as their own unit, plus a defect found while that unit was being prepared: the committed-template test fails on any checkout where git materializes CRLF.

Risk: item 6 (the corrections are almost entirely about tests, and a test that cannot fail is exactly what a change here can leave behind) and item 5 (`tools/build.php` decides what a release packages).

## Specs

- S1 (verbatim, user): "y corrige Los dos WARNING como unidad aparte", and "si a la tercera corrección".
- S2 (readability warning): the five `assertSame(0, $store->deletes)` assertions and the counter they read go. Nothing can increment the counter after the seam was removed, so they state an invariant the code cannot violate, and a test that cannot fail is worse than absent because it reports coverage.
- S3 (reliability warning): the scrubbed-environment test must cover the variables composer actually consults, not only the two that are enough on Windows. On POSIX composer falls back to `$HOME`, so the test as written cannot fail on Linux if the build stops exporting its own home. The guard must be proven to fail when the export is removed.
- S4 (risk suggestion, accepted by the user): directories created by the build are `0755`, not `0777`. The stage is what gets zipped, so a world-writable directory does not stay on the build host: its mode travels in the archive and the unpacking user inherits it.
- S5 (defect in this repository, found while preparing this unit): `MakePotTest::testTheCommittedTemplateMatchesAFreshExtraction` compares raw bytes between a file git checked out and tool output. With `core.autocrlf=true` the checked-out template carries CRLF, the extractor emits LF, and the comparison fails on an otherwise correct tree. The template and the extractor are byte-identical after normalising line endings, so the test compares normalised content.
- S6 (scope): no behaviour change beyond S4's directory modes, no declaration change, no version change, no new message.

## Tasks

- T1 — Fix the line-ending comparison in `MakePotTest`. Route: worker. First, because it currently fails on a fresh checkout of `master`.
- T2 — Remove the vacuous counter and its five assertions. Route: worker.
- T3 — Extend the scrub, and prove the guard. Route: worker.
- T4 — Set the explicit directory modes to `0755`. Route: worker.

## Progress and evidence

- T1: done. `MakePotTest` normalises CRLF and lone CR to LF on both sides before digesting, so an autocrlf checkout no longer reads as a stale template while genuine drift still fails. It was observed failing on the untouched checkout first.
- T2: done. The `$deletes` counter and its five assertions are gone, six deleted lines and none added. No fixture flag existed only for that path. Two test method names still said "WithoutWritingOrDeleting" and "NeverWritesOrDeletes" while asserting nothing about deletion, so the parent renamed them to drop the word: a name that promises a check the body no longer makes is the same defect in another place.
- T3: done. The scrub covers `COMPOSER_HOME`, `APPDATA`, `HOME`, `USERPROFILE` and `XDG_CONFIG_HOME`, which is what composer consults for its home on either platform. The guard was proven in both directions: with the build's `putenv` removed in a scratch copy, the build fails with composer's own message and no archive is produced; restored, the test passes.
- T4: done. The three explicit `0777` modes are `0755`. The parent's prediction that the archive bytes would change was wrong and is corrected here: the whole-file sha256 is identical before and after, entry contents are identical, and entry attributes are identical too, because the archive carries no directory entries and files are written with a forced `0100644`. The mode change is host-side only, which is exactly what S4 intends and less disruptive than claimed.
- Parent's checks: `vendor/bin/phpunit` green at 598 tests / 6092 assertions (the 47-assertion drop is precisely the removed sites), and `tools/check-syntax.php` clean.

## Log

- L1 (verbatim, user): "y corrige Los dos WARNING como unidad aparte".
- L2 (verbatim, user): "si a la tercera corrección" — the `0777` suggestion joins this unit rather than waiting.
- L3 (evidence, parent): `FileIntegrityBaselineOptionStore` declares `$deletes` and five assertions read it; `PackagingTest::environmentScrubPrefix` is called with `['COMPOSER_HOME', 'APPDATA']`; `tools/build.php` passes `0777` explicitly at the copy loop, the stage and the composer home.
- L4 (evidence, parent): the committed template carries 1626 CRLF bytes in a checkout and 0 from the extractor, and the two are identical once normalised. `grep -c $'\r'` reported 0 for that same file, which is why the byte count and the normalised comparison decided it.
- L5 (correction, parent): I told the user that setting the build directories to `0755` would change the published archive's bytes. It does not: the worker compared the two archives and the whole-file sha256, the entry contents and the entry attributes are all identical, because the zip stores no directory entries and forces `0100644` on files. The claim was wrong and is recorded as wrong rather than dropped.
- L6 (decision, parent): the two renamed test methods are part of this unit, not a follow-up. The readability warning was about assertions and names that imply a guard the code no longer has, and leaving the names behind would have fixed half of it.
