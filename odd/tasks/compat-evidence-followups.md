# Compatibility evidence after the 7.2 declaration — the approving review's residue

The 7.2 declaration is on `master` and its hosted run is green. That green run made one half of the README evidence sentence false: it stated the hosted database version was not exercised, and by then it had been. This unit corrects that and clears the warnings the approving review left, in one bounded change.

Risk: item 3 (the README sentence and the directory-facing changelog are the public evidence statement behind a compatibility claim) and item 5 (the CI job's success marker decides whether a hosted run reports success).

## Specs

- S1 (verbatim, user): "si a la tercera corrección" — the follow-up work the review asked for is wanted, not deferred.
- S2 (evidence, hosted CI): run `48704893814` on `56cbcf8` concluded success on `test (8.1)`-`(8.4)` and `woocommerce-compatibility`. The integration job installs WordPress 7.2, verifies the pinned checksum, installs, activates and runs the smoke asserting `7.2`, on PHP 8.4 with MariaDB 11.4.7.
- S3 (constraint, precision): the integration job runs on PHP 8.4 only; the 8.1-8.3 matrix runs the unit suite and not the WordPress install. The corrected sentence must not turn hosted evidence into a claim over PHP versions it did not run on.
- S4 (constraint, naming): a success marker must not encode a version. A marker named for one release silently vouches for another once the version moves, and the bump recipe cannot be trusted to remember it.
- S5 (constraint, tests): the relaxed declaration pattern lives in one named place. A rejection test that compiles its own copy of a pattern cannot catch drift in the patterns that actually enforce the declaration, and that is a test which reports coverage it does not have.

## Tasks

- T1 — Correct the README evidence sentence with the hosted result, bounded by S3. Route: worker.
- T2 — Qualify the directory-facing changelog bullet with the environment the verification ran in. Route: worker.
- T3 — Rename the smoke success marker so it carries no version, and move it with the workflow's grep. Route: worker.
- T4 — Extract the relaxed version pattern into one named place and make the rejection test exercise it. Route: worker.
- T5 — Update the verification record: the superseded decision line, the hosted evidence, and the bump recipe's missing sites. Route: worker.

## Progress and evidence

- T1: done. The README sentence now states the hosted result bounded by S3: the job passed the same install on PHP 8.4 with WordPress 7.2, WooCommerce 11.0.1 and MariaDB 11.4.7, and the 8.1-8.3 jobs run only the unit suite, so the install is not claimed for them.
- T2: done. The directory-facing changelog bullet names both environments the install ran in, in one clause: CI on PHP 8.4 with MariaDB 11.4.7 and local on PHP 8.4.4 with MariaDB 10.11.9.
- T3: done. The marker is `BASTION_WP_SMOKE_OK`, carrying no version. Both readers were updated and a grep confirms they are the only two in tracked sources, byte-identical after the colon.
- T4: done. The pattern fragment is one class constant and every enforcement site builds from it; the rejection test now exercises the shared definition instead of a private copy, and the suite count is unchanged at 599 tests / 6098 assertions before and after, so no assertion was lost or added.
- T5: done. The superseded decision line states what was decided and done, the hosted run `48704893814` on `56cbcf8` is recorded with the tuple it exercised, and the bump recipe covers every carrying site plus a list of what must not be moved and why.

## Log

- L1 (verbatim, user): "si a la tercera corrección".
- L2 (evidence, parent): the approving review of lineage `review-a9fb2ea9686c94ce` left three warnings and three suggestions with no correction required. They are recorded in pull request #9's body and are what this unit clears.
- L3 (evidence, parent): `BASTION_WP_714_SMOKE_OK` is written at `tests/Integration/WordPressSmoke.php:93` and matched by an exact grep at `.github/workflows/ci.yml:166`, so the rename is a two-file change with no other reader.
- L4 (decision, parent): the zero-patch suggestion (`x.y.0` passing the guards while that archive returns 404) is not fixed here. Whether a patch-less release has a `.0` archive is a property of the release, not of the version string, and a guard that guessed it would be wrong for whatever platform publishes a `.0`. It stays a documented limit and the hosted job's download step remains the check.
- L5 (evidence, parent): verified the diff before committing. The README sentence states the hosted pass only for the job's own PHP version and explicitly bounds the 8.1-8.3 jobs to the unit suite, which is S3. The test refactor left every assertion in place and the suite count identical, which is how a refactor that removes a duplicate is told apart from one that removes a check.
