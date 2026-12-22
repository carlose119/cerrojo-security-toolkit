# One-click full core verification with a progress bar

A full core checksum pass needs about 30 clicks today (150 files or 8 MiB per run). One click must complete the whole pass and show its progress.

Risk: item 2 (security) - a new authenticated AJAX endpoint drives the integrity check, and a wrong completion state would present an unfinished pass as finished.

## Specs

- S1 (verbatim, user): "si", accepting the parent's question: "¿Querés que agregue la revisión completa del núcleo con un solo clic y barra de progreso? Con 30 clics por pasada, me parece lo que más le falta a este botón."
- S2 (verbatim, user, earlier request): "es importante que eso funcione siempre"
- S3 (evidence, 2026-12-22): on the reporting site a pass is 3538 entries, 30 runs and 30 manifest downloads. The plugin ships no JavaScript yet; `assets/` is already packaged by `tools/build.php`.
- S4 (rule, verifier): a time-budgeted run compares consecutive slices until the pass completes or the budget is spent, checking the budget between slices. It downloads the manifest once for all its slices, holds the existing lock for its whole duration and persists the state after every slice, so an interrupted run loses at most one slice. It never crosses into a new pass: it stops when the current one completes. Per-slice bounds, the stored schema, the package locale rule and the `en_US` fallback do not change. The existing single-slice `run()` behavior stays available.
- S5 (rule, endpoint): one `wp_ajax_` action for logged-in users only (no `nopriv`), POST only, requiring `manage_options` and its own operation-bound nonce. Each request performs one run with a budget of about 3 s. The JSON answer carries only status, cursor, total, whether the pass is complete and the four finding counts: no paths, hashes or raw errors. Refusals answer 4xx and change nothing.
- S6 (rule, browser): with JavaScript, one click on "Verify core files now" repeats steps until the pass completes. It shows a native progress element with "X of Y files" and the findings so far, announced politely to screen readers without announcing every step. A Stop button ends after the current step and says the progress is kept. On completion the page reloads to the server-rendered result.
- S7 (rule, browser failures): `busy` and network or 5xx failures retry with a short wait, at most 5 consecutive times; then it stops, says so and keeps the progress. Manifest failures, an expired nonce or lost permission stop at once with their own message. A step that does not advance the cursor counts as a failure, so the loop always ends. An unfinished or failed pass is never shown as complete or clean.
- S8 (rule, no JavaScript): the same form still works by POST and runs with a budget of about 20 s, so one click usually completes the pass; otherwise the notice says how far it got and that another click continues.
- S9 (rule, assets): the script is one dependency-free file in `assets/js/`, versioned, loaded only on the File integrity tab, with no inline event handlers and no external requests. Every string it shows is translated in PHP and passed to it, and inserted as text, never as HTML.
- S10 (docs, repository): tests pin each rule; panel limits, `README.md` and `readme.txt` describe the new flow and drop the claims it makes false (one bounded slice per click, manifest downloaded on every slice). Regenerate the `.pot`, translate `es_ES` (neutral Spanish) and recompile the `.mo` with `msgfmt --check`. Do not bump the version.

## Tasks

- T1 - Time-budgeted run, AJAX step, progress UI, no-JavaScript path, docs and catalogue. S1-S10. Route: gentle-ai-worker, then independent verification including a real browser pass. Commit: "feat: verify every core file with one click", catalogue in the next commit.

## Log

- L1 (user, verbatim): "si"
- L2 (follow-up candidate, native review R1 on 855a4cc, not in scope here): on the `en_US` fallback, compare `version.php` with its `$wp_local_package` line removed instead of skipping it.
- L3 (evidence, parent): live read-only pass over the reporting site: 3 s budget, 2 steps and 2 manifest downloads, 3.7 s for 3538 entries; 20 s budget, 1 step, 1.9 s. First real-browser verification passed S3-S6, S8 and S9 and failed S7 (retries not reset between runs, no request timeout) and S10 (two false sentences); an unfinished pass was never shown as complete. Corrected test-first with accessibility fixes: 17 Node tests (`node --test tests/js/core-integrity.test.js`, not part of `composer check`), 996 PHPUnit tests, `composer check` exit 0.
- L4 (closure, parent): 7704cfd (code) and de52b65 (catalogue). Native review approved: review-c233e8783a02f15c and review-046975f9c2385c52. Second real-browser verification on de52b65: every item met, no blocking defects.
- L5 (follow-up candidates, not in scope here): a lower cursor with the same total should count as a new pass instead of "did not advance" (native R3-001, also reproduced in the browser with two tabs); the client never reaches its specific message for a server-side storage failure because the endpoint answers 500 (R3-002, R4-001); after Stop abandons a slow step, suggest reloading to see the latest state.
