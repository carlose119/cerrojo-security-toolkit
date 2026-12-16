# Automation and adoption — v0.9

v0.7 closed the correctness gaps and v0.8 added detection and delivery channels. This last phase of the approved roadmap closes the adoption gaps: multisite support where the tools currently bail out, a WP-CLI surface for agencies and automation, and an onboarding path with a one-click suggested safe configuration and a global rollback. Everything stays opt-in, reversible and honest about its limits.

Risk: item 2 (security) applies to the CLI commands that mutate stored security configuration (baseline capture, onboarding apply/rollback) and to multisite capability/network semantics; item 1 (stored data) applies to any new stored state and its Uninstall entry. Assessed before the candidate is reported complete.

## Specs

- S1 (verbatim, user): "inicia" — continue the approved roadmap with v0.9.
- S2 (verbatim, parent proposal, accepted by S1): "| Solo single-site, sin CLI | Multisite (hoy el file-editor lock se rinde ahí) y WP-CLI (`wp cerrojo scan`, `baseline`, `status`, `headers`) — el canal natural para agencias y automatización. |"
- S3 (verbatim, parent proposal, accepted by S1): "| Todo manual, todo toggle | Wizard de onboarding: diagnóstico primero, \"aplicar configuración segura sugerida\" de un click, todo reversible con un rollback global. El usuario no técnico no sabe qué activar. |"
- S4 (constraint, repository): behavior changes carry tests that pin each changed rule; user-visible strings go through the plugin text domain, the `.pot` is regenerated with `php tools/make-pot.php`, the Spanish catalogue is translated and recompiled, and `README.md`/`readme.txt` state every limit the code has.
- S5 (scope, honesty): every change stays opt-in and reversible; onboarding never enables a control silently and a rollback must report what it changed; CLI commands never bypass capability or nonce checks that guard the same operations in the admin, and never claim more than the admin path does.
- S6 (constraint, repository): any new stored option must be listed in `Uninstall::OPTIONS` and pinned by `UninstallTest::PINNED_OPTIONS`, and the readme FAQ option count moves accordingly.
- S7 (scope): no WAF, no vulnerability feed, no 2FA, no feature parity with other plugins (the roadmap's explicit non-goals remain).

## Tasks

- T0 — Map the touch points: multisite bail-outs, policy enable/disable APIs, overview/dashboard wiring, CLI registration point, pins. Route: `gentle-ai-explore`.
- T13 — Multisite support where the tools currently bail out (the file-editor lock first), with panel copy stating exactly what is and is not supported on a network. Route: `gentle-ai-worker` + parent wiring.
- T14 — WP-CLI surface (`wp cerrojo scan`, `baseline`, `status`, `headers`): read-only by default, bounded output, explicit failure exit codes, no output when WP-CLI is absent. Route: `gentle-ai-worker` + parent wiring.
- T15 — Onboarding: a Quick setup card on the overview that shows diagnostics first, offers one-click "apply suggested safe configuration", and a global rollback that disables every control this plugin owns and reports what changed. Route: `gentle-ai-worker` + parent wiring.
- T16 — Parent integration: `Uninstall`, `Bootstrap`/`SecurityDashboard`, docs, `.pot`/catalogue. Route: parent.
- T17 — Checks, native review per slice, release 0.9.0 and pull request. Route: parent.

## Progress and evidence

- Baseline: branch `feat/v0.9-automation` from `master` at `a768fb5` (published 0.8.0), tree clean.

## Log

- L1 (verbatim, user): "inicia"
- L2 (evidence, parent): T0 map received; workers launched for T13 (multisite file-editor lock), T14 (WP-CLI `status`/`scan`/`baseline`/`headers`) and T15 (onboarding + global rollback). Parent will wire `CerrojoCli::register()` and `OnboardingAdmin` in `Bootstrap`/`SecurityDashboard`, then docs and catalogue.
- L3 (evidence, parent): T13, T14 and T15 workers finished (multisite file-editor lock 71 tests; CLI 20 tests; onboarding 21 tests), parent wired `CerrojoCli::register()`, the shared policy factories into `OnboardingPolicy`, `OnboardingAdmin` and the overview card, and moved one stale `SecurityDashboardTest` pin that required the old multisite refusal. Docs worker updated README/readme.txt (Description 2496 chars) and added a docs pin test; catalogue worker brought `.pot`/`.po` to 600 msgids translated with the `.mo` recompiled. Full suite: 864 tests / 10,968 assertions green; syntax 123 files; composer validate valid; audit clean.
- L4 (evidence, parent): slices committed on `feat/v0.9-automation`: `408abe9` multisite, `7abf8e5` CLI, `9bebb58` onboarding, `6413162` docs, `c67a69f` template, `897b315` Spanish catalogue.
- L5 (evidence, native review per slice): `408abe9` approved and burned (lineage `review-9930edc02398ed0f`; advisories include the overstatement that the runtime constant "applies to every site" on a network — effective coverage is per site because the constant is defined only on requests whose site enabled the preference — and the always-true `available` key); `7abf8e5` CLI `not-due` (medium); `9bebb58` onboarding approved and burned (lineage `review-6f89a5eae7b700dd`; advisories include the webhook/recipient string round-trip in rollback that can alter delimited values, aggregate counts not naming the failed control, and the unproved admin_post/dashboard wiring); `6413162` docs `not-due`; `c67a69f` template approved and burned (lineage `review-42dbcf1aa3fbb282`); `897b315` catalogue approved and burned (lineage `review-16e103c9bb65b0b9`; advisories note the binary `.mo` parity is unverifiable from the patch and a missing final newline in the `.po`).
