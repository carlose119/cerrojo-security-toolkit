# Detection and channels — v0.8

The 0.7.0 release closed the correctness gaps (proxy-aware login protection, honest header verification, uploads tripwire surface, core checksum verification, test emails, redesigned UI, top-level menu, Spanish catalogue). This phase continues the approved roadmap with the three detection and delivery gaps that remain: notifications through the channels people actually watch, a light suspicious-code heuristic over changed files, and an outdated-software report built on the WordPress.org update APIs. Everything stays opt-in, bounded, reversible and says its limits.

Risk: item 2 (security) applies to outbound webhook delivery (URL validation, no secret leakage in the panel or stored state, bounded payloads, timeouts) and to reading changed file contents for the heuristic (bounded size, never executing anything); item 1 (stored data) applies to two new stored options and their Uninstall entries. Assessed before the candidate is reported complete.

## Specs

- S1 (verbatim, user): "dame los comandos para subir al SVN a WordPress.org y luego continua por los proximos paso" — continue the approved roadmap with v0.8.
- S2 (verbatim, parent proposal, accepted by S1): "| Alertas solo por `wp_mail` | Webhooks: Slack, Discord, Telegram y genérico JSON. Ya tenés el hook `cerrojo_security_toolkit_file_integrity_findings`; falta la UI. Más un botón "Enviar prueba" — sin eso, nadie confía en que las alertas funcionen. |"
- S3 (verbatim, parent proposal, accepted by S1): "| "Cambió un archivo" sin contexto | Heurística liviana sobre archivos modificados: `eval`, `base64_decode`, `gzinflate`, `assert`, `preg_replace /e`, `create_function`, includes remotos, cadenas ofuscadas largas. Convierte "cambió" en "cambió y huele mal", que es lo accionable. |"
- S4 (verbatim, parent proposal, accepted by S1): "| No mira las actualizaciones | El riesgo #1 real no requiere feed de vulnerabilidades: comparar core/plugins/themes instalados contra la API de WP.org y reportar desactualizados con antigüedad. Es barato y tapa el agujero más grande. |"
- S5 (constraint, repository): behavior changes carry tests that pin each changed rule; user-visible strings go through the plugin text domain, the `.pot` is regenerated with `php tools/make-pot.php`, the Spanish catalogue is translated and recompiled, and `README.md`/`readme.txt` state every limit the code has.
- S6 (scope, honesty): every new control is opt-in and reversible; a heuristic hit is a signal, never a verdict of compromise; no webhook endpoint or credential is invented or preconfigured; nothing is sent to a third party the administrator did not configure.
- S7 (constraint, repository): any new stored option must be listed in `Uninstall::OPTIONS` and pinned by `UninstallTest::PINNED_OPTIONS`; the readme FAQ option count moves accordingly.
- S8 (scope): no WAF, no vulnerability feed, no malware scanner signatures, no 2FA, no feature parity with other plugins (the roadmap's explicit non-goals remain).

## Tasks

- T0 — Map the molds needed: how the four alert tools send and record delivery, the tripwire's changed-file path and where findings are rendered/mailed/dispatched, the existing update-data code and diagnostics that already read WordPress.org APIs, and where new admin sections belong. Route: `gentle-ai-explore`.
- T10 — Webhook channels: Slack, Discord, Telegram and generic JSON delivery for tripwire findings and the alert tools, with bounded validation, an opt-in configuration, one shared sender, a Send test control per channel, no secret echoed back, and state stored in one new option. Route: `gentle-ai-worker` + parent wiring.
- T11 — Suspicious-code heuristic over changed files: bounded pattern scan (`eval`, `base64_decode`, `gzinflate`, `assert`, `preg_replace /e`, `create_function`, remote includes, long obfuscated strings) reported alongside a changed finding, in the panel, the alert email and the findings action. Route: `gentle-ai-worker` + parent wiring.
- T12 — Outdated-software report: installed core, plugins and themes compared against the WordPress.org update APIs, reporting what is outdated with its age, bounded and cached, opt-in, no vulnerability feed. Route: `gentle-ai-worker` + parent wiring.
- T13 — Parent integration: `Uninstall` entries and pins, `Bootstrap`/`SecurityDashboard` wiring, `README.md`/`readme.txt` limits, `.pot` regeneration and Spanish catalogue. Route: parent.
- T14 — Checks and native review per slice, then release materials for 0.8.0 (version pins, changelog, `.pot`/catalogue) and pull request. Route: parent.

## Progress and evidence

- Baseline: branch `feat/v0.8-detection-channels` from `master` at `4e42310` (published 0.7.0), tree clean.

## Progress and evidence

- T10 (webhooks, worker): `WebhookSender`, `WebhookChannelsPolicy` (option `bastion_security_wp_webhook_channels`), `WebhookChannelsAdmin` and optional `notifyWebhooks` seams on the four alert policies; 362 tests green across the webhook/alert filter.
- T12 (outdated software, worker): `OutdatedSoftwareReport` (option `bastion_security_wp_outdated_software_report`) and `OutdatedSoftwareAdmin`; 29 tests green.
- Parent wiring: `Uninstall::OPTIONS` and `UninstallTest::PINNED_OPTIONS` moved to 22 entries; `Bootstrap` passes `WebhookChannelsPolicy::notify(...)` to the four alert policies and registers both new admin_post actions; `SecurityDashboard` renders the webhook card on the hardening tab and the outdated report on the overview tab; 77 tests green in the wiring filter.

## Log

- L1 (verbatim, user): "dame los comandos para subir al SVN a WordPress.org y luego continua por los proximos paso"
- L2 (evidence, parent): SVN commands handed to the user for `trunk` and `tags/0.7.0`; WordPress.org SVN commits stay human-run (credentials never handled by the agent).
- L3 (evidence, parent): T10 and T12 workers finished; parent wiring applied (Uninstall 22 options, Bootstrap notify seams and admin_post hooks, SecurityDashboard rendering).
- L4 (incident, parent): a stray untracked `svn-0.7.0/` directory from the SVN step was discarded from the repo on the user's instruction; the only untracked file kept is this document.
- L5 (evidence, parent): T11 finished (222 tests green across SuspiciousCode/FileIntegrity; result schema 4 with schema-3 upcast; signals in panel, email suffix and action payload; `content-unverified` marker for unreadable/oversized changed files). Docs and catalogue workers launched for T13.
- L6 (evidence, parent): T13 finished: docs worker updated README/readme.txt (eleven tools, twenty-two options, new FAQ entries, Description trimmed to 2,490 chars, pin moved in AdministratorAccountAlertAdminTest); catalogue worker regenerated the template to 567 msgids and translated 76 new entries (0 fuzzy, 0 untranslated) with the `.mo` recompiled. Parent fixed a stale source pin in CriticalSettingsAlertIntegrationTest after the notify seam reached the constructor. Full suite: 817 tests / 10,288 assertions green; syntax clean over 117 files; composer validate valid; audit clean.
- L7 (evidence, parent): the branch was sliced into five commits plus the 0.7.0 publication docs commit: `1db1d29` heuristic, `b9076d4` webhooks, `aabd7f7` outdated report, `346d178` docs, `7d1d572` catalogue; the tree at the tip is byte-identical to the verified full state.
- L8 (incident, provider): the native review of slice `1db1d29` (lineage `review-8b525fcb8eb3ea0e`) failed twice with `reviewer-empty-output` / `reasoning-exhausted-output-budget`: reviewer `nan/glm5.3-flash` with reasoning `max` (45,098 and 39,398 output tokens, zero text blocks) emitted no verdict for `review-risk`. Nothing was admitted or burned. Root cause found in the Gentle Shell configuration (`C:\Users\carlo\.gentle-shell\gentle-ai\profiles.json`): the active profile `NaN` maps `review-risk` to `nan/glm5.3-flash` with thinking `max`, while the `Claude` profile maps every lens to `claude-bridge/claude-opus-5-5` high and `Claude-NaN` maps `review-risk` to claude-opus. Remaining slices (webhooks, outdated report, docs, catalogue) are not reviewed yet; the remediation needs the user's profile choice or explicit authorization to edit the app configuration.
- L9 (evidence, parent): the engine reminder re-offered review of the whole v0.8 range (`162498c..HEAD`, 34 paths, lineage `review-4723c81dbafc0fae`); START refused it in preflight with `lens_context_budget_exceeded` (no authority created). The per-slice commits remain the review route. The user chose switching the Gentle Shell profile to Claude, but `C:\Users\carlo\.gentle-shell\gentle-ai\profiles.json` still reads `active: NaN`, so slice 1's lineage `review-8b525fcb8eb3ea0e` stays blocked on the reviewer model routing (`review-risk` -> `nan/glm5.3-flash` thinking `max`).
