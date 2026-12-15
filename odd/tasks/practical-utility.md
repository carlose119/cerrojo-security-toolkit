# Practical utility roadmap — v0.7 correctness, v0.8 detection, v0.9 automation

After reviewing why Cerrojo is still a marginal alternative, the user approved a three-version roadmap that turns its honest limits into working controls: proxy-aware login throttling, headers that are verified instead of promised, a tripwire that also sees executable payloads in `uploads/` and verifies WordPress core checksums, reliable scheduling, alerts that reach where people look, suspicious-code context for changed files, an outdated-software report, multisite + WP-CLI, and an onboarding path with global rollback. Everything stays opt-in, bounded, reversible, and states its limits.

Risk: item 3 (contracts others consume) — `add_filter('wp_headers', ...)`, the login `authenticate` filter, the tripwire's findings action and the REST route blocking are integration surfaces; item 2 (security) applies to the login identity handling, the HTTP verification request and the core-checksum comparison; item 1 (stored data) applies to the new stored configuration/options, which must be derivable by the uninstall rule. Assessed before the candidate is reported complete.

## Specs

- S1 (verbatim, user): "ok vamos con esos" — accept the three-version roadmap proposed in the previous message.
- S2 (verbatim, parent proposal, accepted by S1): "| Throttling con `REMOTE_ADDR` crudo | Detección de proxy/CDN confiable: confiar en `X-Forwarded-For` solo desde proxies configurados (o `CF-Connecting-IP` validado), y si no se puede resolver una IP de cliente real, degradar a límite por identidad y **decirlo en el panel** en vez de bloquear a todos. |"
- S3 (verbatim, parent proposal, accepted by S1): "| Headers solo en respuestas PHP | Dejar de prometer lo que PHP no controla: exportar snippets `.htaccess`/nginx y un botón "Verificar" que hace un request HTTP real al sitio y muestra **qué headers salen de verdad** por cada borde. En un sitio con WP Super Cache, eso es la única forma honesta. |"
- S4 (verbatim, parent proposal, accepted by S1): "| Tripwire no ve `uploads/` ni core | Mirar en `uploads/` solo extensiones ejecutables (`php`, `phtml`, `phar`, `htaccess`, `ini`): no hashear cada JPG, pero sí cazar el shell clásico. Sumar verificación de core contra la API de checksums de WordPress.org. |"
- S5 (verbatim, parent proposal, accepted by S1): "| Cron diario dependiente de WP-Cron | Botón "Ejecutar ahora", soporte documentado de cron real (`wp cron event run` / `DISABLE_WP_CRON`), y aviso en el panel si el último ciclo fue hace más de 36 h. |"
- S6 (verbatim, parent proposal, accepted by S1): "| Alertas solo por `wp_mail` | Webhooks: Slack, Discord, Telegram y genérico JSON. Ya tenés el hook `cerrojo_security_toolkit_file_integrity_findings`; falta la UI. Más un botón "Enviar prueba" — sin eso, nadie confía en que las alertas funcionen. |"
- S7 (verbatim, parent proposal, accepted by S1): "| "Cambió un archivo" sin contexto | Heurística liviana sobre archivos modificados: `eval`, `base64_decode`, `gzinflate`, `assert`, `preg_replace /e`, `create_function`, includes remotos, cadenas ofuscadas largas. Convierte "cambió" en "cambió y huele mal", que es lo accionable. |"
- S8 (verbatim, parent proposal, accepted by S1): "| No mira las actualizaciones | El riesgo #1 real no requiere feed de vulnerabilidades: comparar core/plugins/themes instalados contra la API de WP.org y reportar desactualizados con antigüedad. Es barato y tapa el agujero más grande. |"
- S9 (verbatim, parent proposal, accepted by S1): "| Solo single-site, sin CLI | Multisite (hoy el file-editor lock se rinde ahí) y WP-CLI (`wp cerrojo scan`, `baseline`, `status`, `headers`) — el canal natural para agencias y automatización. |"
- S10 (verbatim, parent proposal, accepted by S1): "| Todo manual, todo toggle | Wizard de onboarding: diagnóstico primero, "aplicar configuración segura sugerida" de un click, todo reversible con un rollback global. El usuario no técnico no sabe qué activar. |"
- S11 (verbatim, parent proposal, accepted by S1): "Lo que no conviene construir: WAF, base de vulnerabilidades propia, 2FA, firmas de malware completas, paridad de features con Wordfence."
- S12 (verbatim, parent proposal, accepted by S1): "1. **v0.7 — correctitud**: proxy-aware throttling, headers honestos + verificación HTTP, `uploads/` ejecutable + core checksums, "ejecutar ahora" + aviso de ciclo vencido, botón de prueba de alertas. Tests nuevos por cada regla, como ya lo hacés.
2. **v0.8 — detección y canales**: webhooks Slack/Discord/Telegram, heurística de código sospechoso sobre archivos cambiados, reporte de actualizaciones.
3. **v0.9 — distribución y automatización**: multisite, WP-CLI, onboarding con rollback global, envío a WordPress.org."
- S13 (constraint, repository): behavior changes carry tests that pin each changed rule; user-visible strings go through the plugin text domain, the `.pot` is regenerated with `php tools/make-pot.php`, the Spanish catalogue is recompiled, and `README.md`/`readme.txt` state every limit the code has.
- S14 (scope, honesty): every new control is opt-in and reversible; no control claims more than the code delivers; a degraded mode is stated in the panel, never silent.
- S15 (constraint, repository): any new stored option must be derivable by `Uninstall`'s option derivation and pinned by `UninstallTest`.

## Tasks

### v0.7 — correctness

- T0 — Map the existing molds (login throttling, headers, tripwire, admin plumbing, option/uninstall/i18n pins) before authoring. Route: `gentle-ai-explore`. Done.
- T1 — Proxy-aware client identity for login throttling: trusted-proxy list stored in the existing login-protection option, forwarded headers honored only from trusted peers, degraded identity-only mode when a trusted peer yields no client address, panel states the mode without displaying addresses. Route: `gentle-ai-worker`. Done in `c433116`.
- T2 — Honest security headers: server snippet export (`.htaccess`/nginx) matching what `apply()` would add, and a Verify command that performs one real HTTP request to the site and reports which expected headers actually come back, with the last result stored and stated limits in the panel. Route: `gentle-ai-worker`. Done in `c433116`.
- T3 — Tripwire: `uploads` as a selectable watched surface with the same executable-extension filter, and a walker that filters non-watched extensions while enumerating instead of materializing every file. Route: `gentle-ai-worker`. Done in `c433116`.
- T4 — Core checksum verification against the WordPress.org checksums API: stateless, bounded slice with a cursor, changed/missing files reported, no repair, no lock. Route: `gentle-ai-worker`. Done in `c433116` (verifier) and `ad30b9a` (admin panel and wiring).
- T5 — Cron reliability: panel warning when the last tripwire cycle is older than 36 h, honest statement of the WP-Cron dependency, and real-cron documentation in `README.md`/`readme.txt`. Route: `gentle-ai-worker` plus parent. Done in `ad30b9a` and the docs commit.
- T6 — Test-email button on the four alert tools (plugin activity, administrator account, URL change, file integrity tripwire) through a small shared delivery helper. Route: `gentle-ai-worker`. Done in `c433116` (policy side) and `ad30b9a` (admin side).
- T7 — Parent integration: `Uninstall` entries and pins for the new options, `Bootstrap`/`SecurityDashboard` wiring, README/readme.txt limits, `.pot` regeneration and Spanish catalogue. Route: parent (`c433116`, `ad30b9a`, docs commit).
- T8 — Checks: full PHPUnit suite, `tools/check-syntax.php`, `composer validate --strict`, `composer audit`, `package:verify`. Route: parent. Done: 713 tests / 8,965 assertions green, syntax clean over 105 files, validate valid, audit clean, PackagingTest included in the full suite.
- T9 — Independent verification of the high-risk surfaces (login identity resolution, outbound HTTP verification and core checksum comparison, uninstall derivation). Route: `gentle-ai-verify`. Deferred to the native review flow over the committed range.

### Same branch: interface, menu and translation (user requests during v0.7)

- MENU-1 — Move the page from the Tools submenu to its own top-level admin menu (`add_menu_page`, icon `dashicons-shield-alt`, position 26) and switch every redirect and tab URL to `admin.php?page=bastion-security-wp` with arguments and anchors unchanged; update README/readme.txt wording, Site Health remediation strings, alert mail wording, the workflow smoke harness and their pins. Route: `gentle-ai-worker` + parent. Done in `ad30b9a` and the docs commit.
- UI-1 — Design system in `assets/css/admin.css` (cards, icon chips, pills, stat tiles, callouts, progress bar, tables, empty states, form cards, details, policy grid, tabs with icons, responsive rules) applied to the Resumen, Cabeceras and Integridad tabs. Route: `gentle-ai-worker`. Done in `ad30b9a`.
- UI-3 — Same design system applied to the six Hardening panels and the REST API tab; duplicate "Status:" body sentence collapsed into the header pill. Route: `gentle-ai-worker`. Done in `ad30b9a`.
- T7-catalogue — `.pot` regenerated (491 msgids) and the bundled `es_ES` catalogue brought to 491/491 translated, 0 fuzzy, 0 untranslated, `.mo` recompiled. Route: `gentle-ai-worker`. Done in the docs commit.
- Parent follow-up — the label `Direct peer address` became `Resolved client address` to match the policy and README; `make-pot` re-run after the last UI pass; `readme.txt` Description trimmed back under the 2,500-character directory limit.

### v0.8 — detection and channels (planned after v0.7)

- T10 — Webhooks: Slack, Discord, Telegram and generic JSON delivery for the tripwire findings and alert tools, through the same shared helper as T6.
- T11 — Suspicious-code heuristics over changed files: bounded pattern scan (`eval`, `base64_decode`, `gzinflate`, `assert`, `preg_replace /e`, `create_function`, remote includes, long obfuscated strings) reported alongside a `changed` finding.
- T12 — Outdated software report: installed core/plugins/themes compared against the WordPress.org update APIs, reporting outdated with age.

### v0.9 — automation (planned after v0.8)

- T13 — Multisite support where applicable (the file-editor lock currently refuses on multisite and says so).
- T14 — WP-CLI commands (`wp cerrojo scan`, `baseline`, `status`, `headers`).
- T15 — Onboarding: diagnostics first, one-click suggested safe configuration, global rollback.
- T16 — Release materials for the version that carries these features: changelog, version pins, `.pot`/catalogue, README/readme.txt.

## Progress and evidence

- Baseline before the first write: branch `feat/practical-utility` from `master` at `9b411a6`; `php vendor/bin/phpunit` = 599 tests / 6,098 assertions green on PHP 8.4.4.
- T0 map (explorer): login identity seams at `src/Security/LoginProtectionPolicy.php:273-295`, literal `REMOTE_ADDR` reader at `:80-82` pinned by `LoginProtectionPolicyTest.php:52-58`; headers policy `src/Security/SecurityHeadersPolicy.php` with `apply()` missing-only append and `hsts_trial` gated on HTTPS; admin conventions (capability `manage_options`, operation-bound nonces, PRG redirect + notice query) duplicated per admin class with no shared helper; no `wp_remote_get`; no webhook or WP-CLI code; `Uninstall::OPTIONS` is an explicit sorted allowlist pinned by `UninstallTest::PINNED_OPTIONS` (18 entries); `tools/build.php` copies `src/` wholesale so new classes need no packaging entry.
- Parent decisions recorded for the workers: no new option for T1 (extend `CONFIG_OPTION` with an optional `trusted_proxies` key, preserving `enabled`/`generation`); T2 stores its last verification in one new option and T4 in one new option, both named to the parent for `Uninstall`; new admin entries render inside the existing tab sections rather than adding tabs.
- Implementation evidence (workers): T1 36 LoginProtection tests; T2 53 SecurityHeaders + 8 exporter + 6 verifier; T3 178 FileIntegrity; T4 16 CoreChecksumVerifier + 14 CoreIntegrityAdmin; T5 43 FileIntegrityAdmin; T6 35 helper/policy/admin tests plus 224 alert/login filter green; UI-1 273 tests; UI-3 428 tests; catalogue 12 tests / 1,532 assertions, 491/491 translated.
- Options added to `Uninstall::OPTIONS` and its pins (18 → 20): `bastion_security_wp_core_integrity_state`, `bastion_security_wp_security_headers_last_verification`; `README.md` and `readme.txt` now say twenty options.
- Full-suite check on 2026-12-15: 713 tests / 8,965 assertions green on PHP 8.4.4; `tools/check-syntax.php` clean over 105 files; `composer validate --strict` valid; `composer audit` no advisories; `PackagingTest` green in the suite (both the archive build and the template guards).
- Commits on `feat/practical-utility`: `c433116` security behavior and wiring; `ad30b9a` admin UI, panels and top-level menu; docs/catalogue/feature record in the closing commit.
- Visual review: previews rendered through the live WordPress bootstrap at 1280 px for Resumen, Endurecimiento, Cabeceras and Integridad (cards, pills, stat tiles, callouts, progress bar, Spanish catalogue loaded); the live admin tab was confirmed authenticated and opened at the new top-level entry.

## Log

- L1 (verbatim, user): "crees que este plugin realmente tenga alguna utildad practica?"
- L2 (verbatim, user): "como se puede mejorar para que sea realmente util y una alternativa que los usuarios puedan usar en sus sitios"
- L3 (verbatim, user): "ok vamos con esos"
- L4 (evidence, parent, read-only): the plugin is already published on WordPress.org (`cerrojo-security-toolkit`, 0.6.1 tags in SVN, `api.wordpress.org` reports 0.6.1, tested 7.2). The "envío a WordPress.org" clause of the roadmap therefore means the next release materials (changelog, readme limits, .pot/catalogue) rather than a first submission.
- L5 (evidence, parent): the repository's earlier withdrawal of `core-integrity` recorded in `odd/tasks/file-change-tripwire.md` (S3/L4) forbade re-authorizing the full stateful core-integrity feature; S4 here supersedes that for the stateless WordPress.org checksum comparison only — no lock, no resumable store, no repair.
- L6 (verbatim, user): "tambien mira como se ve el plugin https://educacion-noticias.test/wp-admin/tools.php?page=bastion-security-wp&tab=integrity — Mejora la interfaz, que sea mas elegante y grafica"
- L7 (verbatim, user): "[Image #1] y coloca el acceso al plugin en un menu independiente"
- L8 (verbatim, user): "recuerda tambien la traducción de los texto a español"
- L9 (evidence, parent): the shared browser profile had no session; the user logged in through https://educacion-noticias.test/acceso and the real admin tab loaded. Full-width visual proofs were made by rendering the real page callback through the WordPress bootstrap (no admin chrome) and screenshotting it at 1280 px, because the app browser pane viewport is 403 px wide.
- L10 (decision, parent): UI redesign stays markup/CSS-only — no copy rewrite and no new translatable strings in the UI units; new strings came only from the v0.7 features and were translated in the catalogue unit.
- L11 (decision, parent): the top-level menu uses `dashicons-shield-alt` at position 26 so the entry sits near the top of the admin menu; every redirect uses `admin.php?page=` with the previous arguments and anchors.
- L12 (incident, parent): after the UI and menu units the catalogue worker's `.pot` was stale again (only source line references moved) and `readme.txt` Description exceeded the 2,500-character limit at 2,508; fixed by re-running `php tools/make-pot.php` and trimming the redundant menu phrase in the Description. Full suite green afterwards.
- L13 (decision, parent): the native review flow over the committed range (`master..feat/practical-utility`) is the verification route for T9; no separate `gentle-ai-verify` round was launched.
