# Fix: core checksum verification asks for the wrong manifest locale

"Verify core files now" refuses to compare on a Spanish site running the en_US core package: the verifier asks for the manifest of the interface locale instead of the installed package.

Risk: item 2 (security) - changes which core files the integrity check compares and which manifest it trusts.

## Specs

- S1 (verbatim, user): "al presionar "Verificar los archivos del núcleo ahora", indica esto [Image #1]  es importante que eso funcione siempre". The image shows: "WordPress.org no publica un manifiesto de sumas de comprobación para esta versión y configuración regional exactas, así que no se realizó ninguna comparación. El progreso y los hallazgos anteriores quedan intactos."
- S2 (evidence, 2026-12-22): the site runs WordPress 7.2 with `$wp_local_package` undefined and site locale `es_ES`. The checksums API answers `{"checksums":false}` for 7.2/es_ES and a full manifest for 7.2/en_US. Against en_US the site has 3681 matches, 0 changed and 446 missing, all 446 under `wp-content/` (deleted bundled plugins and themes). WordPress itself uses `get_core_checksums($wp_version, $wp_local_package ?? 'en_US')` and skips files starting with `wp-content` (`wp-admin/includes/class-core-upgrader.php:406-414`).
- S3 (rule): the requested manifest locale is the installed core package's: the global `$wp_local_package` when it is a non-empty string, otherwise `en_US`. The site or user interface locale (`get_locale()`) never decides it.
- S4 (rule): when the package locale is not `en_US` and WordPress.org answers `checksums: false` for it, the same run requests the `en_US` manifest once. Only `checksums: false` triggers this; a transport failure, non-200 or invalid body keeps its current status and makes no second request. Comparing 6.8 and 6.8.1 en_US with es_ES/de_DE and 7.2 en_US with es_MX, `wp-includes/version.php` is the only common file whose hash differs (it carries `$wp_local_package`), so on this fallback that file is not compared and is reported as not verified, never as changed and never as a match.
- S5 (rule): manifest entries under `wp-content/` are not compared, counted in the total or reported. Every manifest entry is still validated first (one unsafe path or bad hash still refuses the whole manifest); a manifest with nothing left to compare is `manifest_invalid`.
- S6 (rule): `manifest_not_served` remains only when no usable manifest is published for the version (for example a development build): the en_US answer is also `checksums: false`. Its messages describe that and no longer blame the site's locale.
- S7 (compatibility): the state schema is unchanged and previously stored states still validate. `locale` stores the locale of the manifest actually used, so a state stored under `es_ES` restarts the pass on the next successful run.
- S8 (docs, repository): the panel limits, `README.md` and `readme.txt` state which manifest is used, the fallback with its unverified `version.php`, and that `wp-content` is not covered by this check (the file change tripwire watches its executable files). Regenerate the `.pot` with `php tools/make-pot.php`, translate in `languages/cerrojo-security-toolkit-es_ES.po` (neutral Spanish) and recompile the `.mo` with `msgfmt --check`. Do not bump the version.

## Tasks

- T1 - Select the package manifest, fall back to en_US, exclude `wp-content`, and update messages, docs and catalogue. S1-S8. Route: gentle-ai-worker. Commit: the one that adds this document.

## Log

- L1 (user, verbatim): "al presionar "Verificar los archivos del núcleo ahora", indica esto [Image #1]  es importante que eso funcione siempre"
- L2 (parent): reproduced against the live API; isolated worktree from master because another writer is editing the same surfaces on `feat/vulnerability-and-exposure-checks`.
- L3 (evidence): RED 11 failures of 53 focused tests before the change; GREEN 53 tests, 746 assertions. `composer check` exit 0 after restoring LF on two unmodified files (`LICENSE`, `HeaderSnippetExporterTest.php`) that the temporary worktree had checked out as CRLF. Live read-only pass over the reporting site: 30 runs, 3538 of 3538 entries, 0 changed, 0 missing, 0 unreadable, 1 skipped (`wp-includes/js/dist/script-modules/vips/worker.min.js`, above 8 MiB).
