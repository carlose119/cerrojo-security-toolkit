# Fix: manifest_not_served

Live-site report: the Verify button showed "unusable manifest" with HTTP 200. Root cause: WordPress.org serves `{"checksums":false}` when there is no published manifest for the exact version and locale (WP 7.2 in the local fixture); the verifier treated it as an invalid shape.

## Evidence

- CoreChecksumVerifier: STATUS_MANIFEST_NOT_SERVED for checksums:false.
- CoreIntegrityAdmin: redirect, status sentence and severity; one new msgid.
- Uninstall: the core verification lock option cleaned (23 options).
- Tests per rule; .pot/es_ES regenerated; suite 904 tests / 11,414 assertions green.

## Log

- L1 (verbatim, user): "cuando presione el boton de verificar los archivos del nucleo ahora indico este mensaje [Image #1]"
