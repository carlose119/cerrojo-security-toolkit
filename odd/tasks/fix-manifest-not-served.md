# Fix: manifest_not_served diagnosis

While exercising the live site the Verify button reported "unusable manifest" with HTTP 200. Root cause: WordPress.org serves `{"checksums":false}` when it publishes no manifest for this exact version and locale (the local fixture runs WordPress 7.2); the verifier treated that answer as an invalid shape.

## Changes

- CoreChecksumVerifier: `STATUS_MANIFEST_NOT_SERVED` for `checksums: false`; the old invalid status unchanged.
- CoreIntegrityAdmin: redirect, status sentence and severity for the new status; limits listing.
- Uninstall: `bastion_security_wp_core_integrity_lock` cleaned (23 options).
- Tests for every rule; `.pot`/`es_ES` regenerated; suite 904 tests / 11,417 assertions green.

## Log

- L1 (verbatim, user): "cuando presione el boton de verificar los archivos del nucleo ahora indico este mensaje [Image #1]"
