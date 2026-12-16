# Release 0.9.3 — concurrency and diagnosis

Patch release: the webhook last-delivery record is written against a fresh re-read of the stored configuration, core checksum verification gained an add_option ownership lock with a 600-second staleness recovery, the core panel now reports `manifest_not_served` as its own cause when WordPress.org publishes no manifest for the exact version and locale, and the lock option joins the uninstall inventory. Risk: item 2 (security) for the shipped code; reviews recorded per slice.

## Evidence

- Slices on `fix/advisory-race-lock`: `0d00d2b`/amended `150a8352` (webhook fresh record + ownership lock; reviews `review-538cbb25e1e78ceb`, `review-c515004ecab5455b`), `8d99532` uninstall, `9ede030` manifest_not_served, `778c4b2` docs.

## Log

- L1 (verbatim, user): "dale"
