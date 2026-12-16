# Release 0.9.2 — advisory fixes

Patch release for the latency and concurrency advisories: 15 s webhook run budget with persisted last delivery outcome, 20 s outdated-report budget leaving unqueried items unknown, and a 120 s transient lock in core checksum verification. Risk: item 5 (delivery) and item 2 for the shipped code.

## Evidence

- Slices: `0588e7c` code+docs (review `review-ea453ad237dd1f7f`, approved), `93dc4ec` template (`review-af6c1e48a9c34c0e`), `d81b581` catalogue (`review-d9b64bf6b43db9c7`).
- Version 0.9.2 in the five pins; template regenerated; `.mo` recompiled; suite 894 tests / 11,333 assertions.

## Log

- L1 (verbatim, user): "dale"
