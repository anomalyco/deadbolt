# Blood Deadbolt

A 100% pure Blood rewrite of Deadbolt — zero C FFI and zero `unsafe` in core packages.

## Core Rules

- **Pure Blood core:** every library package under `pkg/` keeps `caps: []`, no `ffi:` block, and zero `unsafe`. CLI and future host adapters live under `apps/` with minimal explicit `caps`.
- **Never fork `pkg/tls`:** `pkg/tls` is staged read-only from `anomalyco/blood-private` at the pinned revision in `scripts/blood-rev` via `scripts/sync-blood.sh` and is gitignored. Never modify files inside `pkg/tls/`; fix upstream if needed.
- **Frozen external oracle:** `anomalyco/deadbolt` (Rust) tests, vectors, and wire formats — plus the cited RFCs (8032, 7748, 8439, 5869, 4231, 7693, 9106, BLAKE3, draft-irtf-cfrg-xchacha) — are the frozen external oracle. Never weaken vectors or expectations to pass.
- **Contract-first waves:** follow `INTERFACE.md` for exact behavioral contracts, wire layouts, error codes, and wiping rules, and `HOLES.json` for locked paths, per-packet file allowlists, and unique package-wide symbol prefixes (Blood namespaces span the entire package).
- **File size ceiling:** keep every production `.blood` file at or below 800 lines.
- **Privacy & cleanliness:** never commit private home paths, machine names, internal URLs, credentials, or session IDs.
