# Blood Deadbolt

A clean-sheet, local-first password manager written in **100% pure Blood** — zero legacy wire compatibility, zero cipher agility, zero C FFI, and zero `unsafe` in core packages. See `docs/ARCHITECTURE.md` for the definitive v1 architecture.

## Core Rules

- **Pure Blood core:** every library package under `pkg/` keeps `caps: []` except `pkg/db_store` (`caps: [.Fs]`), with no `ffi:` block and zero `unsafe`. CLI and future host adapters live under `apps/` with minimal explicit `caps`.
- **Never fork `pkg/tls`:** `pkg/tls` is staged read-only from `anomalyco/blood-private` at the pinned revision in `scripts/blood-rev` via `scripts/sync-blood.sh` and is gitignored. Never modify files inside `pkg/tls/`; fix upstream if needed.
- **Authoritative spec & vectors:** `docs/ARCHITECTURE.md` (clean-sheet v1, D1–D7) and `INTERFACE.md` — plus the cited RFCs and primary specifications (RFC 8032, 7748, 8439, 5869, 4231, 7693, 9106, 9180, 9496, BLAKE3, `draft-irtf-cfrg-xchacha`, Bellare–Hoang CMT-4, Hoang et al. STREAM, Padmé) — are the normative oracle. Never weaken vectors or expectations to pass.
- **Contract-first waves:** follow `INTERFACE.md` for exact behavioral contracts, wire layouts, domain strings, error codes, and wiping rules, and `HOLES.json` for locked paths, per-packet file allowlists, and unique package-wide symbol prefixes (Blood namespaces span the entire package).
- **File size ceiling:** keep every production `.blood` file at or below 800 lines.
- **Privacy & cleanliness:** never commit private home paths, machine names, internal URLs, credentials, or session IDs.
