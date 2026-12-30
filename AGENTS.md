# Blood Deadbolt

A clean-sheet, local-first password manager written in **100% pure Blood** — zero legacy wire compatibility, zero cipher agility, zero C FFI, and zero `unsafe` in core packages. See `docs/ARCHITECTURE.md` for the definitive v1 architecture.

## Core Rules

- **Pure Blood core:** every library package under `pkg/` has no `ffi:` block, zero `unsafe`, and zero host-service calls except `pkg/db_store` (`caps: [.Fs]`). While upstream `pkg/tls` (`v0.0.27`) declares `caps: [.Fs]` solely for `TrustStore.system()` and holds NIST P-256 ECDSA, `pkg/db_{crypto,vault,sync,mesh,broker}` and `apps/deadbolt-wasm` carry transitive `caps: [.Fs]` and are guarded by CI against any `std.sys.`, `std.os.`, or `TrustStore` reference; restore `caps: []` once P-256 or `TrustStore.system()` is split upstream. CLI and host adapters live under `apps/` with minimal explicit `caps`.
- **Never fork upstream Blood packages:** `tls`, `zip`, `motion`, `ui`, `ui.doc`, and `ui.tokens` are consumed via `source: .Blood` from `anomalyco/blood` at the `toolchain` version in `workspace.blood` and pinned by BLAKE3 hash in `package.lock` (fetched via `blood pkg fetch`). Never vendor or modify them in-repo; fix upstream if needed.
- **Authoritative spec & vectors:** `docs/ARCHITECTURE.md` (clean-sheet v1, D1–D7) and `INTERFACE.md` — plus the cited RFCs and primary specifications (RFC 8032, 7748, 8439, 5869, 4231, 7693, 9106, 9180, 9496, BLAKE3, `draft-irtf-cfrg-xchacha`, Bellare–Hoang CMT-4, Hoang et al. STREAM, Padmé) — are the normative oracle. Never weaken vectors or expectations to pass.
- **Contract-first waves:** follow `INTERFACE.md` for exact behavioral contracts, wire layouts, domain strings, error codes, and wiping rules, and `HOLES.json` for locked paths, per-packet file allowlists, and unique package-wide symbol prefixes (Blood namespaces span the entire package).
- **File size ceiling:** keep every production `.blood` file at or below 800 lines.
- **Privacy & cleanliness:** never commit private home paths, machine names, internal URLs, credentials, or session IDs.
