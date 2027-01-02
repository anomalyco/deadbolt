# Deadbolt interface contract

Formats, domains and rules every host must agree on. [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) explains why. The code is the source of truth for exact signatures (`blood show --sig <name>`); this file lists what must not drift.

## Rules

- **Namespaces span a package.** Every file uses one prefix for its helpers, constants and private types (table below); pick a new unique prefix for a new file.
- **Errors:** one `@derive(Copy, Eq, Show)` enum per package (`CryptoError`, `VaultError`, `StoreError`, `SyncError`, `BrokerError`, `CliError`). AEAD open returns one uniform `.BadTag` and never partial plaintext.
- **Wiping:** callers own returned secret buffers and wipe them with `db_crypto.wipe_bytes`; primitives zero their intermediates on success and failure. Prefer the linear `SecretKey`, `Nonce24`, `Nonce12` handles.
- **Constant time:** no secret-dependent branches or table indexes; compare tags and commitments with `ct_eq`.
- **Crypto service:** Ed25519, Argon2id, HMAC/HKDF-SHA-256 go through `needs { crypto.Crypto }`. New vectors go in `pkg/db_crypto/kat.blood` so they run on both backends.
- **KDF notation:** `kdf(s, x) = blake3_derive_key("deadbolt.v1." || s, x)`, `xof(s, x, n) = blake3_derive_key_xof("deadbolt.v1." || s, x, n)`, `H(x) = blake3_hash(x)`. Integers are little-endian unless noted; `str(x)`/`bytes(x)` are `u32_le(len) || x`.
- **Decoders** reject bad versions, out-of-range lengths, invalid enums, truncation and trailing bytes.

## Packages and prefixes

| Package (namespace) | Files → prefix |
|---|---|
| `pkg/db_crypto` | `spine` (types, `crypto.Crypto` wrappers, `wipe_bytes`, `ct_eq`), `blake3`, `xchacha20` `xcc_`, `argon2id` `a2id_`, `linear` `lin_`, `cmt_aead` `cmt_`, `stream` `stm_`, `hpke` `hpke_`, `p256` (P-256 ECDSA, base64url), `totp` `totp_`, `passgen` `pg_`, `kat` |
| `pkg/db_vault` | `spine`, `padme` `pdm_`, `crdt` `crdt_`, `recovery`/`wordlist` `rec_`, `epoch` `ep_`, `item` `itm_`, `log` `log_`, `template` `tpl_`, `export` `exp_`, `import_csv` `ic_`, `health` `hl_`, `passkey` `pk_` |
| `pkg/db_store` | `spine` (paths, `LocalHead`), `wal` `wal_`, `pack` `pk_`, `head` `hd_`, `store` `str_`/`store_` |
| `pkg/db_sync` | `spine`, `rbsr` `rbsr_`, `sync_wire` `sw_`/`sync_`, `blind_node` `bn_`, `handoff` `ho_`, `approval` `ap_`, `send` `snd_` |
| `pkg/db_p2p` | `spine` `dp_`, `signal` `dp_sig_`, `link` `dp_link_`, `sync_frame` `dp_frame_`, `sync_client` `dp_sc_`, `sync_server` `dp_ss_`, `pair` `dp_ph_`/`dp_pj_`, `legacy_rdv` `dp_lr_` |
| `pkg/db_broker` | `spine`, `broker` `brk_` |
| `pkg/db_mobile` | `dbf_` (`dispatch`, `device`, `items`, `viewer`, `misc`, `handles`, `json`) |
| `apps/deadbolt` (`deadbolt`) | `boot` `bt_`, `vault_ops` `vo_`, `replay` `rp_`, `item_ops` `io_`, `compact_ops` `cm_`, `recover_ops` `rc_`, `device_ops` `dv_`, `pair_ops` `po_`, `join_api` `ja_`, `pair_p2p` `pp_`, `net_p2p`/`net_p2p_host` `nh_`/`np_`, `net_p2p_sync` `nps_`, `net_udp` `nu_`, `net_ws` `nws_`, `ws_frame` `ws_`, `net_node*` `nn_`/`nl_`/`nns_`, `net_merge` `nm_`, `net_common` `nc_`, `ask_ops` `ao_`, `ask_store` `aks_`, `broker_ops` `bo_`, `vault_registry` `vr_`, `template_ops` `to_`, `local_api*` `la_`, `feature_ops*` `fo_`, `update_ops` `up_`, `enclave_ops` `enc_`, `win_acl` `wa_`, `hex` `hx_` |
| `apps/deadbolt-ui` | `dui_` |
| `apps/deadbolt-wasm` | `dbw_` |

## Crypto formats

- **CMT-4** (`cmt_seal`/`cmt_open`): `(k_enc, p_cmt) = xof("aead", key[32] || nonce[24] || u64(|aad|) || aad, 64)`; wire `C || T[16] || p_cmt[32]` (48 B overhead; the 24-byte nonce travels beside it). Open checks `p_cmt` first.
- **STREAM** (`stm_`): `(k_str, p_hdr) = xof("stream", key || nonce[24] || u64(|aad|) || aad, 64)`; header `nonce[24] || p_hdr[32]`; chunk `i` is ChaCha20-Poly1305 under nonce `u64(i) || 0[3] || is_final`, 64 KiB chunks, exactly one final chunk.
- **HPKE:** RFC 9180 Base, DHKEM(X25519, HKDF-SHA256), ChaCha20-Poly1305 (`kem_id = 0x00`). **Signatures:** strict Ed25519 (`sig_id = 0x01`).
- **2SKD:** `Argon2id(password, salt)` (default 64 MiB, t=3, p=4) bound to the 32-byte `secret_key` through `xof("argon2id-bind", ...)`.
- **Padmé:** pad to the Padmé length with a 256-byte floor before sealing.

## Vault formats

- **Ids:** `vault_id = kdf("vault-id", recovery_pk || genesis_nonce)`; `DeviceId = kdf("device-id", kem_id || sig_id || ed_pk || kem_pk || noise_pk)` (`device_id_from_keys`); `EpochId = kdf("epoch", canonical(header))`.
- **EpochManifest** (`ep_`): header `{ vault_id, seq, author, parents, key_cmt, members[(DeviceId, role, ed_pk, kem_lr_pk, noise_pk, active)], reason }`, per-member HPKE wraps of `K_e`, Ed25519 signature. Roles: 0 Recovery root, 1 Admin, 2 Member, 3 ReadOnly.
- **Items** (`itm_`, `log_`): signed `DeltaEntry` per change; `Overview` sealed under `kdf` of `K_e`, `Detail` under a per-version key wrapped by the detail key; both Padmé-padded CMT-4.
- **`bootstrap.dbv`** (`DBBT` v1): public header (vault id, device id, device public keys, current epoch) plus `sealed_secrets` = CMT-4 under `k_unlock` of `device_ed_seed[32] || device_kem_sk[32] || device_noise_sk[32] || k_epoch[32] || genesis_nonce[32] || u16(hist_count ≤ 64) || hist_count × (epoch_id[32] || k_e[32])` (max 8192 B).
- **Store** (`db_store`): `<root>/wal/seg-<n>.log` (`DWAL`), `packs/gen-<n>.pack` (`DPAK`), `objects/<xx>/<hash>.obj`, `blobs/<xx>/<hash>.blob`, `heads/head-<seq>.signed` (`DHED`, signed `LocalHead`, highest valid `seq` wins).
- **Vault folder extras:** `handoffs.dbv` (`dv_`), `templates.dbv` (`to_`, CMT-4 under `blake3_derive_key("deadbolt.v1.templates", K_e)`), `settings.dbv`, `ask.key`/`ask-pins.dbv`/`ask-seen.dbv` (`ao_`/`aks_`, mode 0600). Registry `vaults.dbv` (`DBVR` v1, `DEADBOLT_REGISTRY` or the app folder `vr_default_root`: `$XDG_DATA_HOME/deadbolt2` / `~/.local/share/deadbolt2` on Linux, `~/Library/Application Support/Deadbolt2` on macOS, `%LOCALAPPDATA%\Deadbolt2` on Windows; new desktop vaults go in its `vaults/<name>`). Never the old Rust app's `deadbolt` folders, which only `import --legacy` reads. Mobile keeps the same rule: `deadbolt2` in the App Group container / `filesDir`.
- **Recovery words:** 24 words from the 1,024-word list, RS(24,20) over GF(2^10) (`rec_`).

## Sync (`db_sync`, `db_p2p`)

- **Route keys:** `route_id = kdf("sync-route", K_e || vault_id)`; route write keypair from `kdf("sync-write-ed25519", K_e || vault_id)`; admin pin keypair from `kdf("sync-admin-pin-ed25519", K_admin || epoch_id)`; metadata key `kdf("sync-meta", K_e)`.
- **Recovery bundle (`sync --node` → `recover --node`):** on the route derived as above from `K = blake3_derive_key("deadbolt.v1.recovery-route", recovery_kem_pk)` with zero `vault_id`/`epoch_id`, a `Recovery` pin (seq `manifest.seq << 32 | head.seq`) holds `nonce24 || CMT-4(meta_key, aad "deadbolt.v1.meta.recovery", enc || HPKE-Base(recovery_kem_pk, info "deadbolt.v1.recovery-bundle", aad route_id, bundle))`, `bundle = "DBRB" || 0x01 || u32 n || n × (u32 len || manifest) || u32 len || signed head` (little-endian). Only the recovery words open it; members can overwrite it, and `recover` still checks the manifest chain against the recovery root.
- **Write signature:** Ed25519 over `"deadbolt.v1.sync-write-sig" || op[1] || route_id[32] || conn_nonce[16] || u64(msg_seq ≥ 1) || hash[32] || u64(extra) || u64(total_len) || data_hash[32]` (`op` 1 = push, 2..5 = pin Head/Pack/Manifest/Recovery).
- **`SyncMsg`** tags 1..13: `Hello`, `PinListReq`, `PinListResp`, `PinSet`, `RbsrReq`, `RbsrResp`, `Have`, `FetchReq`, `FetchResp`, `PushChunk`, `Ack`, `HandoffReq`, `HandoffResp`. Limits in `db_sync/spine.blood` (`SYNC_*`, `RBSR_FANOUT = 16`, `RBSR_LEAF_THRESHOLD = 32`, 8-epoch handoff window).
- **RBSR:** fingerprint = `blake3_derive_key("deadbolt.v1.rbsr-fp", u64(n) || ids...)` over strictly ascending 32-byte hashes.
- **blood-p2p (v2):** device p2p identity = bootstrap `device_ed_seed` (raw Ed25519 `ed_pk` stays the vault manifest identity); relay routing, binary `0x01`/`0x02` headers, link pinning, `--peer`, and blind-node `NODE_ID_HEX` use the canonical 32-byte hashed `peer_id = SHA-256("blood-p2p.v2.peer-id" || 0x00 || 0x01 || ed_pk)` (`dp_peer_id`). Relay `auth` sends `{ sig_alg: 1, pub_key_hex, sig_hex }` and strictly checks `authed`'s `peer_id_hex` and four limit fields (`max_relay_data_bytes >= 16_384`). A peer is accepted when its authenticated `peer_id` matches an active member's derived `peer_id` (`HANDOFF` only for members of an epoch we hold a handoff for). Relays `wss://p2p.anoma.ly/ws` and `wss://p2p.dev.anoma.ly/ws`; STUN on port 3478 of the relay host.
- **`deadbolt-sync/1`:** one `p2p_conn` stream frame per message (`dp_frame_`: tag byte + `SyncMsg`, error or bye). The dialer sends `Hello`, drives RBSR, `FetchReq`s, signed `PushChunk`s; on a route mismatch it fetches the handoff manifest, applies it with `dv_apply_handoff` and redials.
- **`deadbolt-pair/2`:** the host makes a one-time `opencode-pair-token/2` token (16 random bytes, canonical 22-character unpadded base64url; joiners also accept a URL ending in `#<token>` or `/<token>`) and `pair_publish`es `{ sig_alg: 1, lookup_pub_hex, seq, status, ttl_secs, sig_hex }` signed over its hashed `peer_id` (relay TTL 300 s, republished while unclaimed). The joiner `pair_lookup`s by `lookup_id`, verifies `lookup_id`, `mc_peer_id(sig_alg, lookup_pub) == lookup_id` and the signature, dials `peer_id_hex`, and sends `TokenReq` (AES-256-GCM, role `deadbolt`; `device_peer_id` must match the link `peer_id`, `device_sig_alg = 1`); the host answers `TokenResp` signed by its link key (the joiner requires `server_peer_id` = the dialed `peer_id`, `server_sig_alg = 1`). A request that doesn't prove the token leaves it pending; the token is single use and expires with the host's timeout (5 min). Then the joiner sends `JOIN` (`0x10`, kem_pk, noise_pk), gets the bundle (`0x11`, `u32 total, u32 off`, 60000-byte chunks) from `po_host_accept_joiner` (using the verified raw `device_pub`, rotating to e+1 with the joiner), verifies with `ja_join_bundle` against the verified raw `server_pub` (host must be an active Admin) and answers `COMMIT` (`0x12`).
- **`deadbolt-legacy/1`** (`dp_lr_`): devices that imported the same old Rust vault share a 32-byte secret from its clean-tip epoch key; slot `s` (0..8, `ed_pk[0] % 8`) uses token = `HKDF-SHA-256(salt "deadbolt.v1.legacy-rdv-token", ikm secret, info "deadbolt.v1.legacy-rdv-token" || u64(s), 16)` and that token's `opencode-pair-token/2` lookup key (`lookup_id` for `pair_lookup`). Linked devices exchange `HELLO` (`0x30`, `ed_pk[32]`, `nonce[32]`, `desc[44]`, verifying `dp_peer_id(ed_pk)` matches the link `peer_id`) and `PROOF` (`0x31`, keyed BLAKE3 under `kdf("legacy-rdv-mac", secret)` over both raw Ed25519 keys, nonces and descs); the losing vault (`dp_lr_beats`) joins the winner with the pairing `JOIN`/bundle/`COMMIT` frames.
- **Blind node** (`bn_`, `net_node*`): stores only `write_pk`/`admin_pin_pk` per route; pushes verified before storing; per-route quota (32 MiB default) evicts unpinned blobs FIFO and bumps `eviction_gen` (sent in `Hello`/`Ack`); pins need monotonic `seq`. Identity seed in `<data>/node.key`; `--print-id` prints and `--node` dials its hashed `peer_id`.

## Ask / approve (`ap_`, `ao_`, `aks_`)

`CredRequest` (signed by the request-only `ask.key`), `CredGrant` and `CredDeny` (signed by the approver's device key), HPKE-sealed with infos `deadbolt.v1.cred-req-hpke`, `deadbolt.v1.cred-grant-hpke`, `deadbolt.v1.cred-deny`. TTL ≤ 300 s, 60 s skew. UDP tags `0x61` request, `0x62` grant chunk (≤ 256 chunks), `0x63` deny, `0x64` ack. The approver checks the requester is an active non-root member, a replay cache and TOFU `ask_pk` pins.

## Host APIs

- **Mobile** (`dbf_call`): JSON `{"op": ..., ...}` in, `{"ok":true,"result":...}` or `{"ok":false,"error":{"code","message"}}` out (`pkg/db_mobile/dispatch.blood`). `db_ffi` exports it as a cdylib, `db_ffi_ios` as `dbf_mobile_*` in `DeadboltCore.xcframework`.
- **Wasm** (`dbw_`): stateless JSON ops (`dbw_call`) and a device handle API (`dbw_device_new`/`_call`/`_free`); see `apps/deadbolt-wasm/API.md` and `docs/WASM_DEVICE.md`.
- **MCP** (`deadbolt mcp`): JSON-RPC 2.0 over stdio with tools `deadbolt_list_items`, `deadbolt_get_item_meta`, `deadbolt_issue_handle`, `deadbolt_use_handle`, `deadbolt_revoke_handle`, `deadbolt_audit_drain`; handles need host approval (`--auto-approve`), `ttl_secs ≤ 3600`, `max_uses ≤ 100`.
