# tear model-based tests for `deadbolt-mobile`

Two state-machine models, served to [tear](https://github.com/anomalyco/tear) by
`tear_host::serve_tests`. Both drive the **real** `deadbolt-mobile` core: real
vaults, real v2 frames, real crypto, real item rules, real approval sealing.

| test | what it models |
| --- | --- |
| `vault-sync-convergence` | three `MobileSession`s in one vault: create/update/delete/restore, pairwise and full sync, lock/unlock durability, device removal |
| `cross-device-approval` | a real approver, a real origin and a real non-member attacker: issue/redeliver/decide/withdraw/expire/mutate/lock/revoke |
| `offline-peer-convergence` | two live `MobileSession`s converge through the production per-peer schedule while a third member is away |

## How the real core is driven without sockets

`crates/mobile` gained small Rust-only seams, all over the engine's own code:

- `MobileSession::pair_local` — the same `Offer` / `JoinBlob` / `Welcome` frames
  `deadbolt/pair/3` carries, committed in process.
- `MobileSession::{sync_hello_for, sync_missing_for, sync_receive_from}` — the
  same `deadbolt_net::application` exchange `deadbolt/sync/1` runs, as bytes.
- `MobileSession::{net_public, sign_approval_request, sign_approval_withdraw}` —
  the transport key and the origin device's signing key, for real envelopes.
- `MobileSyncSchedule` — the production `deadbolt_net::schedule::Schedule`
  driven with a model clock, so scheduling decisions are the node's own.

Each model builds one three-device template per host process (real setup, real
vault creation, real pairing), then unlocks a fresh copy per trial. A trial
therefore starts from a real multi-member vault without re-paying for pairing
200 times. The logical clock starts at a fixed `T0`; model decisions never read
the wall clock or OS randomness, and replies carry no device, item or request
ids, so `--replay --twice` compares identical exchanges across processes.

## Planted bugs

- `vault-sync-convergence`: `skip-delete-sync` — a device that has deleted
  something has its newest data frame dropped from every transfer, so its
  tombstones never reach the other devices.
- `cross-device-approval`: `bypass-uv-gate` — an `Allow` without fresh user
  verification is submitted as if it had been verified.
- `offline-peer-convergence`: `block-on-away-peer` — the sync loop awaits an
  away peer's whole dial timeout before it runs the other peers' sessions, so
  live convergence misses its liveness budget.

## Commands

```sh
cd ~/work/deadbolt

# must exit 1 with a shrunk counterexample and a tpbt1_ token
tear test tear-tests --test vault-sync-convergence --plant-bug --runs 200
tear test tear-tests --test cross-device-approval --plant-bug --runs 200
tear test tear-tests --test offline-peer-convergence --plant-bug --runs 200

# must reproduce exactly (exit 1, "reproduced the failure")
tear test tear-tests --test cross-device-approval --plant-bug \
  --replay tpbt1_... --twice

# must exit 0
tear test tear-tests --fixed --runs 200
tear test tear-tests --fixed --seeds 1..50
```

The crate is standalone (`[workspace]` in `Cargo.toml`) with a single binary,
and `Cargo.lock` is copied from the parent workspace so the path dependencies
resolve to the same third-party versions the rest of Deadbolt pins.