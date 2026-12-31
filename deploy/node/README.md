# Hosted blind node on Inferno (opt-in, not deployed)

A hosted `deadbolt node` next to p2p-relay, for people who want a cloud copy of their ciphertext without running a box. It is the same binary and the same protocol as a self-hosted node. It dials `wss://p2p.anoma.ly/ws` (dev: `wss://p2p.dev.anoma.ly/ws`) like any other peer and stores only sealed blobs and signed pins. It never sees vault keys, and members reach it with throwaway p2p identities.

```sh
./deploy/node/deploy.sh dev          # build + register in the dev Inferno bucket
./deploy/node/deploy.sh production
```

## What runs

- `deadbolt node --data $STATE --relay $RELAY --max-routes 100000 --max-total-mib 512000 --quota-mib 64`
- Open mode: any vault can register a route. Per-route quota and unpinned FIFO eviction bound abuse, and every write is signed by the route key.
- Identity: `node.key` in the data dir. The node id is published in the client defaults once this ships.

## Inferno gaps this needs first

As of today Inferno can't host a stateful single-instance app, so `thermite.js` is written against the features below and won't pass a deploy until they exist:

1. **Persistent state.** Apps run with `DynamicUser=yes` and `ProtectSystem=strict` and have no writable dir outside `PrivateTmp`. The node needs something like `state: true` → `StateDirectory=inferno-<app>` (`$STATE_DIRECTORY`), kept across versions and slots, ideally backed up.
2. **Single placement.** Every app runs on every box in its pools. The node must run once, so several copies don't each register the same p2p identity with the relay: the relay keeps one socket per key and the others flap. It needs `replicas: 1` (or a pinned host), with stop-then-start rollouts like `udp` apps get.
3. **Health without HTTP.** Inferno polls `GET /health` on `INFERNO_SOCKET`. The node is outbound-only, so either Inferno accepts a "no route, process alive" app or the node serves `/health` on fd 3. That's a small addition to the node loop, left out until 1 and 2 land.
4. **Args.** Inferno starts the binary with no args. Either Inferno gets `args`, or `deploy/node/build.sh` builds a tiny `deadbolt-node` root that reads `DEADBOLT_NODE_*` env vars and calls `nn_cli`.

Until then, self-host (see the top-level README) or run it on any VM under systemd:

```ini
[Service]
ExecStart=/usr/local/bin/deadbolt node --data /var/lib/deadbolt-node --relay wss://p2p.anoma.ly/ws
StateDirectory=deadbolt-node
DynamicUser=yes
Restart=always
```