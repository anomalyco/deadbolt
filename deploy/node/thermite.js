// deadbolt-node: hosted, opt-in blind storage node (ciphertext only) next to p2p-relay on Inferno.
//
//   ./deploy/node/deploy.sh dev     build `deadbolt` (--release) and register it in the dev Inferno bucket
//
// Not deployable yet: needs Inferno persistent state, single placement, and args (see README.md).

const build = thermite.plugin("thermite:build", {})
const inferno = thermite.plugin("github.com/anomalyco/inferno/thermite")

const binary = build.Build("deadbolt-node", {
  cwd: "../..",
  command: ["bash", "deploy/node/build.sh", "./out/deadbolt-node"],
  inherit: ["HOME"],
  inputs: [
    thermite.asset("../../workspace.blood"),
    thermite.asset("../../package.lock"),
    thermite.asset("../../deploy/node/build.sh"),
    thermite.asset("../../apps/deadbolt"),
    thermite.asset("../../apps/deadbolt-cli"),
    thermite.asset("../../pkg"),
  ],
  output: "./out/deadbolt-node",
  timeoutMs: 1200000,
})

const production = thermite.stage === "production"
const relay = production ? "wss://p2p.anoma.ly/ws" : "wss://p2p.dev.anoma.ly/ws"

const node = inferno.App("deadbolt-node", {
  artifact: { path: binary.path, hash: binary.hash },
  // Health only; the node itself is outbound-only to the relay.
  routes: [{ host: production ? "deadbolt-node.anoma.ly" : "deadbolt-node.dev.anoma.ly", path: "/health" }],
  memory: "1G",
  env: {
    DEADBOLT_NODE_RELAY: relay,
    DEADBOLT_NODE_QUOTA_MIB: "64",
    DEADBOLT_NODE_MAX_ROUTES: "100000",
    DEADBOLT_NODE_MAX_TOTAL_MIB: "512000",
  },
})

export const fleet = node.fleet
export const version = node.version
export const sha256 = node.sha256