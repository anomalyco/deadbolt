import { lazy, Suspense, type ReactNode } from "react"
import { Ink } from "../print/Ink"
import { Masthead } from "../print/Masthead"
import { MeshStory } from "./stories/MeshStory"
import { DaemonStory } from "./stories/DaemonStory"
import { KeysStory } from "./stories/KeysStory"
import { LogsStory } from "./stories/LogsStory"
import { SyncStory } from "./stories/SyncStory"
import { MergeStory } from "./stories/MergeStory"
import { PairStory } from "./stories/PairStory"
import { RemoveStory } from "./stories/RemoveStory"

const repo = "https://github.com/anomalyco/deadbolt/blob/dev/"
const Src = ({ path, children }: { path: string; children?: ReactNode }) =>
  <a className="link" href={repo + path} target="_blank" rel="noopener"><code>{children ?? path}</code></a>

type Chapter = { id: string; title: string; body: ReactNode; scene: ReactNode; why?: ReactNode; code: [string, string][] }

const chapters: Chapter[] = [
  {
    id: "shape", title: "no server",
    body: <>
      <p>deadbolt is a password manager where your devices are the whole system. each one holds a full copy of the vault, and they sync with each other directly. there's no account and no deadbolt server, so there's nothing of ours to breach and nothing to keep running.</p>
      <p>networking is <a className="link" href="https://www.iroh.computer">iroh</a>: a device's public key is its address, and iroh connects two devices directly when it can. when it can't, one of n0's public relays forwards the stream. that stream is end-to-end encrypted, so the relay only ever sees ciphertext.</p>
      <p>devices that are never online together can meet through a blind remote store you already own instead: s3, r2 or webdav. it holds the same signed frames under opaque object names, and never a key, so a store that leaks or is hostile still hands out only ciphertext.</p>
    </>,
    scene: <MeshStory />,
    why: <p>no server means no account to reset. instead each vault has a 24-word recovery kit: lose every device and the kit brings the vault back on a new one.</p>,
    code: [["docs/design.md", "the v2 design"], ["crates/net/src/node.rs", "NodeConfig: relays, address lookup, port mapping"]],
  },
  {
    id: "device", title: "one device, layered crates",
    body: <>
      <p>on each machine there are two processes. the <code>deadbolt</code> command you type is a thin client. the work happens in a background daemon that the cli starts on first use. the daemon is the only process that ever writes the vault's files, it keeps the vault unlocked in memory, and while unlocked it runs the iroh node.</p>
      <p>the code splits along the same lines. <code>deadbolt-core</code> is the pure model (entries, membership, typed items, merging) with no io at all. <code>deadbolt-pack</code> is the files on disk: signed <code>DBF2</code> frames in append-only logs and checkpoint packs, never renamed or overwritten. <code>deadbolt-engine</code> is the sans-io vault engine above them: items, autofill, forms, passkeys, secrets, ssh keys and activity, with storage and time handed in by its host. <code>deadbolt-net</code> is iroh, sync, pairing and the membership gate. <code>deadbolt-proto</code> holds the wire schemas, and <code>deadbolt-cli</code> is the binary, holding both the client and the daemon.</p>
      <p>the rest sit around that core. <code>deadbolt-ui</code> (in <code>crates/app</code>) is the Rune desktop app and a separate binary, so <code>deadbolt</code> itself stays headless. the chromium mv3 extension talks native messaging to <code>deadbolt browser-host</code>. on macOS, autofill is a swift appex linked to <code>deadbolt-ffi</code>, filling through the daemon and unlocking through the touch id helper in <code>crates/enclave</code>, pinned by hash; the same vault is readable offline on a phone through the read-only <code>deadbolt-viewer</code>.</p>
    </>,
    scene: <DaemonStory />,
    why: <p>the cli was built agent-first: every command works from flags, env and stdin, and it never waits on a human without a terminal. an ai agent can drive it the same way you do.</p>,
    code: [["crates/cli/src/main.rs", "the commands"], ["crates/cli/src/client.rs", "starts, replaces and talks to the daemon"], ["crates/proto/src/daemon.rs", "the socket protocol: one json line per request"], ["crates/cli/src/daemon/lifecycle.rs", "the daemon: lock, unlock, the membership gate"], ["crates/client/src/paths.rs", "where the socket, store and logs live"]],
  },
  {
    id: "keys", title: "keys",
    body: <>
      <p>your passphrase goes through argon2id into the <b>local unlock key</b>, which unwraps a random device root. the root opens the device's sealed local state, which holds its seed. three keys derive from that seed: a <b>signing key</b> (ed25519) for every frame the device writes, a <b>kem key</b> (x25519) that receives each vault's epoch keys, and a separate <b>network key</b> (ed25519) that is the device's iroh address.</p>
      <p>a vault's data is sealed under its current <b>epoch key</b>, which is wrapped to every member's kem key and to the vault's 24-word recovery kit. removing a device starts a fresh epoch that the removed device can't read.</p>
    </>,
    scene: <KeysStory />,
    why: <p>why a recovery kit? with no server there's no account to reset. the kit outranks every device, so someone who loses them all can still recover the vault and carry on from it.</p>,
    code: [["crates/core/src/v2/crypto.rs", "the device seed, its derived keys and epoch key wraps"], ["crates/cli/src/disk.rs", "the device root, unlock slots and sealed local state"], ["crates/pack/src/lib.rs", "the append-only files on disk and their crash rules"]],
  },
  {
    id: "logs", title: "signed logs",
    body: <>
      <p>the vault isn't stored as a table of passwords. it's stored as history: every change is an entry appended to its author's own log, and the current state is computed from all the logs together.</p>
      <p>entries never refer to the time. each one lists the entries its author had already seen, by hash. that's enough to tell, for any two changes, whether one saw the other or they happened apart, and it gives every device the same answer whatever order entries arrive in.</p>
      <p>membership entries (create, add, remove and rename, red in the diagram) only list other membership entries, so membership can always sync first. a new device doesn't add itself. an existing member writes an <code>Add</code> that carries the newcomer's signed consent, and the newcomer's first entry lists that add. every entry is signed by its author and its hash covers its deps, so changing an old entry would break every entry that saw it.</p>
    </>,
    scene: <LogsStory />,
    why: <p>each entry has exactly one valid encoding (hand-rolled, length-prefixed, deps sorted), so its hash and signature mean the same thing on every device.</p>,
    code: [["crates/core/src/lib.rs", "the model and the wire format, documented at the top"], ["crates/core/src/v2/frame.rs", "signed DBF2 frames"], ["crates/core/src/vault.rs", "applying entries, heads, what a peer is missing"]],
  },
  {
    id: "sync", title: "sync",
    body: <>
      <p>sync is one simple exchange: "here's what i have, send me what i'm missing". each side sends its heads (the latest entry it holds from every log), works out from the other's heads what to send, and sends it. the protocol in <code>deadbolt-net</code> treats all of this as opaque bytes; the daemon decides what heads and entries mean.</p>
      <p>membership always goes first. when the daemon unlocks, it first syncs membership with every member it can reach, and only sends membership entries until that round is done. that shrinks the window in which a device that was offline for a while still trusts a device someone removed.</p>
      <p>a vault can also sync through a blind remote store: the same frames go up under canonical object names and come down in the same heads-and-missing exchange. pull verifies what it reads, so a store that rolls back, withholds objects or serves a stale copy of its own index is refused instead of believed. send links ride the same store.</p>
    </>,
    scene: <SyncStory />,
    code: [["crates/net/src/sync.rs", "the deadbolt/sync/1 protocol"], ["crates/cli/src/daemon/sync.rs", "what the daemon puts in heads and how it orders entries"], ["crates/remote/src/planner/push.rs", "push and pull, planned from the remote index"], ["crates/remote/src/planner/verify.rs", "rollback, withholding and self-rollback checks"]],
  },
  {
    id: "merge", title: "concurrent edits",
    body: <>
      <p>an item (a login or a card) is a set of typed fields. each field behaves like a register: an edit replaces the value it was based on. if two edits were made apart and both replace the same value, the one in the entry with the higher hash wins. the other isn't lost: it goes into the item's history.</p>
      <p>the core also enforces the item rules on every device: an item is created with all its required fields in one entry, a known field always keeps its type, required fields can't be removed and the type can't change. a device refuses to write an entry that breaks them, and when one arrives anyway it skips just the bad ops, in the same way on every device.</p>
    </>,
    scene: <MergeStory />,
    code: [["crates/core/src/v2/fold.rs", "folding data frames into items, versions and history"], ["crates/core/src/item.rs", "item types, field types and the rules"]],
  },
  {
    id: "pairing", title: "pairing",
    body: <>
      <p>the only way into a vault is through a device that's already in it. the new device shows a five-word code and waits where the code alone can find it. you type the code into <code>deadbolt approve</code> on a member, which finds the new device and dials it. both run a pake on the code, bound to the connection and both device keys, and each proves it got the same key. the code works once, for five minutes: the first dialer that tries it spends it, right or wrong. once both proofs hold, the new device signs its consent to join that particular vault, the member signs <code>Add</code>, and the vault's history flows over the same connection.</p>
    </>,
    scene: <PairStory />,
    why: <p>the pake is what stops a man in the middle. nothing about the vault moves until both sides prove the code, the proof says nothing about the code to anyone without it, and a guesser gets exactly one try before the code is gone.</p>,
    code: [["crates/net/src/pair.rs", "the deadbolt/pair/3 protocol, step by step"], ["crates/net/src/code.rs", "the five-word codes"], ["crates/cli/src/daemon/pairing.rs", "offer, join and welcome"]],
  },
  {
    id: "removal", title: "removal and the gate",
    body: <>
      <p>removal rests on one small, security-critical check: is this device in the current member set? the network layer runs it before dialing a peer and again right after the tls handshake on both sides, and a refused connection is closed before the application reads or writes a byte. when a removal arrives, open connections to that device are closed immediately.</p>
      <p>a removed device keeps whatever it already had; no system can take that back. what it can't do is get anything new.</p>
    </>,
    scene: <RemoveStory />,
    why: <p>the gate isn't the only line: a removal also rotates the vault to a fresh epoch key the removed device never gets, so even a relay or a remote store that leaked new frames to it would only hand it ciphertext.</p>,
    code: [["crates/net/src/node.rs", "the gate: before_connect and after_handshake hooks, enforce_membership"], ["crates/core/src/v2/membership.rs", "add, remove, and concurrent removals"]],
  },
]

const crates: [string, string, string][] = [
  ["deadbolt-core", "the pure model: device ids, signed DBF2 frames, membership and epochs, typed items, merging, heads. no io, no async.", "crates/core"],
  ["deadbolt-pack", "v2 storage: append-only framed logs, immutable checkpoint packs and sealed local state with its crash rules.", "crates/pack"],
  ["deadbolt-engine", "the sans-io vault engine: items, autofill, forms, passkeys, secrets, ssh keys and activity, over host-supplied storage and time.", "crates/engine"],
  ["deadbolt-net", "iroh endpoint, the membership gate, deadbolt/sync/1 and deadbolt/pair/3, qr rendering.", "crates/net"],
  ["deadbolt-remote", "blind remote sync: s3/r2 sigv4 and webdav, canonical object names, and the planner that refuses rollback and withholding.", "crates/remote"],
  ["deadbolt-send", "send links: sealing and delivery over iroh or the vault's remote store, with a wasm receiver for the site.", "crates/send"],
  ["deadbolt-cli", "the deadbolt binary: commands, the background daemon, broker, mcp, simulator and updater.", "crates/cli"],
  ["deadbolt-app", "the Rune desktop app, built as its own deadbolt-ui binary so the cli stays headless.", "crates/app"],
  ["deadbolt-enclave", "the macOS touch id helper: one signed binary, pinned by sha-256 wherever it's checked.", "crates/enclave"],
  ["deadbolt-ffi", "swift bindings for the autofill appex: daemon client, socket and the daemon's code check.", "crates/ffi"],
  ["deadbolt-viewer", "zero-kdf, read-only checkpoint reader for the mobile autofill extension.", "crates/viewer"],
  ["extension", "the chromium mv3 extension, talking to deadbolt browser-host over native messaging.", "extension"],
]

const Audition = lazy(() => import("../sound/Audition.tsx").then(m => ({ default: m.Audition })))
const showSounds = typeof location !== "undefined" && new URLSearchParams(location.search).has("sounds")

export function Architecture() {
  return <div className="site">
    <Ink />
    <main>
      <nav className="nav"><a href="/">← deadbolt</a><span>architecture</span></nav>
      <Masthead />
      <p className="description">how deadbolt works, one moving diagram at a time. each diagram waits on its first step: press play to run it through, step with prev and next (or ← and → while it's under the pointer), click a segment of the bar under it to jump, or drag along the bar to scrub.</p>
      {showSounds && <Suspense fallback={null}><Audition /></Suspense>}
      <ol className="toc">
        {chapters.map(c => <li key={c.id}><a href={`#${c.id}`}>{c.title}</a></li>)}
        <li><a href="#code">the code</a></li>
      </ol>

      {chapters.map((c, i) => <section key={c.id} id={c.id} className="chapter">
        <span className="chapter-number">{String(i + 1).padStart(2, "0")}</span>
        <h2>{c.title}</h2>
        {c.body}
        <div className="bleed">{c.scene}</div>
        {c.why && <div className="callout">{c.why}</div>}
        <dl className="in-code"><dt>in the code</dt>{c.code.map(([path, note]) => <dd key={path}><Src path={path} /> <span className="dim">{note}</span></dd>)}</dl>
      </section>)}

      <section id="code" className="chapter">
        <span className="chapter-number">{String(chapters.length + 1).padStart(2, "0")}</span>
        <h2>the code</h2>
        <table>
          <thead><tr><th>crate</th><th>what it does</th></tr></thead>
          <tbody>{crates.map(([name, what, path]) => <tr key={name}><td><Src path={path}>{name}</Src></td><td>{what}</td></tr>)}</tbody>
        </table>

        <h3>build and test</h3>
        <pre>{`$ bun run check              `}<span className="output">{"# extension typecheck, tests and build, fmt, clippy, tests, deny, machete"}</span>{`
$ cargo build -j 2
$ cargo test -j 2            `}<span className="output">{"# core, pack, engine, net and multi-device cli tests"}</span>{`
$ cargo build --release -j 2 `}<span className="output">{"# target/release/deadbolt"}</span></pre>
        <p className="dim">the cli tests run real daemons for several devices on localhost, with <code>DEADBOLT_NET=local</code> and a fast kdf. pushes to <code>dev</code> publish a signed dev build, and <code>production</code> fast-forwards to a signed stable release.</p>

        <h3>rough edges</h3>
        <ul className="plain">
          <li>deadbolt is alpha: a v1 store is moved to v2 by its next unlock, and <code>deadbolt migrate</code> does that unlock by name.</li>
          <li>a device keeps every version of every item locally; a remote store collects behind checkpoints, but that doesn't shrink local history.</li>
          <li>the extension is chromium mv3 only: there's no safari or firefox build.</li>
          <li>the mobile autofill path is read-only: it reads a checkpoint pack and seals offline saves to an outbox, never writing the vault.</li>
        </ul>

        <h3>working on it</h3>
        <ol className="plain">
          <li>start with <Src path="docs/design.md" /> for the model, <Src path="docs/simulation.md" /> before changing sync or pairing, and <Src path="docs/releasing.md" /> for releases.</li>
          <li><code>bun run check</code> is the gate a pr has to pass; <code>bash scripts/file-size.sh</code> keeps files and folders from growing unchecked.</li>
          <li>each crate has one integration-test binary: add tests as modules of it, not as new files in <code>tests/</code>.</li>
        </ol>
      </section>

      <footer>deadbolt · <a className="link" href="/">home</a> · <a className="link" href="/changelog">changelog</a> · <a className="link" href="https://github.com/anomalyco/deadbolt">github</a></footer>
    </main>
  </div>
}
