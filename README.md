# deadbolt

A decentralized password manager, in Rust. Your devices sync directly with each other over
[iroh](https://www.iroh.computer); a new device joins only by pairing from one you already have. No
accounts, no servers of our own.

Status: alpha. Every push to `dev` ships a build; there is no stable release yet.

## Install

Deadbolt comes as a CLI, a desktop app and a browser extension. Each is a device of its own: create
a vault on one, then add the others to it.

### The app and CLI

There is no stable release yet, so install the latest build of `dev`:

```sh
curl -fsSL https://deadbolt.pw/install | DEADBOLT_CHANNEL=dev sh
```

Or with bun or npm (Node 18+), the CLI and daemon (with the app on a glibc Linux desktop; on macOS
the app is Deadbolt.app, below):

```sh
bun add -g @deadbolt/cli@dev  # the latest dev build; @deadbolt/cli once stable releases start
npm i -g @deadbolt/cli@dev
```

bun skips the package's install script; the first `deadbolt` run links it instead.

The script installs `deadbolt` to `~/.local/bin` (set `DEADBOLT_INSTALL` to change it) and checks
its SHA-256. It works on macOS and Linux, x64 and arm64. On macOS you can get the app instead:
[Deadbolt.app (dev)](https://anoma.ly/release/deadbolt/desktop/dev/macos-arm64-dmg), a universal
build.

Once stable releases start, the script installs stable by default (`DEADBOLT_VERSION` pins one), and
Homebrew and [GitHub releases](https://github.com/anomalyco/deadbolt/releases) get them too:

```sh
brew install anomalyco/tap/deadbolt          # the CLI
brew install --cask anomalyco/tap/deadbolt   # Deadbolt.app for macOS, with its CLI
```

Run `deadbolt` in a terminal for the CLI, or `deadbolt app` (or Deadbolt from Applications,
Spotlight or your launcher) for the app. Bare `deadbolt` started outside a terminal opens the app
too; set `DEADBOLT_NO_UI=1` in scripts that must never get a window. The app is its own program,
`deadbolt-ui` (Deadbolt.app on macOS, beside `deadbolt` on glibc Linux); `deadbolt` itself is
headless and runs on a server with no display. On Linux the app's first opening adds Deadbolt to the
app launcher (`deadbolt desktop install` does it again, `deadbolt desktop uninstall` takes it out).
On Alpine and other musl systems the install script picks the static build, which has no app.

### First run

On your first device, create a vault:

```sh
deadbolt init
```

Or open the app and choose **Create a vault**.

To add another device, start on one that has the vault and finish on the new one:

```sh
deadbolt devices add     # on a device with the vault: shows a code (and a QR code for a phone)
deadbolt join <code>     # on the new device
```

In the app, **Devices › Add device** shows the code, and the new device's **Join** takes it. A code
works once, for 5 minutes.

### The browser extension

The extension works in Chromium-based browsers: Chrome, Brave, Arc, Edge, Chromium and Helium. It
is a Deadbolt device of its own: it keeps its own copy of the vault, unlocks with its own passphrase
and syncs with your other devices, so it needs nothing else installed
([`docs/extension-device.md`](docs/extension-device.md)). It isn't in the Chrome Web Store yet, so
you load it unpacked:

1. Download `deadbolt-extension-<version>.zip` from a release and unzip it into a new folder (or,
   with the CLI, `deadbolt browser install --extension-dir ~/deadbolt-extension` then `deadbolt
   update` keeps that folder current).
2. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and choose the
   folder.
3. Deadbolt opens its first run: **Create a vault**, or **Join from another device** with the code
   your app's **Devices › Add device** (or `deadbolt devices add`) shows.

Found a problem? [Open an issue](https://github.com/anomalyco/deadbolt/issues).

### Updating

```sh
deadbolt update
```

This updates Deadbolt.app or the `deadbolt` it runs from (running npm, pnpm, bun, yarn or Homebrew
when one of them installed it), and every extension folder registered with `deadbolt browser install
--extension-dir`. On macOS, a standalone `deadbolt` with a separate Deadbolt.app is offered both at
the same release, Deadbolt.app first (`--check` reports both; noninteractive updates need `--yes`). Reload the extension afterwards. The daemon checks for updates in the background
and only tells you (one line at a terminal at most once a day, and in the app's Settings; `deadbolt
update --check` asks on the spot); it never installs anything itself. `DEADBOLT_NO_UPDATE_CHECK=1`
turns the check off. Releases: [`docs/releasing.md`](docs/releasing.md).

### Not available yet

The mobile apps (iOS and Android) are in progress, and Safari AutoFill on macOS isn't in releases
yet.

## Secrets for commands

Put secrets in a command's environment or a file instead of printing them. A reference is
`deadbolt://[vault/]item/field`, the item by its title or short id:

```sh
deadbolt run --env GH_TOKEN=deadbolt://personal/GitHub/token -- gh release create v1
deadbolt run --env-file .env.tpl -- bun run dev       # KEY=deadbolt://… lines
deadbolt inject -i config.tpl -o config.json          # {{ deadbolt://… }}, written 0600
deadbolt read deadbolt://personal/GitHub/password     # prints one value
```

`run` conceals the values in the command's output (so the command's output is a pipe, not your
terminal: `--no-mask` keeps the terminal), passes stdin and signals through and exits with the
command's code. Masking stops accidents, not a command that means to show a value. `deadbolt
activity` lists every resolve, never a value.

While the vault is unlocked, any program running as you can read it without a prompt; see "Callers"
in [`docs/design.md`](docs/design.md).

## Send

Hand files, a secret or vault items to anyone through a one-time link. The Deadbolt daemon on this
computer serves it live until it is opened, expires (default 1h) or is revoked; nothing is uploaded
anywhere:

```sh
deadbolt send ./report.pdf --note "quarterly numbers"   # prints a deadbolt.pw/r link
cat key.pem | deadbolt send -                           # a secret from stdin
deadbolt send ls                                        # what is still open
```

Open the link in any browser, or in a terminal. `receive` needs no vault and no daemon, and takes
the whole link or only the part after `#`:

```sh
deadbolt receive 'https://deadbolt.pw/r#…'                      # a secret or item fields on stdout
deadbolt receive 'https://deadbolt.pw/r#…' --output ./downloads # files; --force overwrites
```

A short text value prints alone on stdout, an item's fields as `field<TAB>value`, and the title and
note go to stderr. Files are never written over without `--force` or outside `--output`. `--json`
prints `{title, note, values, files}`.

## Docs

- [`docs/design.md`](docs/design.md) — **the current v2 design** (signed `DBF2` frames, epoch keys,
  the 24-word recovery kit, never-rename pack files, blind HTTP remotes, and 5-word SPAKE2 pairing).
- [`docs/app.md`](docs/app.md) — the desktop app (Rune, in `crates/app`): architecture, screens,
  keyboard, motion, and the quick panel.
- [`docs/autofill.md`](docs/autofill.md) and
  [`docs/autofill-protocol.md`](docs/autofill-protocol.md) — browser and macOS AutoFill: domain
  rules, universal sign-in, passkeys, forms, threat model, and the native messaging wire protocol.
- [`docs/password-health.md`](docs/password-health.md) — offline `zxcvbn`/reuse/directory checks and
  opt-in k-anonymity HIBP breach lookups.
- [`docs/secrets.md`](docs/secrets.md) and [`docs/broker.md`](docs/broker.md) — `deadbolt run`,
  `inject`, `read`, `ask`, taint isolation, and HTTP/SigV4 secret brokering.
- [`docs/send.md`](docs/send.md) — Deadbolt Send: peer-to-peer one-time links opened in any browser
  or with `deadbolt receive`.
- [`docs/touch-id.md`](docs/touch-id.md), [`docs/simulation.md`](docs/simulation.md), and
  [`docs/releasing.md`](docs/releasing.md) — Secure Enclave quick unlock, deterministic sync
  simulation, and signed release pipeline.

## Site

`site/` is [deadbolt.pw](https://deadbolt.pw):

- `/`: the landing page
- `/architecture/`: an animated walkthrough of how sync and pairing work
- `/install`: the install script (`site/public/install`)
- `/r`: Deadbolt Send's receive page

```sh
cd site
bun install
bun run dev      # http://127.0.0.1:5197
bun run deploy   # build and deploy to deadbolt.pw with Wrangler
```

Building compiles Deadbolt Send's WebAssembly receiver first, which needs the
`wasm32-unknown-unknown` Rust target and `wasm-bindgen-cli` (see `docs/send.md`).

![The deadbolt.pw landing page](site/screenshots/above-the-fold.png)
