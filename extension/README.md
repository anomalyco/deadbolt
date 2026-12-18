# Deadbolt Chromium Extension (Standalone MV3)

Standalone Manifest V3 browser extension powered directly by the pure-Blood
WebAssembly core (`apps/deadbolt-wasm/` -> `dist/deadbolt.wasm`).

- **Zero `nativeMessaging`**: does not require a local daemon or native host binary.
- **Zero WASM imports**: `dist/deadbolt.wasm` compiles with `IMPORTS: []`.
- **Encrypted-at-rest storage**: only the opaque CMT-4-encrypted `state_blob`,
  vault name, relay URL, public device metadata, and non-secret activity logs
  are stored in `chrome.storage.local`.

## Build

Requires `blood` (with `wasm32-unknown-unknown` target) and `bun`:

```sh
cd extension
bun run build
```

To rebuild only the TypeScript bundles (keeping the existing `dist/deadbolt.wasm`):

```sh
bun run build:js
```

## Test

```sh
bun test
```

## Load unpacked in Chrome / Brave

1. Open `chrome://extensions` (or `brave://extensions`).
2. Enable **Developer mode**.
3. Click **Load unpacked** and select this `extension/` directory.
