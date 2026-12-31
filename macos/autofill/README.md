# Deadbolt macOS AutoFill Extension

Scaffold for `DeadboltAutoFill.appex` (`anomaly.blood-deadbolt.autofill`). It reads `autofill-snapshot.json` (schema v1) from the shared App Group container `group.anomaly.blood-deadbolt`.

## Typecheck

```sh
swiftc -typecheck -swift-version 6 -target arm64-apple-macosx14.0 \
  -framework AuthenticationServices -framework AppKit \
  macos/autofill/CredentialProviderViewController.swift
```

## Build & Signing

Apple Developer signing and an App Groups provisioning profile are required for macOS to register the `.appex` under **System Settings -> AutoFill & Passwords** (ad-hoc builds are ignored by `pluginkit`).

1. Compile with `-application-extension -parse-as-library -module-name DeadboltAutoFill -Xlinker -e -Xlinker _NSExtensionMain` into `Deadbolt.app/Contents/PlugIns/DeadboltAutoFill.appex/Contents/MacOS/DeadboltAutoFill`.
2. Copy `Info.plist` into `Contents/Info.plist` and embed your provisioning profile at `Contents/embedded.provisionprofile`.
3. Sign with `codesign --force --options runtime --timestamp --entitlements macos/autofill/DeadboltAutoFill.entitlements --sign "<Developer ID>"`, then re-sign the enclosing `Deadbolt.app`.
