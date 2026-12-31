# Deadbolt macOS AutoFill extension

`DeadboltAutoFill.appex` (`anomaly.blood-deadbolt.autofill`) is a Blood executable: `main`
registers `DeadboltAutoFillViewController` (an `ASCredentialProviderViewController` subclass built
with the Objective-C runtime) and calls `NSExtensionMain`. It reads `autofill-snapshot.json`
(schema v1, `model.blood`) from the App Group container `group.anomaly.blood-deadbolt` and gates
every fill on user presence (Touch ID or the account password) through a Secure Enclave key.

## Build and package

```sh
blood run tools.main -- build-enclave   # .build/deadbolt-enclave and .build/DeadboltAutoFill
blood run tools.main -- package-app     # Deadbolt.app/Contents/PlugIns/DeadboltAutoFill.appex
pluginkit -a .build/Deadbolt.app/Contents/PlugIns/DeadboltAutoFill.appex
pluginkit -m -v -i anomaly.blood-deadbolt.autofill
```

`.build/DeadboltAutoFill --selftest <service-url> [query]` drives the controller outside an
extension host and prints the rows it would list.

## Signing

Ad hoc builds register with `pluginkit` but are signed with only the sandbox and App Group
entitlements: AMFI kills a process that claims
`com.apple.developer.authentication-services.autofill-credential-provider` without a provisioning
profile, so macOS will not run an ad hoc provider. For a usable build set
`DEADBOLT_SIGN_IDENTITY` to a Developer ID identity, embed the provisioning profile at
`Contents/embedded.provisionprofile`, and `package-app` signs the `.appex` with
`DeadboltAutoFill.entitlements`.
