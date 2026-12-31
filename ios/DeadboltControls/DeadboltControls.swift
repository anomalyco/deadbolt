import AppIntents
import SwiftUI
import WidgetKit

// Controls for Control Center, the Lock Screen and the Action button. They
// run without Face ID, so none of them shows anything from the vault: Lock
// works in the background, and the others open Deadbolt, which waits for
// unlock before acting. This extension links no Deadbolt core.

@main
struct DeadboltControlsBundle: WidgetBundle {
    var body: some Widget {
        LockControl()
        SearchControl()
        GeneratorControl()
        ScanCodeControl()
    }
}

struct LockControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "anomaly.deadbolt.ios.controls.lock") {
            ControlWidgetButton(action: LockDeadboltIntent()) {
                Label("Lock Deadbolt", systemImage: "lock.fill")
            }
        }
        .displayName("Lock Deadbolt")
        .description("Locks your vaults on this device.")
    }
}

struct SearchControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "anomaly.deadbolt.ios.controls.search") {
            ControlWidgetButton(action: SearchDeadboltIntent()) {
                Label("Search Deadbolt", systemImage: "magnifyingglass")
            }
        }
        .displayName("Search Deadbolt")
        .description("Opens Deadbolt to search your items.")
    }
}

struct GeneratorControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "anomaly.deadbolt.ios.controls.generator") {
            ControlWidgetButton(action: OpenGeneratorIntent()) {
                Label("Generate Password", systemImage: "key.fill")
            }
        }
        .displayName("Generate Password")
        .description("Opens Deadbolt's password generator.")
    }
}
struct ScanCodeControl: ControlWidget {
    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(kind: "anomaly.deadbolt.ios.controls.scan-code") {
            ControlWidgetButton(action: ScanVerificationCodeIntent()) {
                Label("Scan Verification Code", systemImage: "qrcode.viewfinder")
            }
        }
        .displayName("Scan Verification Code")
        .description("Opens Deadbolt's scanner to add a verification code.")
    }
}
