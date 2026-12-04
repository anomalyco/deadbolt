import LocalAuthentication
import SwiftUI

struct LockedView: View {
    @Environment(AppModel.self) private var model

    private var biometry: (name: String, symbol: String) {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .touchID: return ("Touch ID", "touchid")
        case .opticID: return ("Optic ID", "opticid")
        default: return ("Face ID", "faceid")
        }
    }

    var body: some View {
        VStack(spacing: 20) {
            Spacer()
            Image(systemName: "lock.fill")
                .font(.system(size: 56))
                .foregroundStyle(.tint)
            Text("Deadbolt is locked")
                .font(.title2.bold())
            VStack(spacing: 4) {
                ForEach(model.records) { record in
                    Text(record.label + (record.isExpired() ? " (keys expired)" : ""))
                        .foregroundStyle(record.isExpired() ? .red : .secondary)
                }
            }
            .font(.callout)
            Spacer()
            Button {
                Task { await model.unlock() }
            } label: {
                Label("Unlock with \(biometry.name)", systemImage: biometry.symbol)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
            }
            .buttonStyle(.borderedProminent)
            .disabled(model.busy)
            .padding(.horizontal)
        }
        .padding()
        .task {
            // Ask at once, as other password managers do, unless a message
            // is up: Face ID can't show over an alert.
            if model.message == nil { await model.unlock() }
        }
    }
}
