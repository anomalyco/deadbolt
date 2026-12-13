import AuthenticationServices
import SwiftUI

/// What other apps hand to Deadbolt, shown over any screen once unlocked:
/// a verification-code link (the Camera app, a website) and a Credential
/// Exchange import. RootView adds it once, beside the pairing sheet.
struct IncomingSheets: ViewModifier {
    @Environment(AppModel.self) private var model
    #if DEBUG
    @State private var demo: DemoSheet?
    #endif

    func body(content: Content) -> some View {
        content
            .sheet(item: Binding(
                get: { model.presentedOtpLink },
                set: { if $0 == nil, let shown = model.presentedOtpLink { model.endOtpLink(shown.id) } }
            )) { link in
                AddCodeSheet(link: link)
                    .trackedSheet(yieldsToLinks: false, opensItself: true)
                    .environment(model)
            }
            .sheet(item: Binding(
                get: { model.presentedCredentialImport },
                set: { if $0 == nil, let shown = model.presentedCredentialImport { model.endCredentialImport(shown.id) } }
            )) { request in
                CredentialImportSheet(request: request)
                    .trackedSheet(yieldsToLinks: false, opensItself: true)
                    .environment(model)
            }
            // Another app chose Deadbolt in the system's export sheet; this
            // can arrive at launch, while locked.
            .onContinueUserActivity(ASCredentialExchangeActivity) { activity in
                guard let token = activity.userInfo?[ASCredentialImportToken] as? UUID else { return }
                model.receiveCredentialImport(token: token)
            }
            #if DEBUG
            .task(id: !model.vaults.isEmpty && model.phase == .unlocked) { demoRoutes() }
            .sheet(item: $demo) { sheet in
                Group {
                    switch sheet {
                    case .scan:
                        CodeScanSheet { model.receiveOtpLink($0.uri) }
                    case let .file(plan):
                        NavigationStack { ImportView(plan: plan) }
                    case let .exchange(data):
                        CredentialImportSheet(request: CredentialImportRequest(token: UUID()), demo: data)
                    }
                }
                .trackedSheet()
                .environment(model)
            }
            #endif
    }

    #if DEBUG
    enum DemoSheet: Identifiable {
        case scan
        case file(ImportPlan?)
        case exchange(ASExportedCredentialData)

        var id: String {
            switch self {
            case .scan: "scan"
            case .file: "file"
            case .exchange: "exchange"
            }
        }
    }

    /// `otp-link[:Issuer]` (a setup link arrives, GitHub by default),
    /// `otp-link-twice` (a second one arrives while the first is open: it
    /// waits), `otp-hotp` (one that's refused), `otp-hotp-action` (a
    /// Shortcut's generator asked for while that alert is up: it waits for
    /// OK), `code-scan`, `import` (a Bitwarden JSON sample), `import-csv`
    /// (Apple Passwords), `import-start`, `cx-import`.
    private func demoRoutes() {
        guard !model.vaults.isEmpty, model.phase == .unlocked else { return }
        if Demo.takes("otp-link-twice") {
            let link = "otpauth://totp/GitHub:ryan%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
            if let url = URL(string: link) { model.handleIncomingURL(url) }
            Task {
                try? await Task.sleep(for: .seconds(2.5))
                let second = "otpauth://totp/Fastmail:ryan%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Fastmail"
                if let url = URL(string: second) { model.handleIncomingURL(url) }
            }
        } else if Demo.takes("otp-hotp-action"), let url = URL(string: "otpauth://hotp/Bank:ryan?secret=JBSWY3DPEHPK3PXP&counter=3") {
            model.handleIncomingURL(url)
            Task {
                try? await Task.sleep(for: .seconds(1))
                SystemActionInbox.deliver(.generator)
            }
        } else if Demo.takes("otp-link") {
            let issuer = Demo.routeArgument ?? "GitHub"
            let link = "otpauth://totp/\(issuer):ryan%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=\(issuer)"
            if let url = URL(string: link) { model.handleIncomingURL(url) }
        } else if Demo.takes("otp-hotp"), let url = URL(string: "otpauth://hotp/Bank:ryan?secret=JBSWY3DPEHPK3PXP&counter=3") {
            model.handleIncomingURL(url)
        } else if Demo.takes("code-scan") {
            demo = .scan
        } else if Demo.takes("import-start") {
            demo = .file(nil)
        } else if Demo.takes("import-csv") {
            demo = .file(try? FileImport.plan(Data(ImportSamples.applePasswordsCSV.utf8)).get())
        } else if Demo.takes("import") {
            demo = .file(try? FileImport.plan(ImportSamples.bitwardenJSON()).get())
        } else if Demo.takes("cx-import") {
            demo = .exchange(ImportSamples.credentialExchange())
        }
    }
    #endif
}

extension View {
    func incomingSheets() -> some View { modifier(IncomingSheets()) }
}