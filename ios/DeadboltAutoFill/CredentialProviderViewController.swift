import AuthenticationServices
import SwiftUI

/// Deadbolt's Credential Provider. Every path shows UI and runs Face ID: the
/// silent `provideCredentialWithoutUserInteraction` always answers
/// `.userInteractionRequired`, so nothing is ever filled unseen.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var hosted: UIViewController?
    private var hasCompleted = false

    // MARK: - Lists

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        show(.passwords(sites: Self.sites(serviceIdentifiers)))
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        show(.passkeys(
            rpId: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash,
            allowed: requestParameters.allowedCredentials,
            sites: Self.sites(serviceIdentifiers)
        ))
    }

    @available(iOS 18.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        show(.oneTimeCodes(sites: Self.sites(serviceIdentifiers)))
    }

    @available(iOS 18.0, *)
    override func prepareInterfaceForUserChoosingTextToInsert() {
        let model = TextInsertModel(
            complete: { [weak self] text in
                self?.completeOnce { $0.completeRequest(withTextToInsert: text, completionHandler: nil) }
            },
            cancel: { [weak self] code in
                self?.cancel(code)
            }
        )
        present(TextInsertView(model: model))
    }

    // MARK: - QuickType picks

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        cancel(.userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        guard let itemId = credentialRequest.credentialIdentity.recordIdentifier else {
            return cancel(.credentialIdentityNotFound)
        }
        switch credentialRequest.type {
        case .password:
            show(.identity(itemId: itemId, kind: .password))
        case .passkeyAssertion:
            guard let request = credentialRequest as? ASPasskeyCredentialRequest,
                  let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
            else { return cancel(.failed) }
            show(.identity(itemId: itemId, kind: .passkey(
                rpId: identity.relyingPartyIdentifier, clientDataHash: request.clientDataHash
            )))
        default:
            if #available(iOS 18.0, *), credentialRequest.type == .oneTimeCode {
                show(.identity(itemId: itemId, kind: .oneTimeCode))
            } else {
                cancel(.failed)
            }
        }
    }

    // MARK: - Passkey registration

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity,
              // An empty list means the site accepts the WebAuthn default, ES256.
              request.supportedAlgorithms.isEmpty || request.supportedAlgorithms.contains(.ES256)
        else { return cancel(.failed) }
        var excluded: [Data] = []
        if #available(iOS 18.0, *) {
            excluded = request.excludedCredentials?.map(\.credentialID) ?? []
        }
        show(.registration(OutboxPasskeyRequest(
            rpId: identity.relyingPartyIdentifier,
            username: identity.userName,
            userHandle: identity.userHandle,
            clientDataHash: request.clientDataHash,
            displayName: nil,
            title: nil,
            excludeCredentials: excluded
        )))
    }

    // MARK: - Save passwords

    @available(iOS 26.2, *)
    override func performWithoutUserInteractionIfPossible(savePasswordRequest: ASSavePasswordRequest) {
        cancel(.userInteractionRequired)
    }

    @available(iOS 26.2, *)
    override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
        if SavePasswordSessionCache.alreadySaved(request: savePasswordRequest) {
            completeOnce { $0.completeSavePasswordRequest(completionHandler: nil) }
            return
        }
        let model = SavePasswordModel(
            request: savePasswordRequest,
            complete: { [weak self] in
                self?.completeOnce { $0.completeSavePasswordRequest(completionHandler: nil) }
            },
            cancel: { [weak self] code in
                self?.cancel(code)
            }
        )
        present(SavePasswordView(model: model))
    }

    // MARK: - Generate passwords

    @available(iOS 26.2, *)
    override func performWithoutUserInteraction(generatePasswordsRequest: ASGeneratePasswordsRequest) {
        let url: String? = switch generatePasswordsRequest.serviceIdentifier.type {
        case .domain, .URL:
            generatePasswordsRequest.serviceIdentifier.identifier
        case .app:
            nil
        @unknown default:
            nil
        }
        let request = PasswordGenerationRequest(
            url: url,
            passwordFieldRules: generatePasswordsRequest.passwordFieldPasswordRules,
            confirmPasswordFieldRules: generatePasswordsRequest.confirmPasswordFieldPasswordRules,
            passwordRulesFromQuirks: generatePasswordsRequest.passwordRulesFromQuirks
        )
        do {
            let candidates = try viewerGeneratePasswordCandidates(req: request)
            let results = candidates.map { candidate in
                let kind: ASGeneratedPassword.Kind = switch candidate.kind {
                case .strong: .strong
                case .alphanumeric: .alphanumeric
                case .passphrase: .passphrase
                }
                return ASGeneratedPassword(kind: kind, value: candidate.value)
            }
            guard !results.isEmpty else {
                cancel(.failed)
                return
            }
            completeOnce { $0.completeGeneratePasswordRequest(results: results, completionHandler: nil) }
        } catch {
            cancel(.failed)
        }
    }

    // MARK: - Plumbing

    private func show(_ request: AutoFillRequest) {
        let model = AutoFillModel(request: request) { [weak self] result in self?.finish(result) }
        present(AutoFillPickerView(model: model))
    }

    private func present<Content: View>(_ rootView: Content) {
        let host = UIHostingController(rootView: rootView)
        hosted?.willMove(toParent: nil)
        hosted?.view.removeFromSuperview()
        hosted?.removeFromParent()
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(host.view)
        host.didMove(toParent: self)
        hosted = host
    }

    private func finish(_ result: AutoFillResult) {
        switch result {
        case .password(let credential):
            completeOnce { $0.completeRequest(withSelectedCredential: credential, completionHandler: nil) }
        case .assertion(let credential):
            completeOnce { $0.completeAssertionRequest(using: credential, completionHandler: nil) }
        case .registration(let credential):
            completeOnce { $0.completeRegistrationRequest(using: credential, completionHandler: nil) }
        case .oneTimeCode(let code):
            if #available(iOS 18.0, *) {
                completeOnce { $0.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil) }
            } else {
                cancel(.failed)
            }
        case .cancel(let code):
            cancel(code)
        }
    }

    private func cancel(_ code: ASExtensionError.Code) {
        completeOnce { $0.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue)) }
    }

    private func completeOnce(_ action: (ASCredentialProviderExtensionContext) -> Void) {
        guard !hasCompleted else { return }
        hasCompleted = true
        action(extensionContext)
    }

    /// The sites iOS named, as hosts or URLs Rust's site lookup accepts.
    static func sites(_ identifiers: [ASCredentialServiceIdentifier]) -> [String] {
        identifiers.map(\.identifier).filter { !$0.isEmpty }
    }
}