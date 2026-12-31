import AuthenticationServices
import SwiftUI

/// Deadbolt's Credential Provider. Every path shows UI and runs Face ID: the
/// silent `provideCredentialWithoutUserInteraction` always answers
/// `.userInteractionRequired`, so nothing is ever filled unseen.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var hosted: UIViewController?
    private var requestToken: UInt64 = 0
    private var completedToken: UInt64 = 0
    private var isVisible = false
    private var pendingUnlock: (token: UInt64, run: @MainActor () -> Void)?

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        isVisible = true
        runPendingUnlockIfVisible()
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        isVisible = false
    }

    // MARK: - Lists

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let token = beginRequest()
        show(.passwords(sites: Self.sites(serviceIdentifiers)), token: token)
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        let token = beginRequest()
        show(.passkeys(
            rpId: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash,
            allowed: requestParameters.allowedCredentials,
            sites: Self.sites(serviceIdentifiers)
        ), token: token)
    }

    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let token = beginRequest()
        show(.oneTimeCodes(sites: Self.sites(serviceIdentifiers)), token: token)
    }

    override func prepareInterfaceForUserChoosingTextToInsert() {
        let token = beginRequest()
        let model = TextInsertModel(
            complete: { [weak self] text in
                self?.completeOnce(token: token) { $0.completeRequest(withTextToInsert: text, completionHandler: nil) }
            },
            cancel: { [weak self] code in
                self?.cancel(code, token: token)
            }
        )
        present(TextInsertView(model: model))
        scheduleUnlock(token: token) { Task { await model.unlock() } }
    }

    // MARK: - QuickType picks

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        _ = beginRequest()
        cancelUserInteractionRequired()
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        let token = beginRequest()
        guard let itemId = credentialRequest.credentialIdentity.recordIdentifier else {
            return cancel(.credentialIdentityNotFound, token: token)
        }
        switch credentialRequest.type {
        case .password:
            show(.identity(itemId: itemId, kind: .password), token: token)
        case .passkeyAssertion:
            guard let request = credentialRequest as? ASPasskeyCredentialRequest,
                  let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
            else { return cancel(.failed, token: token) }
            show(.identity(itemId: itemId, kind: .passkey(
                rpId: identity.relyingPartyIdentifier, clientDataHash: request.clientDataHash
            )), token: token)
        case .oneTimeCode:
            show(.identity(itemId: itemId, kind: .oneTimeCode), token: token)
        default:
            cancel(.failed, token: token)
        }
    }

    // MARK: - Passkey registration

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        let token = beginRequest()
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity,
              // An empty list means the site accepts the WebAuthn default, ES256.
              request.supportedAlgorithms.isEmpty || request.supportedAlgorithms.contains(.ES256)
        else { return cancel(.failed, token: token) }
        let excluded = request.excludedCredentials?.map(\.credentialID) ?? []
        show(.registration(OutboxPasskeyRequest(
            rpId: identity.relyingPartyIdentifier,
            username: identity.userName,
            userHandle: identity.userHandle,
            clientDataHash: request.clientDataHash,
            displayName: nil,
            title: nil,
            excludeCredentials: excluded
        )), token: token)
    }

    // MARK: - Save passwords

    @available(iOS 26.2, *)
    override func performWithoutUserInteractionIfPossible(savePasswordRequest: ASSavePasswordRequest) {
        _ = beginRequest()
        cancelUserInteractionRequired()
    }

    @available(iOS 26.2, *)
    override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
        let token = beginRequest()
        let cacheKey = SavePasswordSessionCache.RequestKey(request: savePasswordRequest)
        Task { [weak self] in
            if await SavePasswordSessionCache.alreadySaved(cacheKey) {
                self?.completeOnce(token: token) { $0.completeSavePasswordRequest(completionHandler: nil) }
                return
            }
            guard let self, self.isCurrentRequest(token) else { return }
            let model = SavePasswordModel(
                request: savePasswordRequest,
                complete: { [weak self] in
                    self?.completeOnce(token: token) { $0.completeSavePasswordRequest(completionHandler: nil) }
                },
                cancel: { [weak self] code in
                    self?.cancel(code, token: token)
                }
            )
            self.present(SavePasswordView(model: model))
            self.scheduleUnlock(token: token) { Task { await model.unlock() } }
        }
    }

    // MARK: - Generate passwords

    @available(iOS 26.2, *)
    override func performWithoutUserInteraction(generatePasswordsRequest: ASGeneratePasswordsRequest) {
        let token = beginRequest()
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
        Task { [weak self] in
            do {
                let candidates = try await AutoFillVaultLoader.background {
                    try viewerGeneratePasswordCandidates(req: request)
                }
                guard let self else { return }
                let results = candidates.map { candidate in
                    let kind: ASGeneratedPassword.Kind = switch candidate.kind {
                    case .strong: .strong
                    case .alphanumeric: .alphanumeric
                    case .passphrase: .passphrase
                    }
                    return ASGeneratedPassword(kind: kind, value: candidate.value)
                }
                guard !results.isEmpty else {
                    self.cancel(.failed, token: token)
                    return
                }
                self.completeOnce(token: token) {
                    $0.completeGeneratePasswordRequest(results: results, completionHandler: nil)
                }
            } catch {
                self?.cancel(.failed, token: token)
            }
        }
    }

    // MARK: - Plumbing

    /// Starts a fresh request, allowing a reused view controller to complete
    /// subsequent requests while dropping stale callbacks from earlier ones.
    private func beginRequest() -> UInt64 {
        pendingUnlock = nil
        requestToken &+= 1
        if requestToken == 0 { requestToken = 1 }
        return requestToken
    }

    private func show(_ request: AutoFillRequest, token: UInt64) {
        let model = AutoFillModel(request: request) { [weak self] result in self?.finish(result, token: token) }
        present(AutoFillPickerView(model: model))
        scheduleUnlock(token: token) { Task { await model.unlock() } }
    }

    /// Defers Face ID until the sheet is actually on screen (`viewDidAppear`):
    /// iOS invokes the `prepare...` callbacks before presenting the extension,
    /// and `LAContext.evaluatePolicy` fails with `.notInteractive` ("User
    /// interaction is required.") if called before presentation finishes.
    private func scheduleUnlock(token: UInt64, _ run: @escaping @MainActor () -> Void) {
        pendingUnlock = (token, run)
        runPendingUnlockIfVisible()
    }

    private func runPendingUnlockIfVisible() {
        guard isVisible, let pending = pendingUnlock else { return }
        pendingUnlock = nil
        guard isCurrentRequest(pending.token) else { return }
        pending.run()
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

    private func finish(_ result: AutoFillResult, token: UInt64) {
        switch result {
        case .password(let credential):
            completeOnce(token: token) { $0.completeRequest(withSelectedCredential: credential, completionHandler: nil) }
        case .assertion(let credential):
            completeOnce(token: token) { $0.completeAssertionRequest(using: credential, completionHandler: nil) }
        case .registration(let credential):
            completeOnce(token: token) { $0.completeRegistrationRequest(using: credential, completionHandler: nil) }
        case .oneTimeCode(let code):
            completeOnce(token: token) { $0.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil) }
        case .cancel(let code):
            cancel(code, token: token)
        }
    }

    /// Cancels a silent entry point with `.userInteractionRequired` directly
    /// without latching completion: iOS follows up with `prepareInterface...`
    /// on the same view controller instance.
    private func cancelUserInteractionRequired() {
        extensionContext.cancelRequest(
            withError: NSError(
                domain: ASExtensionErrorDomain,
                code: ASExtensionError.Code.userInteractionRequired.rawValue
            )
        )
    }

    private func cancel(_ code: ASExtensionError.Code, token: UInt64) {
        completeOnce(token: token) { $0.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue)) }
    }

    private func isCurrentRequest(_ token: UInt64) -> Bool {
        token == requestToken && completedToken != token
    }

    private func completeOnce(token: UInt64, _ action: (ASCredentialProviderExtensionContext) -> Void) {
        guard isCurrentRequest(token) else { return }
        pendingUnlock = nil
        completedToken = token
        action(extensionContext)
    }

    /// The sites iOS named, as hosts or URLs the core's site lookup accepts.
    static func sites(_ identifiers: [ASCredentialServiceIdentifier]) -> [String] {
        identifiers.map(\.identifier).filter { !$0.isEmpty }
    }
}