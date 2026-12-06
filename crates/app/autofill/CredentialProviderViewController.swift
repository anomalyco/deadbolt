// Principal `NSExtension` view controller (`DeadboltAutoFill.CredentialProviderViewController`)
// for macOS AutoFill (`System Settings › General › AutoFill & Passwords`).

import AppKit
import AuthenticationServices
import Foundation

@MainActor
private final class SystemExtensionCompleter: ExtensionContextCompleting {
    /// The context itself, held strongly: completing or cancelling is how the
    /// request ends, and the controller around it may be torn down first.
    private let extensionContext: ASCredentialProviderExtensionContext

    init(controller: ASCredentialProviderViewController) {
        self.extensionContext = controller.extensionContext
    }

    func completePassword(
        user: String,
        password: String,
        beforeCompletion: (@Sendable () async -> Void)?
    ) {
        let ctx = extensionContext
        let credential = ASPasswordCredential(user: user, password: password)
        // Completion can end the extension's lifetime. Interactive requests
        // finish indexing first; silent fills pass no work and deliver now.
        guard let beforeCompletion else {
            ctx.completeRequest(withSelectedCredential: credential)
            return
        }
        Task { @MainActor in
            await beforeCompletion()
            ctx.completeRequest(withSelectedCredential: credential)
        }
    }

    func completeCredential(_ reply: AutofillReply, rpId: String) {
        switch reply {
        case let .autofillPasskeyAssertion(r):
            guard let handle = Data(base64URL: r.userHandle), let signature = Data(base64URL: r.signature),
                  let hash = Data(base64URL: r.clientDataHash), hash.count == 32,
                  let auth = Data(base64URL: r.authenticatorData), let id = Data(base64URL: r.credentialId)
            else { cancelRequest(code: .failed); return }
            let credential = ASPasskeyAssertionCredential(userHandle: handle, relyingParty: rpId,
                signature: signature, clientDataHash: hash, authenticatorData: auth, credentialID: id)
            extensionContext.completeAssertionRequest(using: credential, completionHandler: nil)
        case let .autofillPasskeyCreated(r):
            guard let hash = Data(base64URL: r.clientDataHash), hash.count == 32,
                  let id = Data(base64URL: r.credentialId), let attestation = Data(base64URL: r.attestationObject)
            else { cancelRequest(code: .failed); return }
            let credential = ASPasskeyRegistrationCredential(relyingParty: rpId,
                clientDataHash: hash, credentialID: id, attestationObject: attestation)
            extensionContext.completeRegistrationRequest(using: credential, completionHandler: nil)
        case let .autofillFill(r):
            guard #available(macOS 15.0, *), let code = r.values.totp, !code.isEmpty else {
                cancelRequest(code: .credentialIdentityNotFound); return
            }
            extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
        default:
            cancelRequest(code: .failed)
        }
    }
    func completeExtensionConfiguration() {
        extensionContext.completeExtensionConfigurationRequest()
    }

    func cancelRequest(code: ASExtensionError.Code) {
        let error = NSError(domain: ASExtensionErrorDomain, code: code.rawValue)
        extensionContext.cancelRequest(withError: error)
    }
}

public final class CredentialProviderViewController: ASCredentialProviderViewController {
    private lazy var completer = SystemExtensionCompleter(controller: self)
    private lazy var client = UnixSocketDaemonClient.live()
    private lazy var syncer = IdentitySyncer()
    private lazy var model: AutoFillControllerModel = {
        let m = AutoFillControllerModel(
            client: client,
            launcher: WorkspaceDaemonLauncher(),
            identitySyncer: syncer,
            completer: completer
        )
        m.onChange = { [weak self] in
            guard let self, self.isViewLoaded else { return }
            self.rootView.render()
            self.preferredContentSize = self.rootView.preferredSheetSize
        }
        return m
    }()

    private lazy var rootView = AutoFillRootView(model: model)

    override public func loadView() {
        view = rootView
        preferredContentSize = rootView.preferredSheetSize
    }

    override public func viewWillDisappear() {
        super.viewWillDisappear()
        rootView.clearSecrets()
        model.handleViewDisappearing()
    }

    private func otherCredential(_ request: any ASCredentialRequest, interactive: Bool) -> (AutofillCommand, String)? {
        if let request = request as? ASPasskeyCredentialRequest,
           let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity,
           let record = identity.recordIdentifier, let ref = LoginRef.fromRecordIdentifier(record) {
            return (.autofillPasskeyGet(rpId: identity.relyingPartyIdentifier, passkey: ref,
                clientDataHash: request.clientDataHash.base64URL,
                verify: .from(request.userVerificationPreference), interactive: interactive), identity.relyingPartyIdentifier)
        }
        if #available(macOS 15.0, *), let request = request as? ASOneTimeCodeCredentialRequest,
           let identity = request.credentialIdentity as? ASOneTimeCodeCredentialIdentity,
           let record = identity.recordIdentifier, let ref = LoginRef.fromRecordIdentifier(record) {
            let service = AutofillService.from(identity.serviceIdentifier)
            guard service.kind != .app || interactive else { return nil }
            return (.autofillFill(service: service.kind == .app ? nil : service, login: ref, want: [.totp], interactive: interactive), service.displayHost)
        }
        return nil
    }

    override public func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        _ = view
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity,
              (request.supportedAlgorithms.isEmpty || request.supportedAlgorithms.contains(.ES256)) else {
            completer.cancelRequest(code: .failed); return
        }
        var exclude: [String] = []
        if #available(macOS 15.0, *) {
            exclude = (request.excludedCredentials ?? []).map { $0.credentialID.base64URL }
        }
        model.beginCredential(.autofillPasskeyCreate(rpId: identity.relyingPartyIdentifier,
            clientDataHash: request.clientDataHash.base64URL, userId: identity.userHandle.base64URL,
            userName: identity.userName, userDisplayName: identity.userName, exclude: exclude,
            verify: .from(request.userVerificationPreference), interactive: true), rpId: identity.relyingPartyIdentifier)
    }

    override public func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        _ = view
        model.beginCredentialList(services: serviceIdentifiers.map(AutofillService.from),
            passkey: PasskeyRequest(rpId: requestParameters.relyingPartyIdentifier,
                clientDataHash: requestParameters.clientDataHash.base64URL,
                verify: .from(requestParameters.userVerificationPreference),
                allowed: requestParameters.allowedCredentials.map(\.base64URL)))
    }

    @available(macOS 15.0, *)
    override public func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        _ = view
        model.beginCredentialList(services: serviceIdentifiers.map(AutofillService.from), forOTP: true)
    }
    // MARK: - Silent AutoFill (`provideCredentialWithoutUserInteraction`)

    override public func provideCredentialWithoutUserInteraction(
        for credentialRequest: any ASCredentialRequest
    ) {
        if let (command, rpId) = otherCredential(credentialRequest, interactive: false) {
            Task { @MainActor [client, completer] in
                await AutoFillControllerModel.performSilentCredential(command, rpId: rpId, client: client, completer: completer)
            }
            return
        }
        guard credentialRequest.type == .password,
              let passwordReq = credentialRequest as? ASPasswordCredentialRequest,
              let identity = passwordReq.credentialIdentity as? ASPasswordCredentialIdentity
        else {
            completer.cancelRequest(code: .userInteractionRequired)
            return
        }

        let recordId = identity.recordIdentifier
        let user = identity.user
        let service = AutofillService.from(identity.serviceIdentifier)
        let clientRef = client
        let completerRef = completer

        Task { @MainActor in
            await AutoFillControllerModel.performSilentPasswordFill(
                recordIdentifier: recordId,
                fallbackUsername: user,
                service: service,
                client: clientRef,
                completer: completerRef
            )
        }
    }

    // MARK: - Interactive AutoFill (`prepareInterfaceToProvideCredential`)

    override public func prepareInterfaceToProvideCredential(
        for credentialRequest: any ASCredentialRequest
    ) {
        _ = view
        if let (command, rpId) = otherCredential(credentialRequest, interactive: true) {
            model.beginCredential(command, rpId: rpId)
            return
        }
        guard credentialRequest.type == .password,
              let passwordReq = credentialRequest as? ASPasswordCredentialRequest,
              let identity = passwordReq.credentialIdentity as? ASPasswordCredentialIdentity
        else {
            completer.cancelRequest(code: .failed)
            return
        }

        let service = AutofillService.from(identity.serviceIdentifier)
        model.beginDirectPasswordFill(
            recordIdentifier: identity.recordIdentifier,
            fallbackUsername: identity.user,
            service: service
        )
        preferredContentSize = rootView.preferredSheetSize
    }

    // MARK: - Credential Picker (`prepareCredentialList`)

    override public func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier]
    ) {
        _ = view
        let services = serviceIdentifiers.map(AutofillService.from)
        model.beginCredentialList(services: services)
        preferredContentSize = rootView.preferredSheetSize
    }

    // MARK: - System Settings Enablement (`prepareInterfaceForExtensionConfiguration`)

    override public func prepareInterfaceForExtensionConfiguration() {
        _ = view
        model.beginExtensionConfiguration()
        preferredContentSize = rootView.preferredSheetSize
    }
}
