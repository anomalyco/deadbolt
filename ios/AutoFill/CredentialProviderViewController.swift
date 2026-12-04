import AuthenticationServices
import SwiftUI

/// Deadbolt in iOS AutoFill: passwords and passkey sign-ins, read straight
/// from each vault's pack with its viewer keys after Face ID. Nothing here
/// can write to a vault or create a passkey.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let model = PickerModel()

    override func viewDidLoad() {
        super.viewDidLoad()
        model.cancel = { [weak self] in
            self?.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
        }
        model.complete = { [weak self] pick in self?.complete(pick) }
        model.finish = { [weak self] in self?.extensionContext.completeExtensionConfigurationRequest() }
        let host = UIHostingController(rootView: PickerView(model: model))
        addChild(host)
        host.view.frame = view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(host.view)
        host.didMove(toParent: self)
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        model.appear()
    }

    // MARK: The picker

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        model.start(.sites(serviceIdentifiers.map(\.identifier)))
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        model.start(.passkeys(
            rpID: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash,
            allowed: Set(requestParameters.allowedCredentials.map(Base64URL.encode))
        ))
    }

    // MARK: A pick from the QuickType bar

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        // Every fill needs Face ID first.
        extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        guard let (vault, item) = Identities.parse(credentialRequest.credentialIdentity.recordIdentifier) else {
            extensionContext.cancelRequest(withError: ASExtensionError(.credentialIdentityNotFound))
            return
        }
        if let passkey = credentialRequest as? ASPasskeyCredentialRequest,
           let identity = passkey.credentialIdentity as? ASPasskeyCredentialIdentity {
            model.start(.one(vault: vault, item: item, passkey: (identity.relyingPartyIdentifier, passkey.clientDataHash)))
        } else {
            model.start(.one(vault: vault, item: item, passkey: nil))
        }
    }

    override func prepareInterfaceForExtensionConfiguration() {
        model.start(.configuration)
    }

    // MARK: Answers

    private func complete(_ pick: PickerModel.Pick) {
        switch pick {
        case let .password(user, password):
            extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password))
        case let .passkey(assertion, rpID, clientDataHash):
            extensionContext.completeAssertionRequest(using: ASPasskeyAssertionCredential(
                userHandle: assertion.userHandle,
                relyingParty: rpID,
                signature: assertion.signature,
                clientDataHash: clientDataHash,
                authenticatorData: assertion.authenticatorData,
                credentialID: assertion.credentialID
            ))
        case .failed:
            extensionContext.cancelRequest(withError: ASExtensionError(.failed))
        }
    }
}
