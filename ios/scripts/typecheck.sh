#!/usr/bin/env bash
# Typechecks the iOS targets with only the Command Line Tools (no Xcode, no iOS SDK):
# a scratch copy of the sources compiles as Mac Catalyst against the macOS SDK's
# iOSSupport frameworks. Needs Generated/DeadboltCore.xcframework
# (`blood run tools.main -- ios-core`). The Xcode build (scripts/build.sh) is the real check.
set -euo pipefail
cd "$(dirname "$0")/.."

SDK=$(xcrun --sdk macosx --show-sdk-path)
SUPPORT="$SDK/System/iOSSupport"
HEADERS="$PWD/Generated/DeadboltCore.xcframework/ios-arm64/Headers/DeadboltCore"
[ -f "$HEADERS/deadbolt.h" ] || { echo "missing Generated/DeadboltCore.xcframework; run: blood run tools.main -- ios-core" >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cp -R Deadbolt DeadboltAutoFill DeadboltSafari DeadboltControls Shared "$WORK/"
cd "$WORK"
# iOS-only APIs Mac Catalyst lacks. The AutoFill principal class is system glue built on
# iOS-only extension requests (text insertion, password generation, saving); only Xcode checks it.
rm DeadboltAutoFill/CredentialProviderViewController.swift
perl -0pi -e 's/\n        \.tabViewBottomAccessory\(.*?\n        \}//s' Deadbolt/App/MainTabs.swift
perl -0pi -e 's/    \@available\(iOS 27\.0, \*\)\n.*IntentExecutionTargets.*\n//g' Deadbolt/Intents/SystemActions.swift
# Password saving (ASSavePasswordRequest) is iOS 26.2: stand it in when the SDK predates it.
if ! grep -rqs ASSavePasswordRequest "$SUPPORT/System/Library/Frameworks/AuthenticationServices.framework/Headers"; then
  cat > DeadboltAutoFill/TypecheckSavePasswordStub.swift <<'SWIFT'
import AuthenticationServices

final class ASSavePasswordRequest: NSObject {
    enum Event { case generatedPasswordFilled, userInitiated, formDidDisappear }
    let serviceIdentifier = ASCredentialServiceIdentifier(identifier: "", type: .domain)
    let title: String? = nil
    let sessionID = ""
    let credential = ASPasswordCredential(user: "", password: "")
    let event = Event.userInitiated
}

extension ASCredentialServiceIdentifier {
    var displayName: String? { nil }
}

extension ASCredentialServiceIdentifier.IdentifierType {
    static var app: Self { .domain }
}

extension ASCredentialProviderExtensionContext {
    func completeSavePasswordRequest(completionHandler: ((Bool) -> Void)?) {}
}
SWIFT
fi

FLAGS=(
  -typecheck -swift-version 6 -target arm64-apple-ios26.1-macabi -sdk "$SDK"
  -Fsystem "$SUPPORT/System/Library/Frameworks" -I "$SUPPORT/usr/include"
  -Xcc -fmodule-map-file="$HEADERS/module.modulemap" -I "$HEADERS"
)

check() {
  local module=$1
  shift
  echo "==> typecheck $module"
  find "$@" -name '*.swift' -print0 | xargs -0 xcrun swiftc "${FLAGS[@]}" -module-name "$module" ${EXTRA:-} 2>&1 \
    | grep -v "deprecated in Mac Catalyst" || true
  find "$@" -name '*.swift' -print0 | xargs -0 xcrun swiftc "${FLAGS[@]}" -module-name "$module" ${EXTRA:-} >/dev/null 2>&1
}

check Deadbolt Deadbolt Shared
EXTRA=-application-extension check DeadboltAutoFill DeadboltAutoFill Shared
EXTRA=-application-extension check DeadboltSafari DeadboltSafari Shared/AppGroup.swift Shared/KeychainStore.swift Shared/Core
EXTRA=-application-extension check DeadboltControls DeadboltControls Deadbolt/Intents/SystemActions.swift
echo "ok: typecheck"