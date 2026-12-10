import SwiftUI

// Placeholders until the settings and approval screens land. Delete this file with them.

struct SettingsView: View { var body: some View { Text("Settings").navigationTitle("Settings") } }
struct ApprovalBanner: View {
    let approval: MobilePendingApproval
    var more = 0
    let action: () -> Void
    var body: some View { Button("Approval", action: action) }
}
struct ApprovalSheetView: View {
    let approval: MobilePendingApproval
    var body: some View { Text("Approval") }
}
/// The remote storage fields for S3, Cloudflare R2 and WebDAV, as `Form` sections.
struct RemoteFields: View {
    @Binding var draft: RemoteDraft
    var body: some View { Text("Remote") }
}
