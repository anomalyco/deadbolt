import SwiftUI

/// A list beside the screen its rows open: two columns in a regular width
/// (iPad), one stack in a compact width (iPhone), where a row pushes. The
/// list drives `selection` through `List(selection:)`; each selection gets a
/// fresh detail stack, so whatever it pushed never outlives it.
struct ListDetailSplit<Route: Hashable, List: View, Detail: View, Placeholder: View>: View {
    @Binding var selection: Route?
    @ViewBuilder let list: () -> List
    @ViewBuilder let detail: (Route) -> Detail
    @ViewBuilder let placeholder: () -> Placeholder

    var body: some View {
        NavigationSplitView {
            list()
                .navigationSplitViewColumnWidth(min: 320, ideal: 375, max: 460)
        } detail: {
            if let selection {
                NavigationStack { detail(selection) }
                    .id(selection)
            } else {
                placeholder()
            }
        }
        .navigationSplitViewStyle(.balanced)
    }
}
