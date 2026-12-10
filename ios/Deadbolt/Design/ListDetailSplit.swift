import SwiftUI

/// A list beside the screen its rows open: two columns where both fit
/// (iPad), always both, one stack where they don't (iPhone, iPad mini in
/// portrait, a narrow window), list first, where a row pushes. The list
/// drives `selection` through `List(selection:)`; each selection gets a
/// fresh detail stack, so whatever it pushed never outlives it.
struct ListDetailSplit<Route: Hashable, List: View, Detail: View, Placeholder: View>: View {
    @Binding var selection: Route?
    @ViewBuilder let list: () -> List
    @ViewBuilder let detail: (Route) -> Detail
    @ViewBuilder let placeholder: () -> Placeholder
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var width: CGFloat = 0
    @State private var columns = NavigationSplitViewVisibility.all
    @State private var compactColumn = NavigationSplitViewColumn.sidebar

    /// The list's usual width and the least an item needs beside it.
    static var twoColumnWidth: CGFloat { 375 + 420 }

    /// Too narrow for both: collapse to one stack, the way a compact width does.
    private var oneColumn: Bool { width > 0 && width < Self.twoColumnWidth }

    var body: some View {
        NavigationSplitView(columnVisibility: $columns, preferredCompactColumn: $compactColumn) {
            list()
                .navigationSplitViewColumnWidth(min: 320, ideal: 375, max: 460)
                // Both columns always show: the tab bar's sidebar button is the only one.
                .toolbar(removing: .sidebarToggle)
        } detail: {
            if let selection {
                NavigationStack { detail(selection) }
                    .id(selection)
            } else {
                placeholder()
            }
        }
        .navigationSplitViewStyle(.balanced)
        .environment(\.horizontalSizeClass, oneColumn ? .compact : sizeClass)
        .onGeometryChange(for: CGFloat.self) { $0.size.width.rounded(.down) } action: { width = $0 }
    }
}

extension View {
    /// For a `ListDetailSplit` list, right on the `List` (before its
    /// toolbar, which would turn gray too). The selected row is filled with
    /// the tint under white text, and the app's tint is near-white in dark
    /// mode: there the fill is a neutral gray instead.
    func selectionReadable() -> some View {
        modifier(SelectionReadable())
    }
}

private struct SelectionReadable: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme

    func body(content: Content) -> some View {
        content.tint(colorScheme == .dark ? Color(uiColor: .systemGray3) : nil)
    }
}
