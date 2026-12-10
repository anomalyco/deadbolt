import SwiftUI

/// Creates or edits an item of any kind the schemas describe, as a sheet.
/// Saving sends only what changed. A secret left masked is kept as it is:
/// multiline secrets are only editable once revealed, and a masked field
/// typed into is replaced. A new login starts with a generated password
/// that follows the website's rules until the user changes it.
struct ItemEditorView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    /// Fixed when the editor opens: a vault switch or a sync behind the
    /// sheet never moves a new item or changes what an edit compares with.
    @State private var vaultId: String
    @State private var editing: MobileItemDetail?
    var opensGenerator = false
    var onSaved: (MobileItemDetail) -> Void

    @State private var kind: String
    @State private var name: String
    @State private var values: [String: String]
    @State private var favorite: Bool
    @State private var tags: [String]
    @State private var tagDraft = ""
    @State private var knownTags: [String] = []
    @State private var generating: GeneratorTarget?
    /// The one-time-code field a QR code is being scanned into.
    @State private var scanning: GeneratorTarget?
    /// A new login's password as the generator filled it in, until the
    /// user changes it: it isn't an edit to confirm, and a website typed
    /// afterwards regenerates it under that site's rules.
    @State private var autoPassword: String?
    @State private var busy = false
    @State private var error: String?
    @State private var confirmDiscard = false
    @AppStorage(GeneratorSheet.lengthKey, store: AppDefaults.store) private var length = GeneratorSheet.defaultLength
    @AppStorage(GeneratorSheet.symbolsKey, store: AppDefaults.store) private var symbols = true

    init(
        vaultId: String, editing: MobileItemDetail? = nil, kind: String = "login", opensGenerator: Bool = false,
        onSaved: @escaping (MobileItemDetail) -> Void = { _ in }
    ) {
        _vaultId = State(initialValue: vaultId)
        _editing = State(initialValue: editing)
        self.opensGenerator = opensGenerator
        self.onSaved = onSaved
        _kind = State(initialValue: editing?.kind ?? kind)
        _name = State(initialValue: editing?.name ?? "")
        _values = State(initialValue: Dictionary(
            (editing?.fields ?? []).map { ($0.name, $0.value) }, uniquingKeysWith: { first, _ in first }
        ))
        _favorite = State(initialValue: editing?.favorite ?? false)
        _tags = State(initialValue: editing?.tags ?? [])
    }

    /// Kinds a person can create by hand: not passkeys (sites make them),
    /// and nothing that needs a file.
    static let creatableKinds: [MobileItemSchema] = ItemSchemas.all.filter { schema in
        schema.kind != "passkey" && !schema.fields.contains { $0.required && $0.kind == "file" }
    }

    /// The fields to edit, in reading order: the schema's (minus files and
    /// links to other items), then any other fields the item already has.
    static func fields(kind: String, editing: MobileItemDetail?) -> [MobileFieldSchema] {
        let schema = ItemSchemas.schema(kind)?.fields ?? []
        let known = Set(schema.map(\.name))
        let custom = (editing?.fields ?? [])
            .filter { !known.contains($0.name) }
            .map { MobileFieldSchema(name: $0.name, kind: $0.kind, required: false, multiline: $0.kind == "note" || $0.value.contains("\n")) }
        let all = (schema + custom).filter { $0.kind != "file" && !ItemFields.editorLinks.contains($0.name) }
        return ItemFields.order(all.map(\.name), kind: kind).compactMap { name in all.first { $0.name == name } }
    }

    private var fields: [MobileFieldSchema] { Self.fields(kind: kind, editing: editing) }
    private var isNew: Bool { editing == nil }

    var body: some View {
        NavigationStack {
            Form {
                if let error {
                    Section { InlineError(message: error) }
                }
                Section {
                    if isNew {
                        Picker("Type", selection: $kind) {
                            ForEach(Self.creatableKinds, id: \.kind) { schema in
                                Label(schema.singular.capitalizedFirst, systemImage: ItemKind.symbol(schema.kind)).tag(schema.kind)
                            }
                        }
                    }
                    EditorRow(title: "Title") {
                        TextField("Title", text: $name, prompt: Text(titlePrompt ?? ""))
                            .textInputAutocapitalization(.words)
                            .accessibilityLabel("Title")
                    }
                }
                let main = fields.filter { $0.kind != "note" }
                if !main.isEmpty {
                    Section {
                        ForEach(main, id: \.name) { input($0) }
                    }
                }
                ForEach(fields.filter { $0.kind == "note" }, id: \.name) { field in
                    Section(ItemFields.title(field.name)) {
                        TextField(ItemFields.title(field.name), text: binding(field.name), prompt: Text(""), axis: .vertical)
                            .lineLimit(3...12)
                            .textContentType(nil)
                            .accessibilityLabel(ItemFields.title(field.name))
                    }
                }
                tagSection
                Section {
                    Toggle("Favorite", isOn: $favorite)
                }
            }
            .navigationTitle(isNew ? "New \(ItemSchemas.singular(kind).lowercased())" : (editing?.label ?? ""))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { toolbar }
            .disabled(busy)
        }
        .interactiveDismissDisabled(isDirty || busy)
        // A pairing link waits for unsaved changes rather than closing them.
        .trackedSheet(yieldsToLinks: !isDirty, busy: busy)
        .sheet(item: $generating) { target in
            GeneratorSheet(site: values["url"]) { generated in
                values[target.id] = generated
                if target.id == "password" { autoPassword = nil }
            }
            .trackedSheet()
            .environment(model)
        }
        .sheet(item: $scanning) { target in
            CodeScanSheet { values[target.id] = $0.uri }
                .trackedSheet()
                .environment(model)
        }
        .task { await loadTags() }
        .task(id: kind) { fillPassword() }
        .onChange(of: values["url"]) { fillPassword(regenerate: true) }
        .task {
            guard opensGenerator else { return }
            try? await Task.sleep(for: .milliseconds(600))
            generating = GeneratorTarget(id: "password")
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItem(placement: .cancellationAction) {
            Button(role: .cancel) {
                if isDirty { confirmDiscard = true } else { dismiss() }
            }
            .disabled(busy)
            .confirmationDialog("Discard changes?", isPresented: $confirmDiscard) {
                Button("Discard changes", role: .destructive) { dismiss() }
                Button("Keep editing", role: .cancel) {}
            }
        }
        ToolbarItem(placement: .confirmationAction) {
            Button(role: .confirm) { save() } label: {
                BusyLabel(busy: busy, busyAccessibilityLabel: "Saving") { Label("Save", systemImage: "checkmark") }
            }
            .disabled(!canSave)
        }
    }

    // MARK: Fields

    @ViewBuilder private func input(_ field: MobileFieldSchema) -> some View {
        let title = ItemFields.title(field.name)
        let text = binding(field.name)
        let prompt = field.required ? "Required" : nil
        switch field.kind {
        case "secret" where field.multiline:
            // Secure notes, private keys, license keys, recovery phrases:
            // kept as they are unless revealed and changed.
            SecretEditor(title: title, text: text, startsRevealed: original(field.name).isEmpty)
        case "secret", "otp":
            EditorRow(title: title) {
                SecretField(
                    title: title, text: text, purpose: .item,
                    prompt: field.kind == "otp" ? "Setup key or otpauth:// link" : (prompt ?? "")
                )
                .keyboardType(Self.keyboard(for: field, kind: kind))
            } accessory: {
                if ["password", "passphrase"].contains(field.name) {
                    Button("Generate") { generating = GeneratorTarget(id: field.name) }
                        .font(.subheadline)
                        .buttonStyle(.borderless)
                        .accessibilityLabel("Generate \(title.lowercased())")
                } else if field.kind == "otp" {
                    Button("Scan QR code", systemImage: "qrcode.viewfinder") { scanning = GeneratorTarget(id: field.name) }
                        .labelStyle(.iconOnly)
                        .font(.subheadline)
                        .buttonStyle(.borderless)
                }
            }
        case "date":
            DateInput(title: title, value: text)
        default:
            EditorRow(title: title) {
                TextField(
                    title, text: text, prompt: Text(Self.prompt(for: field) ?? prompt ?? ""),
                    axis: field.multiline || Self.wraps(field.name) ? .vertical : .horizontal
                )
                .keyboardType(Self.keyboard(for: field, kind: kind))
                .textInputAutocapitalization(Self.capitalization(for: field.name))
                .autocorrectionDisabled()
                .textContentType(nil)
                // The row's title is a sibling Text; VoiceOver reads the field by it.
                .accessibilityLabel(title)
            }
        }
    }

    /// A placeholder that says something the field's name doesn't.
    static func prompt(for field: MobileFieldSchema) -> String? {
        switch field.kind {
        case "month": "MM/YY"
        case "url": "example.com"
        default: nil
        }
    }

    private var titlePrompt: String? {
        values["url"].flatMap(ItemFields.webURL)?.host()
            ?? values["url"].flatMap { ItemFields.webURL("https://\($0)") }?.host()
    }

    private func binding(_ name: String) -> Binding<String> {
        Binding(get: { values[name] ?? "" }, set: { values[name] = $0 })
    }

    private func original(_ name: String) -> String {
        editing?.fields.first { $0.name == name }?.value ?? ""
    }

    /// One long line that should wrap (a public key, a wallet address).
    static func wraps(_ name: String) -> Bool {
        ["public-key", "fingerprint", "address", "connection-string"].contains(name)
    }

    static func keyboard(for field: MobileFieldSchema, kind: String) -> UIKeyboardType {
        switch field.kind {
        case "url": return .URL
        case "email": return .emailAddress
        case "month": return .numbersAndPunctuation
        default: break
        }
        switch field.name {
        case "phone": return .phonePad
        case "port", "cvv", "pin", "routing-number": return .numberPad
        case "number" where kind == "card": return .numberPad
        default: return .default
        }
    }

    static func capitalization(for name: String) -> TextInputAutocapitalization {
        let words: Set<String> = [
            "honorific", "given-name", "additional-name", "family-name", "nickname", "organization",
            "job-title", "city", "region", "cardholder", "brand", "full-name", "member-name",
            "account-holder", "licensed-to", "bank", "product", "issuing-authority", "birthplace",
        ]
        return words.contains(name) ? .words : .never
    }

    // MARK: Tags

    private var tagSection: some View {
        Section("Tags") {
            ForEach(tags, id: \.self) { tag in
                HStack(spacing: 12) {
                    Button {
                        withAnimation { tags.removeAll { $0 == tag } }
                    } label: {
                        Image(systemName: "minus.circle.fill")
                            .foregroundStyle(.white, .red)
                    }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Remove #\(tag)")
                    Text("#\(tag)")
                }
            }
            .onDelete { tags.remove(atOffsets: $0) }
            TextField("Add tag", text: $tagDraft)
                .accessibilityLabel("Add tag")
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.done)
                .onSubmit { addTag(tagDraft) }
            ForEach(tagSuggestions, id: \.self) { suggestion in
                Button {
                    addTag(suggestion)
                } label: {
                    Label("#\(suggestion)", systemImage: "plus.circle.fill")
                }
            }
        }
    }

    /// Tags already in the vault that start with what's typed.
    private var tagSuggestions: [String] {
        let typed = Self.cleanTag(tagDraft).lowercased()
        guard !typed.isEmpty else { return [] }
        let have = Set(tags.map { $0.lowercased() })
        return Array(knownTags.filter { $0.lowercased().hasPrefix(typed) && !have.contains($0.lowercased()) }.prefix(4))
    }

    static func cleanTag(_ typed: String) -> String {
        var tag = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        while tag.hasPrefix("#") { tag.removeFirst() }
        return tag.trimmingCharacters(in: CharacterSet(charactersIn: "/").union(.whitespaces))
    }

    private func addTag(_ typed: String) {
        let tag = Self.cleanTag(typed)
        tagDraft = ""
        guard !tag.isEmpty, !tags.contains(where: { $0.lowercased() == tag.lowercased() }) else { return }
        withAnimation { tags.append(tag) }
    }

    private func loadTags() async {
        let vault = vaultId
        let tags = (try? await model.run { try $0.listTags(vault: vault) })?.map(\.tag) ?? []
        guard !Task.isCancelled else { return }
        knownTags = tags
    }

    // MARK: Generated password

    /// Fills a new login's empty password (or regenerates the one it
    /// filled, for a new website), at the generator's last length.
    private func fillPassword(regenerate: Bool = false) {
        guard isNew, kind == "login", fields.contains(where: { $0.name == "password" }) else { return }
        let current = values["password"] ?? ""
        if regenerate {
            guard let auto = autoPassword, auto == current else { return }
        } else {
            guard current.isEmpty else { return }
        }
        let url = values["url"].flatMap { $0.isEmpty ? nil : $0 }
        let length = UInt32(self.length), symbols = self.symbols
        guard let password = (try? mobileGeneratePassword(length: length, symbols: symbols, url: url))
            ?? (try? mobileGeneratePassword(length: length, symbols: symbols, url: nil)) else { return }
        values["password"] = password
        autoPassword = password
    }

    // MARK: Saving

    private struct Draft: Equatable {
        var kind: String
        var name: String
        var values: [String: String]
        var favorite: Bool
        var tags: [String]
    }

    private func draft(values: [String: String], tags: [String]) -> Draft {
        let names = Set(fields.map(\.name))
        return Draft(
            kind: kind,
            name: name.trimmingCharacters(in: .whitespaces),
            values: values.filter { names.contains($0.key) && !$0.value.isEmpty },
            favorite: favorite,
            tags: tags.map { $0.lowercased() }.sorted()
        )
    }

    /// Anything to lose on Cancel. A generated password nobody touched isn't.
    private var isDirty: Bool {
        var current = values
        if let auto = autoPassword, current["password"] == auto { current["password"] = nil }
        let now = draft(values: current, tags: tags)
        if !Self.cleanTag(tagDraft).isEmpty { return true }
        guard let editing else {
            return !now.name.isEmpty || !now.values.isEmpty || now.favorite || !now.tags.isEmpty
        }
        let before = Draft(
            kind: editing.kind, name: editing.name ?? "",
            values: Dictionary(editing.fields.map { ($0.name, $0.value) }, uniquingKeysWith: { a, _ in a })
                .filter { name, value in fields.contains { $0.name == name } && !value.isEmpty },
            favorite: editing.favorite, tags: editing.tags.map { $0.lowercased() }.sorted()
        )
        return now != before
    }

    private var missingRequired: MobileFieldSchema? {
        fields.first { $0.required && (values[$0.name] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }

    private var canSave: Bool {
        guard !busy, missingRequired == nil else { return false }
        // A new item needs more than the password the generator filled in.
        return isDirty
    }

    /// The value to save: one-line text trimmed; secrets and text that spans
    /// lines as typed, unless only whitespace.
    private static func clean(_ raw: String, _ field: MobileFieldSchema) -> String {
        if raw.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return "" }
        if ItemFields.isSecret(field.kind) || field.multiline || field.kind == "note" { return raw }
        return raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func save() {
        let fields = self.fields
        var effectiveTags = tags
        let pending = Self.cleanTag(tagDraft)
        if !pending.isEmpty, !effectiveTags.contains(where: { $0.lowercased() == pending.lowercased() }) {
            effectiveTags.append(pending)
        }
        let title = name.trimmingCharacters(in: .whitespaces)
        let kind = self.kind, favorite = self.favorite, vault = vaultId
        let values = self.values
        busy = true
        error = nil
        Task {
            defer { busy = false }
            do {
                let saved: MobileItemDetail
                if let original = editing {
                    let before = Dictionary(original.fields.map { ($0.name, $0.value) }, uniquingKeysWith: { a, _ in a })
                    var set: [MobileFieldInput] = []
                    var unset: [String] = []
                    for field in fields {
                        let raw = values[field.name] ?? ""
                        let value = Self.clean(raw, field)
                        let was = before[field.name] ?? ""
                        if value.isEmpty {
                            if !was.isEmpty { unset.append(field.name) }
                        } else if value != was && raw != was {
                            set.append(MobileFieldInput(name: field.name, value: value, kind: nil))
                        }
                    }
                    let added = effectiveTags.filter { tag in !original.tags.contains { $0.lowercased() == tag.lowercased() } }
                    let removed = original.tags.filter { tag in !effectiveTags.contains { $0.lowercased() == tag.lowercased() } }
                    let id = original.id
                    let setFields = set, unsetFields = unset
                    let newName = title == (original.name ?? "") ? nil : title
                    let newFavorite = favorite == original.favorite ? nil : favorite
                    saved = try await model.mutate(vault: vault) {
                        try $0.updateItem(
                            vault: vault, itemId: id, name: newName, setFields: setFields, unsetFields: unsetFields,
                            favorite: newFavorite, addTags: added, removeTags: removed
                        )
                    }
                } else {
                    let inputs = fields.compactMap { field -> MobileFieldInput? in
                        let value = Self.clean(values[field.name] ?? "", field)
                        return value.isEmpty ? nil : MobileFieldInput(name: field.name, value: value, kind: nil)
                    }
                    let tags = effectiveTags
                    saved = try await model.mutate(vault: vault) {
                        try $0.createItem(
                            vault: vault, kind: kind, name: title.isEmpty ? nil : title,
                            fields: inputs, favorite: favorite, tags: tags
                        )
                    }
                }
                model.show("Saved")
                onSaved(saved)
                dismiss()
            } catch {
                self.error = ErrorText.describe(error)
            }
        }
    }
}

private struct GeneratorTarget: Identifiable {
    let id: String
}

/// A field's name over its input, as the item's page shows it, with room
/// for one small action beside the name.
private struct EditorRow<Input: View, Accessory: View>: View {
    let title: String
    @ViewBuilder let input: () -> Input
    @ViewBuilder let accessory: () -> Accessory
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    init(title: String, @ViewBuilder input: @escaping () -> Input, @ViewBuilder accessory: @escaping () -> Accessory) {
        self.title = title
        self.input = input
        self.accessory = accessory
    }

    var body: some View {
        // At accessibility sizes the title and its button stack, whole words each.
        let header = dynamicTypeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
            : AnyLayout(HStackLayout())
        VStack(alignment: .leading, spacing: 4) {
            header {
                Text(title)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                if !dynamicTypeSize.isAccessibilitySize { Spacer() }
                accessory()
            }
            input()
        }
        .accessibilityElement(children: .contain)
    }
}

extension EditorRow where Accessory == EmptyView {
    init(title: String, @ViewBuilder input: @escaping () -> Input) {
        self.init(title: title, input: input, accessory: { EmptyView() })
    }
}

/// A `YYYY-MM-DD` field as a date picker, empty until set.
private struct DateInput: View {
    let title: String
    @Binding var value: String

    var body: some View {
        if let date = ItemFields.date(value) {
            HStack {
                DatePicker(title, selection: Binding(get: { date }, set: { value = ItemFields.storage($0) }), displayedComponents: .date)
                Button {
                    value = ""
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.tertiary)
                        .frame(width: 32, height: 32)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Clear \(title.lowercased())")
            }
        } else if value.isEmpty {
            LabeledContent(title) {
                Button("Add") { value = ItemFields.storage(Date()) }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Add \(title.lowercased())")
            }
        } else {
            // A value from elsewhere that isn't a day: shown as it is.
            EditorRow(title: title) {
                TextField(title, text: $value)
                    .keyboardType(.numbersAndPunctuation)
                    .autocorrectionDisabled()
                    .accessibilityLabel(title)
            }
        }
    }
}