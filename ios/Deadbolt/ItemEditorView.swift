import SwiftUI

/// Creates or edits an item of any kind the schemas describe. Passkeys are
/// made by websites, so only their title, notes and tags are editable here.
struct ItemEditorView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let vaultId: String?
    let editing: MobileItemDetail?

    @State private var kind: String
    @State private var name: String
    @State private var values: [String: String]
    @State private var favorite: Bool
    @State private var tagText: String
    @State private var generatorFor: String?
    @State private var busy = false

    init(vaultId: String?, editing: MobileItemDetail? = nil) {
        self.vaultId = vaultId
        self.editing = editing
        _kind = State(initialValue: editing?.kind ?? "login")
        _name = State(initialValue: editing?.name ?? "")
        _values = State(initialValue: Dictionary(
            (editing?.fields ?? []).map { ($0.name, $0.value) }, uniquingKeysWith: { first, _ in first }
        ))
        _favorite = State(initialValue: editing?.favorite ?? false)
        _tagText = State(initialValue: (editing?.tags ?? []).joined(separator: ", "))
    }

    /// Kinds a person can create by hand: not passkeys, and nothing that needs a file.
    static let creatableKinds: [MobileItemSchema] = ItemSchemas.all.filter { schema in
        schema.kind != "passkey" && !schema.fields.contains { $0.required && $0.kind == "file" }
    }

    /// The fields to edit: the schema's (minus files), then any custom fields
    /// the item already has. A passkey keeps only its notes.
    private var fields: [MobileFieldSchema] {
        let schemaFields = (ItemSchemas.schema(kind)?.fields ?? []).filter { $0.kind != "file" }
        if kind == "passkey" { return schemaFields.filter { $0.name == "notes" } }
        let known = Set(schemaFields.map(\.name))
        let custom = (editing?.fields ?? [])
            .filter { !known.contains($0.name) && $0.kind != "file" }
            .map { MobileFieldSchema(name: $0.name, kind: $0.kind, required: false, multiline: $0.kind == "note") }
        return schemaFields + custom
    }

    private var missingRequired: Bool {
        fields.contains { $0.required && (values[$0.name] ?? "").trimmingCharacters(in: .whitespaces).isEmpty }
    }

    var body: some View {
        Form {
            if editing == nil {
                Section {
                    Picker("Type", selection: $kind) {
                        ForEach(Self.creatableKinds, id: \.kind) { schema in
                            Label(schema.singular.capitalizedFirst, systemImage: ItemKind.symbol(schema.kind)).tag(schema.kind)
                        }
                    }
                }
            }
            Section {
                TextField("Title (optional)", text: $name)
            }
            Section {
                ForEach(fields, id: \.name) { field in fieldInput(field) }
            }
            Section {
                Toggle("Favorite", isOn: $favorite).tint(Theme.accent)
                TextField("Tags, separated by commas", text: $tagText)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
        }
        .scrollContentBackground(.hidden)
        .background(Theme.background)
        .navigationTitle(editing == nil ? "New \(ItemSchemas.singular(kind))" : "Edit")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .confirmationAction) {
                Button("Save") { save() }.disabled(busy || missingRequired || vaultId == nil)
            }
        }
        .sheet(item: Binding(get: { generatorFor.map(GeneratorTarget.init) }, set: { generatorFor = $0?.id })) { target in
            GeneratorSheet(site: values["url"]) { generated in
                values[target.id] = generated
            }
        }
    }

    @ViewBuilder private func fieldInput(_ field: MobileFieldSchema) -> some View {
        let binding = Binding(get: { values[field.name] ?? "" }, set: { values[field.name] = $0 })
        let title = field.name.fieldTitle + (field.required ? "" : " (optional)")
        switch field.kind {
        case "secret":
            HStack {
                SecureEditField(title: title, text: binding)
                Button {
                    generatorFor = field.name
                } label: {
                    Image(systemName: "wand.and.stars")
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Generate \(field.name.fieldTitle)")
            }
        case "otp":
            SecureEditField(title: "One-time code secret or otpauth:// link", text: binding)
        case "note":
            TextField(title, text: binding, axis: .vertical)
                .lineLimit(3...10)
        default:
            TextField(title, text: binding, axis: field.multiline ? .vertical : .horizontal)
                .keyboardType(Self.keyboard(for: field))
                .textInputAutocapitalization(field.kind == "text" && field.name != "username" ? .sentences : .never)
                .autocorrectionDisabled(field.kind != "text" || field.name == "username")
                .textContentType(field.name == "username" ? .username : nil)
        }
    }

    static func keyboard(for field: MobileFieldSchema) -> UIKeyboardType {
        switch field.kind {
        case "url": .URL
        case "email": .emailAddress
        case "phone": .phonePad
        case "digits", "number": .numberPad
        default: field.name == "number" ? .numberPad : .default
        }
    }

    private var tags: [String] {
        tagText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    private func save() {
        guard let vaultId else { return }
        busy = true
        let names = Set(fields.map(\.name))
        let current = values.filter { names.contains($0.key) }
        let title = name.trimmingCharacters(in: .whitespaces)
        let kind = self.kind, favorite = self.favorite, tags = self.tags
        let original = editing
        Task {
            defer { busy = false }
            do {
                if let original {
                    let before = Dictionary(original.fields.map { ($0.name, $0.value) }, uniquingKeysWith: { a, _ in a })
                    let set = current.filter { !$0.value.isEmpty && before[$0.key] != $0.value }
                        .map { MobileFieldInput(name: $0.key, value: $0.value, kind: nil) }
                    let unset = current.filter { $0.value.isEmpty && !(before[$0.key] ?? "").isEmpty }.map(\.key)
                    let added = tags.filter { !original.tags.contains($0) }
                    let removed = original.tags.filter { !tags.contains($0) }
                    _ = try await model.mutate {
                        try $0.updateItem(
                            vault: vaultId, itemId: original.id,
                            name: title == (original.name ?? "") ? nil : title,
                            setFields: set, unsetFields: unset,
                            favorite: favorite == original.favorite ? nil : favorite,
                            addTags: added, removeTags: removed
                        )
                    }
                } else {
                    let inputs = current.filter { !$0.value.isEmpty }
                        .map { MobileFieldInput(name: $0.key, value: $0.value, kind: nil) }
                    _ = try await model.mutate {
                        try $0.createItem(
                            vault: vaultId, kind: kind, name: title.isEmpty ? nil : title,
                            fields: inputs, favorite: favorite, tags: tags
                        )
                    }
                }
                model.show("Saved")
                dismiss()
            } catch {
                model.report(error)
            }
        }
    }
}

private struct GeneratorTarget: Identifiable {
    let id: String
}

/// A secret entry for forms, with reveal.
struct SecureEditField: View {
    let title: String
    @Binding var text: String
    @State private var revealed = false

    var body: some View {
        HStack {
            Group {
                if revealed {
                    TextField(title, text: $text).font(.code())
                } else {
                    SecureField(title, text: $text)
                }
            }
            .textContentType(.password)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            Button { revealed.toggle() } label: {
                Image(systemName: revealed ? "eye.slash" : "eye").foregroundStyle(.secondary)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel(revealed ? "Hide" : "Reveal")
        }
    }
}