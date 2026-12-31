package com.anomaly.deadbolt.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.StarBorder
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.InputChip
import androidx.compose.material3.InputChipDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.state.ItemFieldRules
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.MonoFamily
import com.anomaly.deadbolt.ui.theme.Obsidian
import com.anomaly.deadbolt.ui.theme.OnAccent
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import com.anomaly.deadbolt.core.MobileFieldInput
import com.anomaly.deadbolt.core.MobileItemDetail
import com.anomaly.deadbolt.core.MobileItemSchema

/** Links, recipes and passkey state the editor leaves alone. */
private val EDITOR_HIDDEN = setOf("sign-in-with", "sign-in-account", "autofill-recipe", "billing", "unconfirmed", "rp-unknown")
private val COMMON_KINDS = listOf("login", "secure_note", "credit_card", "api_credential", "ssh_key", "identity")
private const val BAD_OTP = "That isn't a verification code link."

private data class EditorField(
    val name: String,
    val kind: String,
    val multiline: Boolean,
    val required: Boolean,
    val known: Boolean,
) {
    val secret: Boolean get() = kind == "secret" || kind == "otp" || name == "private-key"
}

/** The kind's schema fields (username first on logins), then any extra fields the item already has. */
private fun editorFields(kind: String, schema: MobileItemSchema?, existing: MobileItemDetail?): List<EditorField> {
    val known = schema?.fields.orEmpty()
        .filter { it.name !in EDITOR_HIDDEN && it.kind != "file" }
        .sortedBy { if (kind == "login" && it.name == "username") 0 else 1 }
        .map { EditorField(it.name, it.kind, it.multiline, it.required, known = true) }
    val extras = existing?.fields.orEmpty()
        .filter { f -> f.name !in EDITOR_HIDDEN && f.kind != "file" && known.none { it.name == f.name } }
        .map { EditorField(it.name, it.kind, it.kind == "note" || '\n' in it.value, required = false, known = false) }
    return known + extras
}

/** Creates or edits any item but a passkey, guarding unsaved changes. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ItemEditorSheet(
    existing: MobileItemDetail?,
    state: VaultUiState,
    controller: VaultController,
    activity: FragmentActivity,
    onDismiss: () -> Unit,
    onSaved: () -> Unit,
) {
    val schemas = remember(controller) { controller.itemSchemas() }
    val kinds = remember(schemas) {
        val usable = schemas.filter { s -> s.kind != "passkey" && s.fields.none { it.required && it.kind == "file" } }
            .map { it.kind }
        COMMON_KINDS.filter { it in usable } + usable.filterNot { it in COMMON_KINDS }
    }
    val initialName = existing?.name.orEmpty()
    val initialTags = remember(existing) { existing?.tags.orEmpty() }
    val initialValues = remember(existing) { existing?.fields.orEmpty().associate { it.name to it.value } }

    var kind by remember { mutableStateOf(existing?.kind ?: "login") }
    var name by remember { mutableStateOf(initialName) }
    var favorite by remember { mutableStateOf(existing?.favorite ?: false) }
    val tags = remember { mutableStateListOf<String>().apply { addAll(initialTags) } }
    val values = remember { mutableStateMapOf<String, String>().apply { putAll(initialValues) } }
    val revealed = remember { mutableStateListOf<String>() }
    LaunchedEffect(state.secretsHideTick) { revealed.clear() }
    var tagDraft by remember { mutableStateOf("") }
    var generatorFor by remember { mutableStateOf<String?>(null) }
    var otpError by remember { mutableStateOf<String?>(null) }
    var confirmDiscard by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    val scanAvailable = rememberScanAvailable()

    val fields = remember(kind) { editorFields(kind, schemas.firstOrNull { it.kind == kind }, existing) }
    fun valueOf(field: EditorField) = values[field.name].orEmpty()
    val dirty = name != initialName || favorite != (existing?.favorite ?: false) || tags.toList() != initialTags ||
        fields.any { valueOf(it) != initialValues[it.name].orEmpty() }
    // Disabled while a write is in flight; the editor closes only once Rust accepts it.
    val canSave = !state.busy && (existing == null || dirty) &&
        fields.none { it.required && valueOf(it).isBlank() } &&
        (name.isNotBlank() || fields.any { valueOf(it).isNotBlank() })

    fun attemptClose() {
        if (dirty) confirmDiscard = true else onDismiss()
    }
    fun acceptOtp(field: String, raw: String) {
        val parsed = controller.parseOtpUri(raw).getOrNull()
        if (parsed != null) values[field] = parsed.uri
        otpError = if (parsed == null) BAD_OTP else null
    }
    fun scanOtp(field: String) {
        val options = GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()
        runCatching {
            GmsBarcodeScanning.getClient(activity, options).startScan()
                .addOnSuccessListener { acceptOtp(field, it.rawValue.orEmpty()) }
                .addOnFailureListener { otpError = "Scanning isn't available." }
        }.onFailure { otpError = "Scanning isn't available." }
    }
    fun addTag() {
        val clean = tagDraft.trim().trimStart('#').trim()
        if (clean.isNotEmpty() && tags.none { it.equals(clean, ignoreCase = true) }) tags.add(clean)
        tagDraft = ""
    }
    fun save() {
        fun input(field: EditorField) = MobileFieldInput(field.name, valueOf(field), if (field.known) null else field.kind)
        if (existing == null) {
            val inputs = fields.filter { valueOf(it).isNotBlank() }.map(::input)
            controller.createItem(kind, name.trim(), inputs, favorite, tags.toList(), onSaved = onSaved)
        } else {
            val before = initialTags.map { it.lowercase() }.toSet()
            val after = tags.map { it.lowercase() }.toSet()
            controller.updateItem(
                itemId = existing.id,
                name = name.trim().takeIf { it != initialName.trim() },
                setFields = fields.filter { valueOf(it).isNotBlank() && valueOf(it) != initialValues[it.name] }.map(::input),
                unsetFields = fields.filter { valueOf(it).isBlank() && !initialValues[it.name].isNullOrBlank() }.map { it.name },
                favorite = favorite.takeIf { it != existing.favorite },
                addTags = tags.filter { it.lowercase() !in before },
                removeTags = initialTags.filter { it.lowercase() !in after },
                onSaved = onSaved,
            )
        }
    }

    Dialog(
        onDismissRequest = ::attemptClose,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        BackHandler { attemptClose() }
        Surface(Modifier.fillMaxSize(), color = Obsidian) {
            Column(Modifier.fillMaxSize().systemBarsPadding().imePadding()) {
                val bar = Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 4.dp)
                Row(bar, verticalAlignment = Alignment.CenterVertically) {
                    TextButton(onClick = ::attemptClose) { Text("Cancel", color = TextMuted) }
                    Text(
                        if (existing == null) "New item" else "Edit item",
                        modifier = Modifier.weight(1f),
                        color = TextPrimary,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.SemiBold,
                        textAlign = TextAlign.Center,
                    )
                    TextButton(onClick = ::save, enabled = canSave) {
                        Text("Save", color = if (canSave) TextPrimary else TextMuted, fontWeight = FontWeight.SemiBold)
                    }
                }
                HorizontalDivider(color = Hairline)
                Column(
                    modifier = Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(vertical = 16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    if (existing == null) {
                        LazyRow(
                            contentPadding = PaddingValues(horizontal = 20.dp),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            items(kinds) { k -> KindChip(kindSingular(schemas, k), kind == k) { kind = k } }
                        }
                    }
                    Column(Modifier.padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        EditorTextField(name, { name = it }, "Name", prose = true)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            val star = if (favorite) Icons.Rounded.Star else Icons.Rounded.StarBorder
                            Icon(star, null, tint = if (favorite) Accent else TextMuted, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(10.dp))
                            Text("Favorite", color = TextPrimary, fontSize = 15.sp, modifier = Modifier.weight(1f))
                            Switch(
                                checked = favorite,
                                onCheckedChange = { favorite = it },
                                colors = SwitchDefaults.colors(
                                    checkedThumbColor = OnAccent, checkedTrackColor = Accent, uncheckedThumbColor = TextMuted,
                                    uncheckedTrackColor = SurfaceRaised, uncheckedBorderColor = Outline,
                                ),
                            )
                        }
                        fields.forEach { field ->
                            val shown = !field.secret || field.name in revealed
                            val actions: (@Composable RowScope.() -> Unit)? = if (!field.secret) null else {
                                {
                                    if (field.name == "password") {
                                        FieldAction(Icons.Rounded.Password, "Generate") { generatorFor = field.name }
                                    }
                                    if (field.kind == "otp" && scanAvailable) {
                                        FieldAction(Icons.Rounded.QrCodeScanner, "Scan QR") { scanOtp(field.name) }
                                    }
                                    if (field.kind == "otp") {
                                        FieldAction(Icons.Rounded.ContentPaste, "Paste") {
                                            acceptOtp(field.name, clipboard.getText()?.text.orEmpty())
                                        }
                                    }
                                    val eye = if (shown) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility
                                    FieldAction(eye, if (shown) "Hide" else "Reveal", TextMuted) {
                                        if (shown) revealed.remove(field.name) else revealed.add(field.name)
                                    }
                                }
                            }
                            EditorTextField(
                                value = valueOf(field),
                                onChange = {
                                    values[field.name] = it
                                    if (field.kind == "otp") otpError = null
                                },
                                label = ItemFieldRules.fieldTitle(field.name) + if (field.required) " *" else "",
                                secret = field.secret,
                                shown = shown,
                                multiline = field.multiline,
                                prose = field.multiline,
                                keyboardType = when (field.kind) {
                                    "url" -> KeyboardType.Uri
                                    "email" -> KeyboardType.Email
                                    else -> KeyboardType.Text
                                },
                                error = otpError.takeIf { field.kind == "otp" },
                                trailing = actions,
                            )
                        }
                        Label("Tags", modifier = Modifier.padding(top = 6.dp))
                        if (tags.isNotEmpty()) {
                            val gap = Arrangement.spacedBy(6.dp)
                            FlowRow(horizontalArrangement = gap, verticalArrangement = gap) {
                                tags.toList().forEach { tag -> TagChip(tag) { tags.remove(tag) } }
                            }
                        }
                        EditorTextField(
                            value = tagDraft,
                            onChange = { tagDraft = it },
                            label = "Add tag",
                            imeAction = ImeAction.Done,
                            onDone = ::addTag,
                            trailing = { FieldAction(Icons.Rounded.Add, "Add tag", onClick = ::addTag) },
                        )
                    }
                }
            }
        }

        if (confirmDiscard) {
            AlertDialog(
                onDismissRequest = { confirmDiscard = false },
                containerColor = SurfaceDark,
                title = { Text("Discard changes?", color = TextPrimary) },
                confirmButton = {
                    TextButton(onClick = {
                        confirmDiscard = false
                        onDismiss()
                    }) { Text("Discard changes", color = Danger, fontWeight = FontWeight.SemiBold) }
                },
                dismissButton = {
                    TextButton(onClick = { confirmDiscard = false }) { Text("Keep editing", color = TextPrimary) }
                },
            )
        }
    }

    generatorFor?.let { field ->
        GeneratorSheet(
            controller = controller,
            url = values["url"]?.takeIf { it.isNotBlank() },
            onUse = {
                values[field] = it
                revealed.add(field)
                generatorFor = null
            },
            onDismiss = { generatorFor = null },
        )
    }
}

@Composable
private fun EditorTextField(
    value: String,
    onChange: (String) -> Unit,
    label: String,
    secret: Boolean = false,
    shown: Boolean = true,
    multiline: Boolean = false,
    prose: Boolean = false,
    keyboardType: KeyboardType = KeyboardType.Text,
    imeAction: ImeAction = ImeAction.Default,
    error: String? = null,
    onDone: (() -> Unit)? = null,
    trailing: (@Composable RowScope.() -> Unit)? = null,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        modifier = Modifier.fillMaxWidth(),
        label = { Text(label, fontSize = 13.sp) },
        singleLine = !multiline,
        minLines = if (multiline) 3 else 1,
        isError = error != null,
        supportingText = if (error == null) null else { { Text(error) } },
        shape = RoundedCornerShape(12.dp),
        textStyle = TextStyle(fontSize = 15.sp, fontFamily = if (secret) MonoFamily else null),
        visualTransformation = if (secret && !shown) PasswordVisualTransformation() else VisualTransformation.None,
        // Secrets get a password keyboard: no autocorrect, suggestions or learning.
        keyboardOptions = KeyboardOptions(
            keyboardType = if (secret) KeyboardType.Password else keyboardType,
            autoCorrectEnabled = prose && !secret,
            capitalization = if (prose && !secret) KeyboardCapitalization.Sentences else KeyboardCapitalization.None,
            imeAction = imeAction,
        ),
        keyboardActions = KeyboardActions(onDone = { onDone?.invoke() }),
        trailingIcon = if (trailing == null) null else {
            { Row(verticalAlignment = Alignment.CenterVertically, content = trailing) }
        },
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = Accent,
            unfocusedBorderColor = Outline,
            focusedLabelColor = Accent,
            unfocusedLabelColor = TextMuted,
            errorBorderColor = Danger,
            errorLabelColor = Danger,
            errorSupportingTextColor = Danger,
            cursorColor = Accent,
            focusedTextColor = TextPrimary,
            unfocusedTextColor = TextPrimary,
        ),
    )
}

@Composable
private fun FieldAction(icon: ImageVector, description: String, tint: Color = TextPrimary, onClick: () -> Unit) {
    IconButton(onClick = onClick) { Icon(icon, description, tint = tint, modifier = Modifier.size(18.dp)) }
}

@Composable
private fun KindChip(text: String, selected: Boolean, onClick: () -> Unit) {
    FilterChip(
        selected = selected,
        onClick = onClick,
        label = { Text(text, fontSize = 12.sp) },
        colors = FilterChipDefaults.filterChipColors(
            containerColor = SurfaceRaised,
            labelColor = TextMuted,
            selectedContainerColor = Accent.copy(alpha = 0.14f),
            selectedLabelColor = TextPrimary,
        ),
        border = FilterChipDefaults.filterChipBorder(
            enabled = true,
            selected = selected,
            borderColor = Outline,
            selectedBorderColor = Accent.copy(alpha = 0.4f),
        ),
    )
}

@Composable
private fun TagChip(tag: String, onRemove: () -> Unit) {
    InputChip(
        selected = false,
        onClick = onRemove,
        label = { Text("#$tag", fontSize = 12.sp) },
        trailingIcon = { Icon(Icons.Rounded.Close, "Remove $tag", modifier = Modifier.size(14.dp)) },
        colors = InputChipDefaults.inputChipColors(
            containerColor = SurfaceRaised,
            labelColor = TextPrimary,
            trailingIconColor = TextMuted,
        ),
        border = InputChipDefaults.inputChipBorder(enabled = true, selected = false, borderColor = Outline),
    )
}
