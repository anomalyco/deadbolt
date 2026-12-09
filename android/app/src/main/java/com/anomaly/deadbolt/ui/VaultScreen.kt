package com.anomaly.deadbolt.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Api
import androidx.compose.material.icons.rounded.Badge
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.CreditCard
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.StickyNote2
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.WifiOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.AccentDeep
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.MonoFamily
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.ui.theme.Warn
import kotlinx.coroutines.launch
import uniffi.deadbolt_mobile.MobileField
import uniffi.deadbolt_mobile.MobileItemDetail
import uniffi.deadbolt_mobile.MobileItemSchema
import uniffi.deadbolt_mobile.MobileItemSummary
import uniffi.deadbolt_mobile.MobileTotp
import java.util.Locale

val PRIMARY_KINDS = listOf("login", "api", "note", "card", "ssh")

fun kindIcon(kind: String): ImageVector = when (kind) {
    "login" -> Icons.Rounded.Key
    "api" -> Icons.Rounded.Api
    "note" -> Icons.Rounded.StickyNote2
    "card" -> Icons.Rounded.CreditCard
    "ssh" -> Icons.Rounded.Terminal
    "identity" -> Icons.Rounded.Badge
    else -> Icons.Rounded.VpnKey
}

fun kindLabel(kind: String): String =
    kind.replace('_', ' ').replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.US) else it.toString() }

fun fieldLabel(name: String): String = when (name.lowercase()) {
    "url" -> "URL"
    "totp" -> "TOTP secret"
    "totp_secret" -> "TOTP secret"
    "ssh_key" -> "SSH key"
    else -> name.replace('_', ' ').replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.US) else it.toString() }
}

fun isSecretField(field: MobileField): Boolean {
    val name = field.name.lowercase()
    return field.kind == "secret" ||
        name.contains("password") || name.contains("secret") || name.contains("token") ||
        name.contains("private") || name == "pin" || name.contains("key")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultScreen(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    val detail by controller.detail.collectAsStateWithLifecycle()
    val totp by controller.totp.collectAsStateWithLifecycle()

    var editorOpen by remember { mutableStateOf(false) }
    var editorTarget by remember { mutableStateOf<MobileItemDetail?>(null) }
    var deleteTarget by remember { mutableStateOf<MobileItemDetail?>(null) }
    var vaultMenuOpen by remember { mutableStateOf(false) }
    var newVaultOpen by remember { mutableStateOf(false) }
    var newVaultName by remember { mutableStateOf("") }

    Box(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 96.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box {
                        Surface(
                            onClick = { vaultMenuOpen = true },
                            shape = RoundedCornerShape(10.dp),
                            color = SurfaceRaised,
                            border = BorderStroke(1.dp, Outline),
                        ) {
                            Row(
                                modifier = Modifier.padding(start = 12.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(Icons.Rounded.Key, null, tint = Accent, modifier = Modifier.size(14.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(
                                    state.selectedVault?.name ?: "No vault",
                                    color = TextPrimary,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Medium,
                                )
                                Icon(Icons.Rounded.ExpandMore, null, tint = TextMuted, modifier = Modifier.size(16.dp))
                            }
                        }
                        DropdownMenu(expanded = vaultMenuOpen, onDismissRequest = { vaultMenuOpen = false }) {
                            state.vaults.forEach { vault ->
                                DropdownMenuItem(
                                    text = {
                                        Text(
                                            vault.name,
                                            color = if (vault.id == state.selectedVaultId) Accent else TextPrimary,
                                        )
                                    },
                                    onClick = {
                                        controller.selectVault(vault.id)
                                        vaultMenuOpen = false
                                    },
                                )
                            }
                            DropdownMenuItem(
                                text = { Text("New vault…", color = TextMuted) },
                                onClick = {
                                    vaultMenuOpen = false
                                    newVaultOpen = true
                                },
                            )
                        }
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        StatusPill(state)
                        IconButton(onClick = { controller.syncPeers() }, enabled = !state.syncing) {
                            if (state.syncing) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp,
                                    color = Accent,
                                )
                            } else {
                                Icon(Icons.Rounded.Sync, contentDescription = "Sync now", tint = TextMuted, modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }
            }

            item {
                OutlinedTextField(
                    value = state.query,
                    onValueChange = { controller.setQuery(it) },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("Search vault", color = TextMuted, fontSize = 14.sp) },
                    leadingIcon = { Icon(Icons.Rounded.Search, null, tint = TextMuted, modifier = Modifier.size(18.dp)) },
                    trailingIcon = {
                        if (state.query.isNotEmpty()) {
                            IconButton(onClick = { controller.setQuery("") }) {
                                Icon(Icons.Rounded.Close, null, tint = TextMuted, modifier = Modifier.size(16.dp))
                            }
                        }
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = Accent.copy(alpha = 0.5f),
                        unfocusedBorderColor = Outline,
                        focusedContainerColor = SurfaceDark,
                        unfocusedContainerColor = SurfaceDark,
                        cursorColor = Accent,
                        focusedTextColor = TextPrimary,
                        unfocusedTextColor = TextPrimary,
                    ),
                )
            }

            if (state.vaults.isEmpty()) {
                item {
                    Panel {
                        Text("No vault on this device", color = TextPrimary, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            "Create one here, or pair this device from Network with a five-word code.",
                            color = TextMuted,
                            fontSize = 13.sp,
                        )
                        Spacer(Modifier.height(12.dp))
                        SecondaryButton(text = "Create a vault", onClick = { newVaultOpen = true })
                    }
                }
            } else if (state.items.isEmpty()) {
                item {
                    EmptyState(
                        icon = Icons.Rounded.Key,
                        title = if (state.query.isBlank()) "Nothing stored yet" else "No matches",
                        body = if (state.query.isBlank()) {
                            "Add your first login, api key, note, card or SSH key."
                        } else {
                            "Try a different search term."
                        },
                    )
                }
            } else {
                items(state.items, key = { it.id }) { item ->
                    ItemRow(item = item, onClick = { controller.openItem(item) })
                }
            }
        }

        Surface(
            onClick = {
                editorTarget = null
                editorOpen = true
            },
            modifier = Modifier.align(Alignment.BottomEnd).padding(18.dp).height(52.dp),
            shape = RoundedCornerShape(16.dp),
            color = AccentDeep,
            contentColor = Color(0xFF0A0A0A),
            shadowElevation = 6.dp,
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 18.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Icon(Icons.Rounded.Add, null, modifier = Modifier.size(18.dp))
                Text("New", fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
            }
        }
    }

    if (detail != null) {
        ItemDetailSheet(
            detail = detail!!,
            totp = totp,
            onDismiss = { controller.closeItem() },
            onCopy = { controller.copySecret(it) },
            onEdit = {
                editorTarget = detail
                editorOpen = true
            },
            onDelete = { deleteTarget = detail },
        )
    }

    if (editorOpen) {
        ItemEditorDialog(
            schemas = controller.itemSchemas(),
            existing = editorTarget,
            controller = controller,
            onDismiss = { editorOpen = false },
            onSave = { kind, name, fields ->
                controller.saveItem(editorTarget, kind, name, fields)
                editorOpen = false
                controller.closeItem()
            },
        )
    }

    deleteTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            containerColor = SurfaceDark,
            title = { Text("Delete item?", color = TextPrimary) },
            text = {
                Text(
                    "“" + target.label + "” will be moved to trash and removed at the next sync.",
                    color = TextMuted,
                    fontSize = 13.sp,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    controller.deleteItem(target)
                    deleteTarget = null
                }) { Text("Delete", color = Danger, fontWeight = FontWeight.SemiBold) }
            },
            dismissButton = {
                TextButton(onClick = { deleteTarget = null }) { Text("Cancel", color = TextMuted) }
            },
        )
    }

    if (newVaultOpen) {
        AlertDialog(
            onDismissRequest = { newVaultOpen = false },
            containerColor = SurfaceDark,
            title = { Text("New vault", color = TextPrimary) },
            text = {
                DeadboltTextField(
                    value = newVaultName,
                    onValueChange = { newVaultName = it },
                    label = "Vault name",
                    placeholder = "Personal",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    controller.createAdditionalVault(newVaultName.ifBlank { "Personal" })
                    newVaultOpen = false
                    newVaultName = ""
                }) { Text("Create", color = Accent) }
            },
            dismissButton = {
                TextButton(onClick = { newVaultOpen = false }) { Text("Cancel", color = TextMuted) }
            },
        )
    }
}

@Composable
private fun StatusPill(state: VaultUiState) {
    if (state.networkOnline) {
        Pill(
            text = "iroh online · " + (state.network?.connectedPeers ?: 0u) + " peers",
            color = Accent,
            icon = Icons.Rounded.Wifi,
        )
    } else {
        Pill(text = "iroh offline", color = TextMuted, icon = Icons.Rounded.WifiOff)
    }
}

@Composable
private fun ItemRow(item: MobileItemSummary, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = SurfaceDark,
        border = BorderStroke(1.dp, Hairline),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier.size(38.dp).background(Accent.copy(alpha = 0.08f), CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(kindIcon(item.kind), null, tint = Accent, modifier = Modifier.size(18.dp))
            }
            Spacer(Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    item.label,
                    color = TextPrimary,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                val subtitle = item.detail?.takeIf { it.isNotBlank() } ?: kindLabel(item.kind)
                Text(
                    subtitle,
                    color = TextMuted,
                    fontSize = 12.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (item.hasTotp) {
                Spacer(Modifier.width(8.dp))
                Pill(text = "TOTP", color = Warn, icon = Icons.Rounded.Fingerprint)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ItemDetailSheet(
    detail: MobileItemDetail,
    totp: MobileTotp?,
    onDismiss: () -> Unit,
    onCopy: (String) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        containerColor = SurfaceDark,
        dragHandle = { BottomSheetDefaults.DragHandle(color = TextMuted) },
    ) {
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .padding(start = 20.dp, end = 20.dp, bottom = 28.dp),
        ) {
            Label(kindLabel(detail.kind))
            Spacer(Modifier.height(4.dp))
            Text(
                detail.name ?: detail.label,
                color = TextPrimary,
                fontSize = 22.sp,
                fontWeight = FontWeight.SemiBold,
            )
            if (detail.tags.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(detail.tags) { tag -> Pill(text = tag, color = TextMuted) }
                }
            }
            Spacer(Modifier.height(16.dp))

            detail.fields.forEach { field ->
                DetailFieldRow(field = field, onCopy = onCopy)
                Spacer(Modifier.height(10.dp))
            }

            if (detail.hasTotp) {
                Spacer(Modifier.height(4.dp))
                TotpBlock(totp = totp, onCopy = onCopy)
            }

            Spacer(Modifier.height(20.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SecondaryButton(text = "Edit", icon = Icons.Rounded.Edit, onClick = onEdit)
                Spacer(Modifier.weight(1f))
                DangerButton(text = "Delete", icon = Icons.Rounded.Delete, onClick = onDelete)
            }
        }
    }
}

@Composable
private fun DetailFieldRow(field: MobileField, onCopy: (String) -> Unit) {
    val secret = isSecretField(field)
    var revealed by remember(field.name) { mutableStateOf(!secret) }
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = SurfaceRaised,
        border = BorderStroke(1.dp, Hairline),
    ) {
        Row(
            modifier = Modifier.padding(start = 12.dp, end = 4.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(fieldLabel(field.name), color = TextMuted, fontSize = 10.sp)
                Spacer(Modifier.height(2.dp))
                Text(
                    if (revealed) field.value else "••••••••••",
                    color = TextPrimary,
                    fontSize = 14.sp,
                    fontFamily = if (secret || field.kind == "secret") MonoFamily else null,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (secret) {
                IconButton(onClick = { revealed = !revealed }) {
                    Icon(
                        if (revealed) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                        contentDescription = if (revealed) "Hide" else "Reveal",
                        tint = TextMuted,
                        modifier = Modifier.size(17.dp),
                    )
                }
            }
            IconButton(onClick = { onCopy(field.value) }) {
                Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy", tint = TextMuted, modifier = Modifier.size(16.dp))
            }
        }
    }
}

@Composable
private fun TotpBlock(totp: MobileTotp?, onCopy: (String) -> Unit) {
    val periodMs = ((totp?.period ?: 30u).toLong() * 1000L).coerceAtLeast(1L)
    val remaining = totp?.remainingMs?.toLong() ?: 0L
    val progress = (remaining.toFloat() / periodMs.toFloat()).coerceIn(0f, 1f)
    val pretty = totp?.code?.chunked(3)?.joinToString(" ") ?: "--- ---"

    Panel(color = Color(0xFF0E1418), borderColor = Accent.copy(alpha = 0.28f)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Label("One-time code", color = Accent)
            Text(
                ((remaining + 999) / 1000).toString() + "s",
                color = if (remaining < 5000) Warn else TextMuted,
                fontSize = 12.sp,
                fontFamily = MonoFamily,
            )
        }
        Spacer(Modifier.height(6.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                pretty,
                color = TextPrimary,
                fontSize = 32.sp,
                fontWeight = FontWeight.SemiBold,
                fontFamily = MonoFamily,
                letterSpacing = 2.sp,
            )
            Spacer(Modifier.weight(1f))
            IconButton(onClick = { totp?.let { onCopy(it.code) } }) {
                Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy code", tint = Accent, modifier = Modifier.size(18.dp))
            }
        }
        Spacer(Modifier.height(8.dp))
        LinearProgressIndicator(
            progress = { progress },
            modifier = Modifier.fillMaxWidth().height(3.dp),
            color = Accent,
            trackColor = SurfaceRaised,
            drawStopIndicator = {},
        )
    }
}

/* ------------------------------------------------------------- item editor */

@Composable
private fun ItemEditorDialog(
    schemas: List<MobileItemSchema>,
    existing: MobileItemDetail?,
    controller: VaultController,
    onDismiss: () -> Unit,
    onSave: (kind: String, name: String, fields: Map<String, String>) -> Unit,
) {
    val scope = rememberCoroutineScope()
    var kind by remember { mutableStateOf(existing?.kind ?: "login") }
    var name by remember { mutableStateOf(existing?.name ?: "") }
    var fields by remember {
        mutableStateOf(
            existing?.fields?.associate { it.name to it.value }.orEmpty(),
        )
    }
    var revealPassword by remember { mutableStateOf(false) }

    val schemaForKind = schemas.firstOrNull { it.kind == kind }
    val kinds = remember(schemas, existing) {
        val base = PRIMARY_KINDS.toMutableList()
        existing?.kind?.let { if (it !in base) base.add(it) }
        base
    }
    val fieldNames = remember(kind, schemas, existing) {
        val fromSchema = schemaForKind?.fields?.map { it.name } ?: emptyList()
        val extras = existing?.fields?.map { it.name } ?: emptyList()
        (fromSchema + extras.filterNot { it in fromSchema }).distinct()
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SurfaceDark,
        title = { Text(if (existing == null) "New item" else "Edit item", color = TextPrimary) },
        text = {
            Column(
                modifier = Modifier
                    .heightIn(max = 420.dp)
                    .verticalScroll(rememberScrollState()),
            ) {
                Label("Kind")
                Spacer(Modifier.height(6.dp))
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(kinds) { k ->
                        FilterChip(
                            selected = kind == k,
                            onClick = { kind = k },
                            label = { Text(kindLabel(k), fontSize = 12.sp) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = Accent.copy(alpha = 0.14f),
                                selectedLabelColor = Accent,
                                labelColor = TextMuted,
                                containerColor = SurfaceRaised,
                            ),
                            border = FilterChipDefaults.filterChipBorder(
                                enabled = true,
                                selected = kind == k,
                                borderColor = Outline,
                                selectedBorderColor = Accent.copy(alpha = 0.45f),
                            ),
                        )
                    }
                }
                Spacer(Modifier.height(12.dp))
                DeadboltTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = "Name",
                    placeholder = "GitHub",
                )
                Spacer(Modifier.height(10.dp))
                fieldNames.forEach { fieldName ->
                    val schemaField = schemaForKind?.fields?.firstOrNull { it.name == fieldName }
                    val isPassword = fieldName.lowercase().contains("password")
                    val isSecret = schemaField?.kind == "secret" || schemaField?.kind == "otp" || isPassword
                    val fieldKeyboardOptions = when {
                        isSecret -> KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false,
                            capitalization = KeyboardCapitalization.None,
                        )
                        schemaField?.kind == "url" -> KeyboardOptions(
                            keyboardType = KeyboardType.Uri,
                            autoCorrectEnabled = false,
                            capitalization = KeyboardCapitalization.None,
                        )
                        schemaField?.kind == "email" -> KeyboardOptions(
                            keyboardType = KeyboardType.Email,
                            autoCorrectEnabled = false,
                            capitalization = KeyboardCapitalization.None,
                        )
                        fieldName.equals("username", ignoreCase = true) -> KeyboardOptions(
                            autoCorrectEnabled = false,
                            capitalization = KeyboardCapitalization.None,
                        )
                        else -> KeyboardOptions.Default
                    }
                    OutlinedTextField(
                        value = fields[fieldName] ?: "",
                        onValueChange = { fields = fields + (fieldName to it) },
                        modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                        keyboardOptions = fieldKeyboardOptions,
                        label = {
                            Text(
                                fieldLabel(fieldName) + if (schemaField?.required == true) " *" else "",
                                fontSize = 12.sp,
                            )
                        },
                        singleLine = !(schemaField?.multiline == true),
                        minLines = if (schemaField?.multiline == true) 3 else 1,
                        shape = RoundedCornerShape(12.dp),
                        textStyle = MaterialTheme.typography.bodyMedium.copy(
                            fontFamily = if (isPassword) MonoFamily else null,
                        ),
                        visualTransformation = if (isSecret && !revealPassword) {
                            androidx.compose.ui.text.input.PasswordVisualTransformation()
                        } else {
                            androidx.compose.ui.text.input.VisualTransformation.None
                        },
                        trailingIcon = when {
                            isPassword -> {
                                {
                                    Row {
                                        IconButton(onClick = {
                                            scope.launch {
                                                controller.generatePassword(32u)?.let {
                                                    fields = fields + (fieldName to it)
                                                    revealPassword = true
                                                }
                                            }
                                        }) {
                                            Icon(Icons.Rounded.Refresh, contentDescription = "Generate", tint = Accent, modifier = Modifier.size(17.dp))
                                        }
                                        IconButton(onClick = { revealPassword = !revealPassword }) {
                                            Icon(
                                                if (revealPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                                contentDescription = "Reveal",
                                                tint = TextMuted,
                                                modifier = Modifier.size(17.dp),
                                            )
                                        }
                                    }
                                }
                            }
                            else -> null
                        },
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = Accent,
                            unfocusedBorderColor = Outline,
                            focusedLabelColor = Accent,
                            unfocusedLabelColor = TextMuted,
                            cursorColor = Accent,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary,
                        ),
                    )
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    onSave(
                        kind,
                        name,
                        fieldNames.associateWith { fields[it] ?: "" },
                    )
                },
                enabled = name.isNotBlank() || fields.values.any { it.isNotBlank() },
            ) { Text("Save", color = Accent, fontWeight = FontWeight.SemiBold) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel", color = TextMuted) }
        },
    )
}
