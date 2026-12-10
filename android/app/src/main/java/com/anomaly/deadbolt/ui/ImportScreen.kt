package com.anomaly.deadbolt.ui

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.anomaly.deadbolt.state.ImportArchive
import com.anomaly.deadbolt.state.ImportPhase
import com.anomaly.deadbolt.state.ImportPreviewUi
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.AccentDeep
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.ui.theme.Warn
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream

/**
 * Import passwords: a file is picked, Rust parses it, and the preview shows
 * counts only, never a password, note, secret, TOTP or key. Closing it while
 * it runs leaves the run going; Settings opens it on its progress again.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ImportScreen(state: VaultUiState, controller: VaultController, onDismiss: () -> Unit) {
    val import = state.importState
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var reading by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<String?>(null) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        reading = true
        problem = null
        scope.launch {
            val bytes = withContext(Dispatchers.IO) { runCatching { readCapped(context, uri) }.getOrNull() }
            reading = false
            if (bytes == null) problem = "Couldn't read that file." else controller.loadImportBytes(bytes)
        }
    }
    val close = {
        if (import.phase != ImportPhase.Running) controller.clearImport()
        onDismiss()
    }

    ModalBottomSheet(
        onDismissRequest = close,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = SurfaceDark,
        dragHandle = { BottomSheetDefaults.DragHandle(color = Outline) },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(start = 20.dp, end = 20.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text("Import passwords", color = TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
            val preview = import.preview
            val progress = import.progress
            val result = import.result
            when {
                import.phase == ImportPhase.Preview && preview != null -> Preview(preview, state, controller)
                import.phase == ImportPhase.Running -> {
                    val done = progress?.done ?: 0
                    val total = progress?.total ?: 0
                    LinearProgressIndicator(
                        progress = { if (total > 0) done.toFloat() / total else 0f },
                        modifier = Modifier.fillMaxWidth(),
                        color = Accent,
                        trackColor = SurfaceRaised,
                    )
                    Text("Importing $done of $total", color = TextMuted, fontSize = 13.sp)
                }
                import.phase == ImportPhase.Done && result != null -> {
                    val noun = if (result.imported == 1) "item" else "items"
                    Text("${result.imported} $noun imported into ${result.vaultName}", color = TextPrimary, fontSize = 15.sp)
                    if (result.skippedDuplicates > 0) {
                        Text("${result.skippedDuplicates} already in vault, skipped", color = TextMuted, fontSize = 13.sp)
                    }
                    if (result.failed > 0) Text("${result.failed} failed", color = Warn, fontSize = 13.sp)
                    result.firstError?.let { Text(it, color = Warn, fontSize = 12.sp) }
                    PrimaryButton(text = "Done") {
                        controller.clearImport()
                        onDismiss()
                    }
                }
                import.phase == ImportPhase.Failed -> {
                    Text(import.error ?: "Couldn't import that file.", color = Danger, fontSize = 13.sp)
                    SecondaryButton(text = "Try another file", modifier = Modifier.fillMaxWidth()) {
                        controller.clearImport()
                        picker.launch(arrayOf("*/*"))
                    }
                }
                else -> {
                    Text(
                        "Import from 1Password (.1pux or CSV), Bitwarden (JSON with passkeys or CSV), " +
                            "Apple Passwords, Chrome, or Firefox.",
                        color = TextMuted,
                        fontSize = 14.sp,
                    )
                    problem?.let { Text(it, color = Danger, fontSize = 12.sp) }
                    PrimaryButton(text = "Choose file", loading = reading || state.busy) { picker.launch(arrayOf("*/*")) }
                }
            }
        }
    }
}

/** What the file offers, by kind, where it goes, and what stays behind. */
@Composable
private fun Preview(preview: ImportPreviewUi, state: VaultUiState, controller: VaultController) {
    Text("From ${preview.source}", color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
    Panel(color = SurfaceRaised) {
        preview.kindCounts.forEach { KeyValueRow(it.label, it.count.toString()) }
        KeyValueRow("Total", preview.totalItems.toString())
    }
    val targets = state.vaults.filter { it.isMember }
    if (targets.size > 1) {
        Column {
            Label("Import into")
            targets.forEach { vault ->
                val selected = vault.id == preview.targetVaultId
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .selectable(selected = selected, onClick = { controller.setImportTargetVault(vault.id) }),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(
                        selected = selected,
                        onClick = { controller.setImportTargetVault(vault.id) },
                        colors = RadioButtonDefaults.colors(selectedColor = Accent, unselectedColor = TextMuted),
                    )
                    Text(vault.name, color = TextPrimary, fontSize = 14.sp)
                }
            }
        }
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(modifier = Modifier.weight(1f)) {
            Text("Skip duplicates", color = TextPrimary, fontSize = 15.sp)
            Text("${preview.duplicateCount} already in vault", color = TextMuted, fontSize = 12.sp)
        }
        Switch(
            checked = preview.skipDuplicates,
            onCheckedChange = { controller.setImportSkipDuplicates(it) },
            colors = SwitchDefaults.colors(
                checkedThumbColor = SurfaceDark,
                checkedTrackColor = AccentDeep,
                uncheckedThumbColor = TextMuted,
                uncheckedTrackColor = SurfaceRaised,
                uncheckedBorderColor = Outline,
            ),
        )
    }
    if (preview.skipped.isNotEmpty()) {
        Column {
            Label("Not imported", color = Warn)
            preview.skipped.forEach { (reason, count) -> KeyValueRow(reason, count.toString()) }
        }
    }
    val count = preview.importableCount
    PrimaryButton(
        text = "Import $count " + if (count == 1) "item" else "items",
        enabled = count > 0,
        loading = state.busy,
    ) { controller.runImport() }
}

/** The file's bytes, one past the cap at most, so an oversized file is refused, not read whole. */
private fun readCapped(context: Context, uri: Uri): ByteArray {
    val input = context.contentResolver.openInputStream(uri) ?: error("unreadable")
    return input.use { stream ->
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(64 * 1024)
        var allowance = ImportArchive.MAX_IMPORT_BYTES + 1
        while (allowance > 0) {
            val read = stream.read(buffer, 0, minOf(allowance, buffer.size))
            if (read < 0) break
            out.write(buffer, 0, read)
            allowance -= read
        }
        buffer.fill(0)
        out.toByteArray()
    }
}