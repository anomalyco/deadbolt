package com.anomaly.deadbolt.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.StarBorder
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.anomaly.deadbolt.state.ItemFieldRules
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.MonoFamily
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.ui.theme.Warn
import kotlinx.coroutines.delay
import uniffi.deadbolt_mobile.MobileField
import uniffi.deadbolt_mobile.MobileItemDetail
import uniffi.deadbolt_mobile.MobileTotp

/** One item, read-only once deleted or when it's a passkey. Every row copies on tap. */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ItemDetailSheet(
    item: MobileItemDetail,
    totp: MobileTotp?,
    state: VaultUiState,
    controller: VaultController,
    onEdit: () -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val schemas = remember(controller) { controller.itemSchemas() }
    val fields = remember(item, schemas) {
        ItemFieldRules.visibleDetailFields(item.kind, item.fields, schemas.firstOrNull { it.kind == item.kind })
    }
    val notes = remember(item) { ItemFieldRules.plainNotes(item.kind, item.fields) }
    val revealed = remember(item.id) { mutableStateListOf<String>() }
    LaunchedEffect(state.secretsHideTick) { revealed.clear() }
    var confirmDelete by remember { mutableStateOf(false) }

    val deletedAt = item.deletedAt
    val summary = state.items.firstOrNull { it.id == item.id }
    fun flag(name: String) = item.fields.any { it.name == name && it.value.isNotBlank() && it.value != "false" }
    val rpUnknown = summary?.rpUnknown == true || flag("rp-unknown")
    val unconfirmed = summary?.unconfirmed == true || flag("unconfirmed")

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = SurfaceDark,
        dragHandle = { BottomSheetDefaults.DragHandle(color = TextMuted) },
    ) {
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .padding(start = 20.dp, end = 20.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                KindTile(item.kind, item.label, size = 44.dp)
                Spacer(Modifier.width(14.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        item.label,
                        color = TextPrimary,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    val kind = kindSingular(schemas, item.kind)
                    when {
                        deletedAt != null -> Subtitle("$kind · Deleted " + deletedAgo(deletedAt).lowercase(), TextMuted)
                        item.kind == "passkey" && rpUnknown -> Subtitle("$kind · Removed by site", Danger)
                        item.kind == "passkey" && unconfirmed -> Subtitle("$kind · Unconfirmed", TextMuted)
                        else -> Subtitle(kind, TextMuted)
                    }
                }
                if (deletedAt == null) {
                    IconButton(onClick = { controller.toggleFavorite(item) }) {
                        Icon(
                            if (item.favorite) Icons.Rounded.Star else Icons.Rounded.StarBorder,
                            contentDescription = if (item.favorite) "Remove favorite" else "Add favorite",
                            tint = if (item.favorite) Accent else TextMuted,
                            modifier = Modifier.size(22.dp),
                        )
                    }
                }
            }
            Spacer(Modifier.height(2.dp))

            totp?.let { code -> TotpBlock(code) { controller.copySecret(code.code, "Code") } }

            fields.forEach { field ->
                val secret = ItemFieldRules.isSecretField(field)
                val shown = !secret || field.name in revealed
                val url = ItemFieldRules.launchUrl(item.kind, field)
                FieldRow(
                    field = field,
                    secret = secret,
                    shown = shown,
                    onCopy = { controller.copySecret(field.value, ItemFieldRules.fieldTitle(field.name)) },
                    onToggle = { if (shown) revealed.remove(field.name) else revealed.add(field.name) },
                    onOpen = url?.let { link -> { openLink(context, link) } },
                )
            }

            notes?.let { body ->
                Label("Notes", modifier = Modifier.padding(top = 6.dp))
                Surface(
                    onClick = { controller.copySecret(body, "Notes") },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    color = SurfaceRaised,
                    border = BorderStroke(1.dp, Hairline),
                ) {
                    Text(body, color = TextPrimary, fontSize = 14.sp, modifier = Modifier.padding(14.dp))
                }
            }

            if (item.tags.isNotEmpty()) {
                Label("Tags", modifier = Modifier.padding(top = 6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    item.tags.forEach { Pill(text = "#$it", color = TextMuted) }
                }
            }

            Spacer(Modifier.height(10.dp))
            if (deletedAt != null) {
                PrimaryButton("Restore") {
                    controller.restoreItem(item.id)
                    onDismiss()
                }
            } else {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (item.kind != "passkey") {
                        SecondaryButton("Edit", Modifier.weight(1f), icon = Icons.Rounded.Edit, onClick = onEdit)
                    }
                    DangerButton("Delete item", Modifier.weight(1f), icon = Icons.Rounded.Delete) { confirmDelete = true }
                }
            }
        }
    }

    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            containerColor = SurfaceDark,
            title = { Text("Delete item?", color = TextPrimary) },
            text = { Text("“${item.label}” moves to Recently Deleted.", color = TextMuted, fontSize = 14.sp) },
            confirmButton = {
                TextButton(onClick = {
                    confirmDelete = false
                    controller.deleteItem(item.id)
                }) { Text("Delete", color = Danger, fontWeight = FontWeight.SemiBold) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDelete = false }) { Text("Cancel", color = TextMuted) }
            },
        )
    }
}

private fun openLink(context: Context, url: String) {
    runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
}

@Composable
private fun Subtitle(text: String, color: Color) {
    Text(text, color = color, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
}

@Composable
private fun FieldRow(
    field: MobileField,
    secret: Boolean,
    shown: Boolean,
    onCopy: () -> Unit,
    onToggle: () -> Unit,
    onOpen: (() -> Unit)?,
) {
    Surface(
        onClick = onCopy,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = SurfaceRaised,
        border = BorderStroke(1.dp, Hairline),
    ) {
        Row(
            modifier = Modifier.padding(start = 14.dp, end = 4.dp, top = 9.dp, bottom = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f).padding(vertical = 3.dp)) {
                Text(ItemFieldRules.fieldTitle(field.name), color = TextMuted, fontSize = 11.sp)
                Spacer(Modifier.height(2.dp))
                Text(
                    when {
                        !shown -> ItemFieldRules.MASKED_BULLETS
                        secret -> field.value
                        else -> ItemFieldRules.formatDisplayValue(field)
                    },
                    color = TextPrimary,
                    fontSize = 15.sp,
                    fontFamily = if (secret) MonoFamily else null,
                    maxLines = if (secret && shown) 12 else 3,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (secret) {
                IconButton(onClick = onToggle) {
                    Icon(
                        if (shown) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                        contentDescription = if (shown) "Hide" else "Reveal",
                        tint = TextMuted,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
            if (onOpen != null) {
                IconButton(onClick = onOpen) {
                    Icon(Icons.AutoMirrored.Rounded.OpenInNew, "Open", tint = TextMuted, modifier = Modifier.size(18.dp))
                }
            }
            if (!secret && onOpen == null) Spacer(Modifier.width(10.dp))
        }
    }
}

/** The live code, tap to copy, with a ring that drains smoothly to the next one. */
@Composable
private fun TotpBlock(totp: MobileTotp, onCopy: () -> Unit) {
    val periodMs = (totp.period.toLong() * 1000L).coerceAtLeast(1000L)
    val receivedAt = remember(totp) { SystemClock.elapsedRealtime() }
    var now by remember(totp) { mutableLongStateOf(receivedAt) }
    LaunchedEffect(totp) {
        // About 10 Hz: smooth enough for a 40 dp ring, far cheaper than every frame.
        while (true) {
            now = SystemClock.elapsedRealtime()
            delay(100)
        }
    }
    val remaining = (totp.remainingMs.toLong() - (now - receivedAt)).coerceIn(0L, periodMs)
    val ringColor = if (remaining < 5_000L) Warn else Accent
    val code = totp.code
    val grouped = code.chunked(if (code.length % 3 == 0) 3 else 4).joinToString(" ")

    Surface(
        onClick = onCopy,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = SurfaceRaised,
        border = BorderStroke(1.dp, Hairline),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Label("One-time code")
                Spacer(Modifier.height(4.dp))
                Text(
                    grouped,
                    color = TextPrimary,
                    fontSize = 30.sp,
                    fontWeight = FontWeight.SemiBold,
                    fontFamily = MonoFamily,
                    letterSpacing = 1.5.sp,
                )
            }
            Box(Modifier.size(40.dp), contentAlignment = Alignment.Center) {
                Canvas(Modifier.fillMaxSize()) {
                    val stroke = 3.dp.toPx()
                    drawCircle(color = Hairline, radius = (size.minDimension - stroke) / 2f, style = Stroke(stroke))
                    drawArc(
                        color = ringColor,
                        startAngle = -90f,
                        sweepAngle = 360f * remaining.toFloat() / periodMs.toFloat(),
                        useCenter = false,
                        topLeft = Offset(stroke / 2f, stroke / 2f),
                        size = Size(size.width - stroke, size.height - stroke),
                        style = Stroke(stroke, cap = StrokeCap.Round),
                    )
                }
                Text(
                    ((remaining + 999L) / 1000L).toString(),
                    color = ringColor,
                    fontSize = 12.sp,
                    fontFamily = MonoFamily,
                    fontWeight = FontWeight.Medium,
                )
            }
        }
    }
}
