package com.anomaly.deadbolt.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.DeadboltRed
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.MonoFamily
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.ui.theme.Warn
import uniffi.deadbolt_mobile.MobileApprovalCandidate
import uniffi.deadbolt_mobile.MobileApprovalChoice
import uniffi.deadbolt_mobile.MobilePendingApproval

/**
 * A request from another device for a secret. The headline is only what the
 * vault verified; what the caller wrote is quoted under "Caller-supplied · not
 * verified". Allow (once or for 15 minutes) runs a fresh BiometricPrompt;
 * Deny signs and sends at once. It closes when the request expires or is
 * answered.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ApprovalSheet(
    approvals: List<MobilePendingApproval>,
    selectedId: String,
    biometricReady: Boolean,
    busy: Boolean,
    error: String?,
    controller: VaultController,
    activity: FragmentActivity,
    onSelect: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val approval = approvals.firstOrNull { it.reqId == selectedId } ?: return
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val now = rememberWallClockUnix()
    val left = approvalSecondsLeft(approval.expiresUnix, now)
    LaunchedEffect(left == 0L) { if (left == 0L) onDismiss() }

    // An exact request shares every listed item; a `--match` request offers up
    // to five ranked candidates and needs one picked.
    val targets = if (approval.isFuzzy) approval.candidates.take(5) else approval.exactItems
    var chosen by remember(approval.reqId) {
        mutableStateOf(
            controller.selectedApprovalTarget(approval.reqId)
                ?: targets.singleOrNull()?.takeIf { approval.isFuzzy }?.let(::choiceOf),
        )
    }
    LaunchedEffect(approval.reqId, chosen) { chosen?.let { controller.selectApprovalTarget(approval.reqId, it) } }
    // One decision at a time: a second tap can't start another prompt or send.
    // It clears once the work settles, an error arrives, or the window gets
    // focus back after the BiometricPrompt (a cancelled prompt changes no state).
    var deciding by remember(approval.reqId) { mutableStateOf(false) }
    var promptShown by remember(approval.reqId) { mutableStateOf(false) }
    LaunchedEffect(busy) { if (!busy) deciding = false }
    LaunchedEffect(error) { if (error != null) deciding = false }
    fun decide(allow: Boolean, allowSession: Boolean) {
        if (deciding) return
        deciding = true
        promptShown = false
        controller.decideApproval(activity, approval, allow = allow, allowSession = allowSession)
    }
    val canAllow = !deciding && biometricReady && left > 0 && targets.isNotEmpty() && (!approval.isFuzzy || chosen != null)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = SurfaceDark,
        dragHandle = { BottomSheetDefaults.DragHandle(color = Outline) },
    ) {
        val focused = LocalWindowInfo.current.isWindowFocused
        LaunchedEffect(focused) {
            if (!focused && deciding) promptShown = true
            if (focused && promptShown) {
                promptShown = false
                deciding = false
            }
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(start = 20.dp, end = 20.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            if (approvals.size > 1) RequestSwitcher(approvals, approval.reqId, now, onSelect)
            Header(approval, left)
            Panel(color = SurfaceRaised) {
                Label("Verified")
                Spacer(Modifier.height(6.dp))
                KeyValueRow("Vault", cleanApprovalText(approval.vaultName, 80))
                KeyValueRow("Destination", cleanApprovalText(approval.destination, 253).ifEmpty { "None" }, mono = true)
                KeyValueRow("Via", if (approval.viaP2p) "Direct (iroh)" else "Mailbox")
            }
            Targets(approval.isFuzzy, targets, chosen, onChoose = { chosen = it })
            CallerSupplied(approval)
            if (!biometricReady) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Warning, null, tint = Warn, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("No biometrics: Deny only.", color = Warn, fontSize = 13.sp)
                }
            }
            PrimaryButton(text = "Allow once", enabled = canAllow) {
                decide(allow = true, allowSession = false)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                SecondaryButton(text = "Allow 15 min", enabled = canAllow, modifier = Modifier.weight(1f)) {
                    decide(allow = true, allowSession = true)
                }
                DangerButton(text = "Deny", enabled = !deciding, modifier = Modifier.weight(1f)) {
                    decide(allow = false, allowSession = false)
                }
            }
        }
    }
}

private fun choiceOf(candidate: MobileApprovalCandidate): MobileApprovalChoice =
    MobileApprovalChoice(candidate.vaultId, candidate.itemId, candidate.field)

/** Every pending request as a pill, so any of them can be reviewed here. */
@Composable
private fun RequestSwitcher(
    approvals: List<MobilePendingApproval>,
    selectedId: String,
    now: Long,
    onSelect: (String) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        approvals.sortedByDescending { it.issuedUnix }.forEach { request ->
            val selected = request.reqId == selectedId
            Surface(
                onClick = { onSelect(request.reqId) },
                shape = CircleShape,
                color = if (selected) Accent.copy(alpha = 0.12f) else SurfaceRaised,
                border = BorderStroke(1.dp, if (selected) Accent.copy(alpha = 0.5f) else Hairline),
            ) {
                Text(
                    cleanApprovalText(request.originDeviceName, 40).ifEmpty { request.originDeviceId.take(8) } +
                        " · " + formatApprovalTimeLeft(approvalSecondsLeft(request.expiresUnix, now)),
                    color = if (selected) TextPrimary else TextMuted,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                )
            }
        }
    }
}

/** The verified headline over a bar that drains until the request expires. */
@Composable
private fun Header(approval: MobilePendingApproval, left: Long) {
    val total = (approval.expiresUnix.toLong() - approval.issuedUnix.toLong()).coerceAtLeast(1L)
    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
        Box(
            modifier = Modifier.size(52.dp).background(DeadboltRed.copy(alpha = 0.14f), CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(Icons.Rounded.Key, null, tint = DeadboltRed, modifier = Modifier.size(24.dp))
        }
        Spacer(Modifier.height(12.dp))
        Text(
            approvalHeadline(approval),
            color = TextPrimary,
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(4.dp))
        Text(cleanApprovalText(approval.vaultName, 80) + " vault", color = TextMuted, fontSize = 13.sp)
        Spacer(Modifier.height(12.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            LinearProgressIndicator(
                progress = { (left.toFloat() / total).coerceIn(0f, 1f) },
                modifier = Modifier.weight(1f).height(4.dp),
                color = approvalTimeColor(left).takeIf { left < 60 } ?: Accent,
                trackColor = SurfaceRaised,
            )
            Spacer(Modifier.width(10.dp))
            Pill(text = formatApprovalTimeLeft(left), color = approvalTimeColor(left))
        }
    }
}

@Composable
private fun Targets(
    fuzzy: Boolean,
    targets: List<MobileApprovalCandidate>,
    chosen: MobileApprovalChoice?,
    onChoose: (MobileApprovalChoice) -> Unit,
) {
    Column {
        Label(if (fuzzy) "Choose what to share" else if (targets.size > 1) "Shares all ${targets.size}" else "Shares")
        Spacer(Modifier.height(4.dp))
        if (targets.isEmpty()) Text("No matching item. Deny this request.", color = TextMuted, fontSize = 13.sp)
        targets.forEach { target ->
            val key = choiceOf(target)
            val row = Modifier.fillMaxWidth().padding(vertical = 4.dp)
            Row(
                modifier = if (fuzzy) row.selectable(selected = chosen == key, onClick = { onChoose(key) }) else row,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (fuzzy) {
                    RadioButton(
                        selected = chosen == key,
                        onClick = { onChoose(key) },
                        colors = RadioButtonDefaults.colors(selectedColor = Accent, unselectedColor = TextMuted),
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(cleanApprovalText(target.title, 120), color = TextPrimary, fontSize = 14.sp)
                    Text(
                        target.field + " · " + cleanApprovalText(target.vaultName, 80),
                        color = TextMuted,
                        fontSize = 12.sp,
                        maxLines = 1,
                    )
                }
            }
        }
    }
}

/** The caller's own words, quoted in monospace so they never read as Deadbolt's. */
@Composable
private fun CallerSupplied(approval: MobilePendingApproval) {
    val queries = (approval.candidates + approval.exactItems).map { it.query }.filter { it.isNotEmpty() }.toSortedSet()
    val quotes = listOf(
        "Purpose" to approval.purpose,
        "Command" to approval.command,
        "Caller" to approval.caller,
        "Delivered as" to approval.carried,
        (if (queries.size > 1) "Queries" else "Query") to queries.joinToString("\n"),
    ).map { (label, text) -> label to cleanApprovalText(text) }.filter { it.second.isNotEmpty() }
    if (quotes.isEmpty()) return
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = Warn.copy(alpha = 0.06f),
        border = BorderStroke(1.dp, Warn.copy(alpha = 0.4f)),
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.Warning, null, tint = Warn, modifier = Modifier.size(14.dp))
                Spacer(Modifier.width(6.dp))
                Label("Caller-supplied · not verified", color = Warn)
            }
            quotes.forEach { (label, text) ->
                Column {
                    Text(label, color = Warn.copy(alpha = 0.85f), fontSize = 11.sp)
                    Text("“$text”", color = TextPrimary, fontSize = 12.sp, fontFamily = MonoFamily)
                }
            }
        }
    }
}