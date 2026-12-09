package com.anomaly.deadbolt.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.AccentDeep
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.MonoFamily
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.ui.theme.Warn
import kotlinx.coroutines.delay
import uniffi.deadbolt_mobile.MobileApprovalCandidate
import uniffi.deadbolt_mobile.MobileApprovalChoice
import uniffi.deadbolt_mobile.MobilePendingApproval

@Composable
fun ApprovalsScreen(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    var now by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    LaunchedEffect(Unit) {
        while (true) {
            now = System.currentTimeMillis() / 1000L
            delay(1000)
        }
    }

    val canVerify = state.biometricEnrolled ||
        state.biometricAvailability == BiometricKeyStore.Availability.Ready

    if (state.approvals.isEmpty()) {
        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
            EmptyState(
                icon = Icons.Rounded.Shield,
                title = "No pending requests",
                body = "Cross-device approvals from deadbolt ask arrive here over iroh while this device is reachable.",
                tint = Accent,
            )
        }
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!canVerify) {
            item {
                Panel(color = Warn.copy(alpha = 0.06f), borderColor = Warn.copy(alpha = 0.4f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.Warning, null, tint = Warn, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            "No biometrics on this device. Approvals require biometric verification; you can still deny.",
                            color = Warn,
                            fontSize = 12.sp,
                        )
                    }
                }
            }
        }
        items(state.approvals, key = { it.reqId }) { approval ->
            ApprovalCard(
                approval = approval,
                now = now,
                controller = controller,
                activity = activity,
                canVerify = canVerify,
            )
        }
    }
}

private fun choiceKey(candidate: MobileApprovalCandidate): MobileApprovalChoice =
    MobileApprovalChoice(candidate.vaultId, candidate.itemId, candidate.field)

@Composable
private fun ApprovalCard(
    approval: MobilePendingApproval,
    now: Long,
    controller: VaultController,
    activity: FragmentActivity,
    canVerify: Boolean,
) {
    val candidates = if (approval.isFuzzy) {
        approval.candidates.ifEmpty { approval.exactItems }
    } else {
        emptyList()
    }
    var selected by remember(approval.reqId) {
        mutableStateOf<MobileApprovalChoice?>(candidates.firstOrNull()?.let { choiceKey(it) })
    }
    val selectedStored = controller.selectedApprovalTarget(approval.reqId)
    LaunchedEffect(approval.reqId, candidates.size) {
        if (selected != null) controller.selectApprovalTarget(approval.reqId, selected!!)
    }

    val expires = approval.expiresUnix.toLong()
    val remaining = (expires - now).coerceAtLeast(0L)
    val ttl = String.format(java.util.Locale.US, "%d:%02d", remaining / 60, remaining % 60)
    val expired = remaining == 0L

    Panel(borderColor = Accent.copy(alpha = 0.22f)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Approval request", color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 16.sp)
            Spacer(Modifier.weight(1f))
            if (approval.viaP2p) {
                Pill(text = "iroh P2P", color = Accent, icon = Icons.Rounded.Link)
            } else {
                Pill(text = "mailbox", color = TextMuted, icon = Icons.Rounded.Link)
            }
            Spacer(Modifier.width(6.dp))
            Pill(
                text = ttl,
                color = if (remaining <= 30) Danger else Warn,
                icon = Icons.Rounded.Schedule,
            )
        }

        Spacer(Modifier.height(14.dp))
        Label("Verified vault metadata", color = TextMuted)
        Spacer(Modifier.height(6.dp))
        KeyValueRow("Origin device", approval.originDeviceName.ifBlank { approval.originDeviceId })
        KeyValueRow("Vault", approval.vaultName)
        KeyValueRow(
            "Target credential",
            approval.carried.ifBlank {
                approval.exactItems.firstOrNull()?.title ?: approval.candidates.firstOrNull()?.title ?: "—"
            },
        )
        KeyValueRow("Expires", ttl + " from now")

        Spacer(Modifier.height(14.dp))
        UntrustedCallerBlock(approval)

        if (approval.isFuzzy && candidates.isNotEmpty()) {
            Spacer(Modifier.height(14.dp))
            Label("Choose the matching credential", color = Warn)
            Spacer(Modifier.height(4.dp))
            candidates.forEach { candidate ->
                val key = choiceKey(candidate)
                val isSelected = selected == key
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .selectable(selected = isSelected, onClick = {
                            selected = key
                            controller.selectApprovalTarget(approval.reqId, key)
                        })
                        .padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(
                        selected = isSelected,
                        onClick = {
                            selected = key
                            controller.selectApprovalTarget(approval.reqId, key)
                        },
                        colors = RadioButtonDefaults.colors(selectedColor = Accent, unselectedColor = TextMuted),
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(candidate.title, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                        Text(
                            candidate.vaultName + " · " + candidate.field + " · “" + candidate.query + "”",
                            color = TextMuted,
                            fontSize = 11.sp,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(16.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            ApprovalAction(
                text = "Allow once",
                color = AccentDeep,
                textColor = Color(0xFF0A0A0A),
                enabled = canVerify && !expired && (!approval.isFuzzy || selected != null),
                modifier = Modifier.weight(1.1f),
                onClick = {
                    controller.decideApproval(activity, approval, allow = true, allowSession = false)
                },
            )
            ApprovalAction(
                text = "Allow 15m",
                color = SurfaceRaised,
                textColor = Accent,
                borderColor = Accent.copy(alpha = 0.4f),
                enabled = canVerify && !expired && (!approval.isFuzzy || selected != null),
                modifier = Modifier.weight(1f),
                onClick = {
                    controller.decideApproval(activity, approval, allow = true, allowSession = true)
                },
            )
            ApprovalAction(
                text = "Deny",
                color = Danger.copy(alpha = 0.12f),
                textColor = Danger,
                borderColor = Danger.copy(alpha = 0.4f),
                enabled = true,
                modifier = Modifier.weight(0.8f),
                onClick = {
                    controller.decideApproval(activity, approval, allow = false, allowSession = false)
                },
            )
        }
        if (canVerify && !expired) {
            Spacer(Modifier.height(8.dp))
            Text(
                "Allowing asks for a biometric check first; deadbolt marks the response uvVerified.",
                color = TextMuted,
                fontSize = 11.sp,
            )
        }
        if (selectedStored == null && approval.isFuzzy) {
            Spacer(Modifier.height(6.dp))
            Text("Select a credential to enable Allow.", color = Warn, fontSize = 11.sp)
        }
    }
}

@Composable
private fun UntrustedCallerBlock(approval: MobilePendingApproval) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = Warn.copy(alpha = 0.06f),
        border = BorderStroke(1.dp, Warn.copy(alpha = 0.42f)),
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.Warning, null, tint = Warn, modifier = Modifier.size(14.dp))
                Spacer(Modifier.width(6.dp))
                Label("Untrusted caller text", color = Warn)
            }
            Spacer(Modifier.height(6.dp))
            UntrustedRow("Caller", approval.caller)
            UntrustedRow("Purpose", approval.purpose)
            UntrustedRow("Destination", approval.destination)
            if (approval.command.isNotBlank()) {
                UntrustedRow("Command", approval.command, mono = true)
            }
        }
    }
}

@Composable
private fun UntrustedRow(label: String, value: String, mono: Boolean = false) {
    if (value.isBlank()) return
    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
        Text(label, color = Warn.copy(alpha = 0.85f), fontSize = 11.sp, modifier = Modifier.width(82.dp))
        Text(
            value,
            color = TextPrimary,
            fontSize = 12.sp,
            fontFamily = if (mono) MonoFamily else null,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun ApprovalAction(
    text: String,
    color: Color,
    textColor: Color,
    enabled: Boolean,
    modifier: Modifier = Modifier,
    borderColor: Color? = null,
    onClick: () -> Unit,
) {
    Surface(
        onClick = { if (enabled) onClick() },
        modifier = modifier.height(44.dp),
        shape = RoundedCornerShape(12.dp),
        color = if (enabled) color else SurfaceRaised,
        border = BorderStroke(1.dp, if (enabled) (borderColor ?: color) else Hairline),
        contentColor = if (enabled) textColor else TextMuted,
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(text, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}
