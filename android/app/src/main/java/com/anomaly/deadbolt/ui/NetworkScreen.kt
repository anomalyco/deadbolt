package com.anomaly.deadbolt.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.state.PairingUi
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.AccentDeep
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.MonoFamily
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.ui.theme.Warn

@Composable
fun NetworkScreen(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    val pairing by controller.pairing.collectAsStateWithLifecycle()
    var approveOpen by remember { mutableStateOf(false) }
    var codeInput by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Panel {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(38.dp)
                            .background(Accent.copy(alpha = 0.10f), RoundedCornerShape(12.dp)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(Icons.Rounded.Wifi, null, tint = Accent, modifier = Modifier.size(19.dp))
                    }
                    Spacer(Modifier.width(11.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            "Stay reachable over iroh",
                            color = TextPrimary,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            "Keeps the iroh socket alive in a foreground service so cross-device deadbolt ask approvals arrive while the app is in the background.",
                            color = TextMuted,
                            fontSize = 12.sp,
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    Switch(
                        checked = state.stayReachable,
                        onCheckedChange = { controller.setStayReachable(it) },
                        enabled = state.phase == com.anomaly.deadbolt.state.Phase.Unlocked,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color(0xFF0A0A0A),
                            checkedTrackColor = AccentDeep,
                            uncheckedThumbColor = TextMuted,
                            uncheckedTrackColor = SurfaceRaised,
                            uncheckedBorderColor = Outline,
                        ),
                    )
                }
                if (state.stayReachable && state.network == null) {
                    Spacer(Modifier.height(10.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(13.dp),
                            strokeWidth = 2.dp,
                            color = Accent,
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Bringing iroh up…", color = TextMuted, fontSize = 12.sp)
                    }
                }
            }
        }

        item {
            Panel {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Label("Direct network", color = TextPrimary)
                    Spacer(Modifier.weight(1f))
                    val status = state.network
                    if (status?.running == true) {
                        Pill(text = "online", color = Accent, icon = Icons.Rounded.Wifi)
                    } else {
                        Pill(text = "offline", color = TextMuted, icon = Icons.Rounded.Wifi)
                    }
                }
                Spacer(Modifier.height(10.dp))
                val status = state.network
                if (status == null || !status.running) {
                    Text(
                        "Turn on Stay reachable to start the iroh endpoint, or pair a device below.",
                        color = TextMuted,
                        fontSize = 12.sp,
                    )
                } else {
                    EndpointRow(
                        endpointId = status.endpointId,
                        onCopy = { controller.copySecret(it) },
                    )
                    KeyValueRow("Relay", status.relayUrl?.takeIf { it.isNotBlank() } ?: "—", mono = true)
                    KeyValueRow(
                        "Peers",
                        status.connectedPeers.toString() + " connected · " + status.knownPeers + " known",
                    )
                    KeyValueRow(
                        "Pending approvals",
                        status.pendingApprovals.toString(),
                    )
                    if (status.directAddrs.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Label("Direct addresses")
                        Spacer(Modifier.height(4.dp))
                        status.directAddrs.take(4).forEach { addr ->
                            Text(
                                addr,
                                color = TextMuted,
                                fontSize = 11.sp,
                                fontFamily = MonoFamily,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        if (status.directAddrs.size > 4) {
                            Text(
                                "+" + (status.directAddrs.size - 4) + " more",
                                color = TextMuted,
                                fontSize = 11.sp,
                            )
                        }
                    }
                    Spacer(Modifier.height(14.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        SecondaryButton(
                            text = if (state.syncing) "Syncing…" else "Sync peers now",
                            icon = Icons.Rounded.Sync,
                            enabled = !state.syncing,
                            onClick = { controller.syncPeers() },
                        )
                        SecondaryButton(
                            text = "Stop",
                            icon = Icons.Rounded.PowerSettingsNew,
                            onClick = { controller.setStayReachable(false) },
                        )
                    }
                }
            }
        }

        item {
            Panel {
                Label("Pair a device", color = TextPrimary)
                Spacer(Modifier.height(4.dp))
                Text(
                    "Five-word iroh pairing. Show a code here to join this device to another vault, or approve a code from another device into this one.",
                    color = TextMuted,
                    fontSize = 12.sp,
                )
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SecondaryButton(
                        text = "Show join code",
                        icon = Icons.Rounded.Link,
                        enabled = !state.busy && pairing == null,
                        modifier = Modifier.weight(1f),
                        onClick = { controller.startPairing() },
                    )
                    SecondaryButton(
                        text = "Approve code",
                        icon = Icons.Rounded.Fingerprint,
                        enabled = !state.busy,
                        modifier = Modifier.weight(1f),
                        onClick = { approveOpen = true },
                    )
                }
                pairing?.let {
                    Spacer(Modifier.height(14.dp))
                    PairingPanel(
                        pairing = it,
                        onCopy = { controller.copySecret(it.code) },
                        onCancel = { controller.cancelPairing() },
                    )
                }
            }
        }

        item {
            Panel {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Fingerprint, null, tint = Accent, modifier = Modifier.size(17.dp))
                    Spacer(Modifier.width(8.dp))
                    Label("Biometric unlock", color = TextPrimary)
                }
                Spacer(Modifier.height(6.dp))
                Text(
                    when {
                        state.biometricEnrolled ->
                            "Enabled. The vault wrapping key is encrypted with an Android Keystore key that needs a biometric check on every unlock."
                        state.biometricAvailability == BiometricKeyStore.Availability.Ready ->
                            "Off. Enable to wrap this device's vault key with a Keystore AES-256-GCM key protected by AUTH_BIOMETRIC_STRONG."
                        state.biometricAvailability == BiometricKeyStore.Availability.NoneEnrolled ->
                            "No fingerprint or face is enrolled in Android settings. Passphrase unlock is used until you add one."
                        else ->
                            "This device has no strong biometric sensor. Passphrase unlock is used."
                    },
                    color = if (state.biometricAvailability == BiometricKeyStore.Availability.NoneEnrolled ||
                        state.biometricAvailability == BiometricKeyStore.Availability.NoHardware
                    ) Warn else TextMuted,
                    fontSize = 12.sp,
                )
                Spacer(Modifier.height(12.dp))
                if (state.biometricEnrolled) {
                    SecondaryButton(
                        text = "Disable biometric unlock",
                        enabled = !state.busy,
                        onClick = { controller.disableBiometric() },
                    )
                } else {
                    SecondaryButton(
                        text = "Enable biometric unlock",
                        icon = Icons.Rounded.Fingerprint,
                        enabled = !state.busy &&
                            state.biometricAvailability == BiometricKeyStore.Availability.Ready,
                        color = Accent,
                        onClick = { controller.enrollBiometric(activity) },
                    )
                }
            }
        }

        item {
            Panel {
                Label("Session", color = TextPrimary)
                Spacer(Modifier.height(6.dp))
                Text(
                    "Locking zeroizes the vault keys in memory and stops iroh. The foreground notification goes away.",
                    color = TextMuted,
                    fontSize = 12.sp,
                )
                Spacer(Modifier.height(12.dp))
                DangerButton(
                    text = "Lock vault now",
                    icon = Icons.Rounded.Lock,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { controller.lock() },
                )
            }
        }
    }

    if (approveOpen) {
        AlertDialog(
            onDismissRequest = { approveOpen = false },
            containerColor = SurfaceDark,
            title = { Text("Approve a five-word code", color = TextPrimary) },
            text = {
                Column {
                    Text(
                        "Enter the code shown on the other device. That device will be added as a member of this vault.",
                        color = TextMuted,
                        fontSize = 13.sp,
                    )
                    Spacer(Modifier.height(12.dp))
                    DeadboltTextField(
                        value = codeInput,
                        onValueChange = { codeInput = it },
                        label = "Five-word code",
                        placeholder = "violin-garden-tiger-lamp-zoo",
                        keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
                            autoCorrectEnabled = false,
                            capitalization = androidx.compose.ui.text.input.KeyboardCapitalization.None,
                        ),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        controller.approvePairing(codeInput)
                        approveOpen = false
                        codeInput = ""
                    },
                    enabled = codeInput.isNotBlank(),
                ) { Text("Approve", color = Accent) }
            },
            dismissButton = {
                TextButton(onClick = { approveOpen = false }) { Text("Cancel", color = TextMuted) }
            },
        )
    }
}

@Composable
private fun EndpointRow(endpointId: String?, onCopy: (String) -> Unit) {
    if (endpointId.isNullOrBlank()) {
        KeyValueRow("Endpoint ID", "—")
        return
    }
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text("Endpoint ID", color = TextMuted, fontSize = 12.sp, modifier = Modifier.width(120.dp))
        Text(
            endpointId,
            color = TextPrimary,
            fontSize = 11.sp,
            fontFamily = MonoFamily,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        IconButton(onClick = { onCopy(endpointId) }, modifier = Modifier.size(28.dp)) {
            Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy endpoint ID", tint = TextMuted, modifier = Modifier.size(14.dp))
        }
    }
}

@Composable
private fun PairingPanel(pairing: PairingUi, onCopy: () -> Unit, onCancel: () -> Unit) {
    val words = pairing.code.split("-").filter { it.isNotBlank() }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = SurfaceRaised,
        border = BorderStroke(1.dp, Accent.copy(alpha = 0.3f)),
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                words.forEach { word ->
                    Surface(
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(8.dp),
                        color = SurfaceDark,
                        border = BorderStroke(1.dp, Accent.copy(alpha = 0.28f)),
                    ) {
                        Text(
                            word,
                            modifier = Modifier.padding(vertical = 8.dp),
                            color = TextPrimary,
                            fontFamily = MonoFamily,
                            fontSize = 12.sp,
                            textAlign = TextAlign.Center,
                            maxLines = 1,
                        )
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (!pairing.joined) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(12.dp),
                        strokeWidth = 2.dp,
                        color = if (pairing.failed) Danger else Accent,
                    )
                    Spacer(Modifier.width(7.dp))
                }
                Text(
                    pairing.status,
                    color = if (pairing.failed) Danger else TextMuted,
                    fontSize = 11.sp,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = onCopy, modifier = Modifier.size(30.dp)) {
                    Icon(Icons.Rounded.ContentCopy, null, tint = Accent, modifier = Modifier.size(15.dp))
                }
            }
            if (!pairing.joined) {
                Spacer(Modifier.height(8.dp))
                TextButton(onClick = onCancel) {
                    Text("Cancel pairing", color = TextMuted, fontSize = 12.sp)
                }
            } else {
                Spacer(Modifier.height(8.dp))
                TextButton(onClick = onCancel) {
                    Text("Done", color = Accent, fontSize = 12.sp)
                }
            }
        }
    }
}
