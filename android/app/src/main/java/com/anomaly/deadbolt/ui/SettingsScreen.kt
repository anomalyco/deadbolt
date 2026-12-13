package com.anomaly.deadbolt.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.text.format.DateUtils
import android.view.autofill.AutofillManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.state.LeaveUi
import com.anomaly.deadbolt.state.PeerSyncUi
import com.anomaly.deadbolt.state.Phase
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.state.peersSummary
import com.anomaly.deadbolt.ui.theme.AccentDeep
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.ui.theme.Warn

private val Synced = Color(0xFF30D158)

/**
 * Settings follows the vault switcher: the selected vault's group first (its
 * name, Leave or Delete), then Sync, Data (Import, AutoFill), then this
 * device's settings.
 */
@Composable
fun SettingsScreen(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    val leave by controller.leave.collectAsStateWithLifecycle()
    var importing by remember { mutableStateOf(false) }
    // Stay reachable's notification: asked for when it's turned on, and it starts either way.
    val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        controller.setStayReachable(true)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        state.selectedVault?.let { vault ->
            item(key = "vault-" + vault.id) {
                var name by remember(vault.id, vault.name) { mutableStateOf(vault.name) }
                Panel {
                    Label(vault.name, color = TextPrimary)
                    Spacer(Modifier.height(10.dp))
                    DeadboltTextField(
                        value = name,
                        onValueChange = { name = it },
                        label = "Name",
                        enabled = !state.busy,
                        keyboardOptions = KeyboardOptions(
                            autoCorrectEnabled = false,
                            capitalization = KeyboardCapitalization.None,
                            imeAction = ImeAction.Done,
                        ),
                        keyboardActions = KeyboardActions(onDone = { controller.renameVault(name) }),
                    )
                    Spacer(Modifier.height(10.dp))
                    val alone = vault.isMember && vault.members <= 1u
                    SecondaryButton(
                        text = if (alone) "Delete vault…" else "Leave vault…",
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { controller.askLeave() },
                    )
                }
            }
        }

        item(key = "sync") { SyncPanel(state, controller) }

        item(key = "data") {
            Panel {
                Label("Data")
                Spacer(Modifier.height(10.dp))
                SecondaryButton(
                    text = "Import passwords…",
                    icon = Icons.Rounded.FileUpload,
                    enabled = state.selectedVault != null,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { importing = true },
                )
                Spacer(Modifier.height(12.dp))
                AutofillRow(state, activity)
            }
        }

        item(key = "device") {
            Panel {
                SwitchRow(
                    label = "Stay reachable",
                    checked = state.stayReachable,
                    enabled = state.phase == Phase.Unlocked,
                    onChange = { on ->
                        if (on && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                            ContextCompat.checkSelfPermission(activity, Manifest.permission.POST_NOTIFICATIONS) !=
                            PackageManager.PERMISSION_GRANTED
                        ) {
                            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                        } else {
                            controller.setStayReachable(on)
                        }
                    },
                )
                SwitchRow(
                    label = "Biometric unlock",
                    checked = state.biometricEnrolled,
                    enabled = !state.busy && (state.biometricEnrolled ||
                        state.biometricAvailability == BiometricKeyStore.Availability.Ready),
                    onChange = { on ->
                        if (on) controller.enrollBiometric(activity) else controller.disableBiometric()
                    },
                )
                Spacer(Modifier.height(8.dp))
                SecondaryButton(
                    text = "Lock now",
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { controller.lock() },
                )
            }
        }

        item(key = "this-device") {
            Panel {
                KeyValueRow("This device", state.deviceName.ifBlank { "—" })
            }
        }
    }

    leave?.let { LeaveDialog(it, controller) }
    if (importing) ImportScreen(state = state, controller = controller, onDismiss = { importing = false })
}

/** Sync: the last run's outcome, its problems, and each device it tried. */
@Composable
private fun SyncPanel(state: VaultUiState, controller: VaultController) {
    val sync = state.syncStatus
    val now = rememberWallClockUnix()
    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Label("Sync", modifier = Modifier.weight(1f))
            if (state.syncing) {
                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = TextMuted)
            } else {
                SecondaryButton(text = "Sync now", icon = Icons.Rounded.Sync, onClick = { controller.syncPeers(quiet = false) })
            }
        }
        Spacer(Modifier.height(8.dp))
        Text(
            if (sync.lastSyncUnix == null) "Not synced yet" else sync.summary,
            color = if (sync.lastSyncUnix != null && sync.hasProblems) Warn else TextPrimary,
            fontSize = 15.sp,
            fontWeight = FontWeight.Medium,
        )
        syncedAgo(sync.lastSyncUnix, now)?.let { Text(it, color = TextMuted, fontSize = 12.sp) }
        val network = state.network
        val peers = peersSummary(network?.running == true, network?.connectedPeers?.toInt() ?: 0, network?.knownPeers?.toInt() ?: 0)
        Text(peers, color = TextMuted, fontSize = 12.sp)
        sync.peerError?.takeIf { it.isNotBlank() }?.let { Text(it, color = Danger, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp)) }
        state.approvalsError?.takeIf { it.isNotBlank() }?.let { Text(it, color = Warn, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp)) }
        if (sync.peers.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            DividerLine()
            sync.peers.forEach { PeerRow(it) }
        }
    }
}

@Composable
private fun PeerRow(peer: PeerSyncUi) {
    Column(modifier = Modifier.fillMaxWidth().padding(top = 10.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                peer.deviceName?.takeIf { it.isNotBlank() } ?: peer.deviceId.take(8),
                color = TextPrimary,
                fontSize = 14.sp,
                modifier = Modifier.weight(1f),
            )
            Text(
                if (peer.error == null) "Synced" else "Not reachable",
                color = if (peer.error == null) Synced else Warn,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
            )
        }
        peer.error?.let { Text(it, color = Warn, fontSize = 11.sp) }
    }
}

private fun syncedAgo(lastUnix: Long?, nowUnix: Long): String? = when {
    lastUnix == null -> null
    nowUnix - lastUnix < 60 -> "Last synced just now"
    else -> "Last synced " +
        DateUtils.getRelativeTimeSpanString(lastUnix * 1000L, nowUnix * 1000L, DateUtils.MINUTE_IN_MILLIS)
}

/** AutoFill: whether the zero-KDF bundles are ready, and Android's service picker. */
@Composable
private fun AutofillRow(state: VaultUiState, activity: FragmentActivity) {
    var selected by remember { mutableStateOf(false) }
    LifecycleResumeEffect(Unit) {
        selected = runCatching {
            activity.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true
        }.getOrDefault(false)
        onPauseOrDispose { }
    }
    val count = state.autofillVaultCount
    val status = when {
        state.biometricAvailability != BiometricKeyStore.Availability.Ready -> "Enable biometrics to use AutoFill"
        state.autofillAvailable && count > 0 -> "Ready for $count " + if (count == 1) "vault" else "vaults"
        else -> "Not enabled"
    }
    KeyValueRow("AutoFill", status)
    // Android answers at once, with no screen, once Deadbolt is the AutoFill service.
    if (selected) return
    Spacer(Modifier.height(8.dp))
    SecondaryButton(text = "Use Deadbolt for AutoFill", modifier = Modifier.fillMaxWidth(), onClick = {
        val uri = Uri.parse("package:" + activity.packageName)
        runCatching { activity.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, uri)) }
    })
}
@Composable
private fun SwitchRow(label: String, checked: Boolean, enabled: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, color = TextPrimary, fontSize = 15.sp, modifier = Modifier.weight(1f))
        Switch(
            checked = checked,
            onCheckedChange = onChange,
            enabled = enabled,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color(0xFF0A0A0A),
                checkedTrackColor = AccentDeep,
                uncheckedThumbColor = TextMuted,
                uncheckedTrackColor = SurfaceRaised,
                uncheckedBorderColor = Outline,
            ),
        )
    }
}

/** Leave {name}? / Delete {name}? with its name typed; Delete here anyway when nobody took the removal. */
@Composable
private fun LeaveDialog(ask: LeaveUi, controller: VaultController) {
    var typed by remember(ask.vault.id) { mutableStateOf("") }
    val name = ask.vault.name
    val ready = !ask.deleting || typed.trim() == name
    val body = when {
        ask.deleting -> "Its items are gone, unless synced to a store."
        ask.unreachable -> "No other device is reachable."
        else -> "Its items stay on your other devices."
    }
    val action = when {
        ask.deleting -> if (ask.busy) "Deleting…" else "Delete"
        ask.unreachable -> if (ask.busy) "Deleting…" else "Delete here anyway"
        else -> if (ask.busy) "Leaving…" else "Leave"
    }
    AlertDialog(
        onDismissRequest = { controller.closeLeave() },
        containerColor = SurfaceDark,
        title = { Text((if (ask.deleting) "Delete " else "Leave ") + name + "?", color = TextPrimary) },
        text = {
            Column {
                Text(body, color = TextMuted, fontSize = 13.sp)
                if (ask.deleting) {
                    Spacer(Modifier.height(12.dp))
                    DeadboltTextField(
                        value = typed,
                        onValueChange = { typed = it },
                        label = "Type the vault's name",
                        placeholder = name,
                        enabled = !ask.busy,
                    )
                }
                ask.problem?.let {
                    Spacer(Modifier.height(8.dp))
                    Text(it, color = Danger, fontSize = 12.sp)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { controller.confirmLeave() }, enabled = ready && !ask.busy) {
                Text(action, color = Danger, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = { controller.closeLeave() }, enabled = !ask.busy) {
                Text("Cancel", color = TextMuted)
            }
        },
    )
}
