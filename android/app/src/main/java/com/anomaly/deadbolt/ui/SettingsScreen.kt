package com.anomaly.deadbolt.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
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
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.state.LeaveUi
import com.anomaly.deadbolt.state.Phase
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.AccentDeep
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary

/**
 * Settings follows the vault switcher: the selected vault's group first (its
 * name, Leave or Delete), then this device's settings.
 */
@Composable
fun SettingsScreen(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    val leave by controller.leave.collectAsStateWithLifecycle()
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

        item {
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

        item {
            Panel {
                KeyValueRow("This device", state.deviceName.ifBlank { "—" })
            }
        }
    }

    leave?.let { LeaveDialog(it, controller) }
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
