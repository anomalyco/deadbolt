package com.anomaly.deadbolt.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.autofill.AutofillManager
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Link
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.LifecycleResumeEffect
import com.anomaly.deadbolt.core.MobileVaultInfo
import com.anomaly.deadbolt.crypto.BiometricKeyStore
import com.anomaly.deadbolt.state.OnboardingSteps
import com.anomaly.deadbolt.state.PairingCode
import com.anomaly.deadbolt.state.PairingUi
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
 * name, Delete), then Data (Import, AutoFill), then this device's settings.
 */
@Composable
fun SettingsScreen(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    var importing by remember { mutableStateOf(false) }
    var joining by remember { mutableStateOf(false) }
    var legacy by remember { mutableStateOf(false) }
    var deleting by remember { mutableStateOf<MobileVaultInfo?>(null) }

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
                    SecondaryButton(
                        text = "Delete vault…",
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { deleting = vault },
                    )
                }
            }
        }

        item(key = "devices") {
            Panel {
                Label("Devices")
                Spacer(Modifier.height(10.dp))
                state.selectedVault?.let { vault ->
                    val others = (vault.members - 1).coerceAtLeast(0)
                    KeyValueRow(
                        "Sync",
                        when {
                            state.syncing -> "Syncing…"
                            others == 0 -> "Only on this device"
                            else -> state.syncStatus ?: ("$others other " + if (others == 1) "device" else "devices")
                        },
                    )
                    Spacer(Modifier.height(8.dp))
                    SecondaryButton(
                        text = "Sync now",
                        icon = Icons.Rounded.Sync,
                        enabled = !state.syncing && others > 0,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { controller.syncNow() },
                    )
                    Spacer(Modifier.height(8.dp))
                    SecondaryButton(
                        text = "Add a device…",
                        icon = Icons.Rounded.Devices,
                        enabled = !state.busy && state.pairing == null,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { controller.startPairing() },
                    )
                    Spacer(Modifier.height(8.dp))
                }
                SecondaryButton(
                    text = "Join a vault…",
                    icon = Icons.Rounded.Link,
                    enabled = !state.busy,
                    modifier = Modifier.fillMaxWidth(),
                    onClick = { joining = true },
                )
            }
        }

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
                if (state.legacyStore) {
                    Spacer(Modifier.height(8.dp))
                    SecondaryButton(
                        text = "Bring over old Deadbolt vault…",
                        icon = Icons.Rounded.History,
                        enabled = !state.busy,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = { legacy = true },
                    )
                }
                Spacer(Modifier.height(12.dp))
                AutofillRow(state, activity)
            }
        }

        item(key = "device") {
            Panel {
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

    deleting?.let { vault ->
        DeleteVaultDialog(vault, busy = state.busy, onDelete = {
            controller.deleteSelectedVault()
            deleting = null
        }, onDismiss = { deleting = null })
    }
    state.pairing?.let { PairingDialog(it, onCopy = { code -> controller.copySecret(code, "Pairing code") }, onCancel = { controller.cancelPairing() }) }
    if (joining) JoinVaultDialog(busy = state.busy, onJoin = { code, name ->
        controller.joinVault(code, name)
        joining = false
    }, onDismiss = { joining = false })
    if (legacy) LegacyImportDialog(busy = state.busy, onImport = { passphrase ->
        controller.importLegacy(passphrase) { legacy = false }
    }, onDismiss = { legacy = false })
    if (importing) ImportScreen(state = state, controller = controller, onDismiss = { importing = false })
}

/** AutoFill: whether biometrics can open the vaults for it, and Android's service picker. */
@Composable
private fun AutofillRow(state: VaultUiState, activity: FragmentActivity) {
    var selected by remember { mutableStateOf(false) }
    LifecycleResumeEffect(Unit) {
        selected = runCatching {
            activity.getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true
        }.getOrDefault(false)
        onPauseOrDispose { }
    }
    val count = state.vaults.size
    val status = when {
        !state.autofillReady -> "Turn on biometric unlock to use AutoFill"
        else -> "Ready for $count " + if (count == 1) "vault" else "vaults"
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


/** Delete {name}? with its name typed: the vault and its items leave this device for good. */
@Composable
private fun DeleteVaultDialog(vault: MobileVaultInfo, busy: Boolean, onDelete: () -> Unit, onDismiss: () -> Unit) {
    var typed by remember(vault.id) { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SurfaceDark,
        title = { Text("Delete " + vault.name + "?", color = TextPrimary) },
        text = {
            Column {
                Text("Its items are gone from this device. There's no undo.", color = TextMuted, fontSize = 13.sp)
                Spacer(Modifier.height(12.dp))
                DeadboltTextField(
                    value = typed,
                    onValueChange = { typed = it },
                    label = "Type the vault's name",
                    placeholder = vault.name,
                    enabled = !busy,
                )
            }
        },
        confirmButton = {
            TextButton(onClick = onDelete, enabled = typed.trim() == vault.name && !busy) {
                Text("Delete", color = Danger, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) { Text("Cancel", color = TextMuted) }
        },
    )
}

/** The pairing code the other device pastes; this one waits for it until Cancel. */
@Composable
private fun PairingDialog(pairing: PairingUi, onCopy: (String) -> Unit, onCancel: () -> Unit) {
    AlertDialog(
        onDismissRequest = {},
        containerColor = SurfaceDark,
        title = { Text("Add a device to " + pairing.vaultName, color = TextPrimary) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    "On the other device choose Join a vault and paste this code. It works once.",
                    color = TextMuted,
                    fontSize = 13.sp,
                )
                val code = pairing.code
                if (code == null) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        CircularProgressIndicator(Modifier.height(18.dp), color = TextMuted, strokeWidth = 2.dp)
                        Text("Creating a code…", color = TextMuted, fontSize = 13.sp)
                    }
                } else {
                    Text(
                        code,
                        color = TextPrimary,
                        fontSize = 20.sp,
                        fontWeight = FontWeight.SemiBold,
                        fontFamily = FontFamily.Monospace,
                    )
                    TextButton(onClick = { onCopy(code) }) { Text("Copy code", color = TextPrimary) }
                    Text("Waiting for your other device…", color = TextMuted, fontSize = 12.sp)
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onCancel) { Text("Cancel", color = TextMuted) } },
    )
}

/** The old Deadbolt app's passphrase, to bring its vaults over to this device. */
@Composable
private fun LegacyImportDialog(busy: Boolean, onImport: (String) -> Unit, onDismiss: () -> Unit) {
    var passphrase by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SurfaceDark,
        title = { Text("Bring over old vault", color = TextPrimary) },
        text = {
            Column {
                Text(OnboardingSteps.LEGACY_PROMPT, color = TextMuted, fontSize = 13.sp)
                Spacer(Modifier.height(12.dp))
                DeadboltTextField(
                    value = passphrase,
                    onValueChange = { passphrase = it },
                    label = "Old passphrase",
                    isPassword = true,
                    enabled = !busy,
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onImport(passphrase) }, enabled = passphrase.isNotEmpty() && !busy) {
                Text("Import", color = TextPrimary, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !busy) { Text("Cancel", color = TextMuted) } },
    )
}

/** Another device's pairing code, and what to call the vault here. */
@Composable
private fun JoinVaultDialog(busy: Boolean, onJoin: (String, String) -> Unit, onDismiss: () -> Unit) {
    var code by remember { mutableStateOf("") }
    var name by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SurfaceDark,
        title = { Text("Join a vault", color = TextPrimary) },
        text = {
            Column {
                Text("On the other device choose Add a device, then paste its pairing code here.", color = TextMuted, fontSize = 13.sp)
                Spacer(Modifier.height(12.dp))
                DeadboltTextField(
                    value = code,
                    onValueChange = { code = it },
                    label = "Pairing code",
                    enabled = !busy,
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, capitalization = KeyboardCapitalization.None),
                )
                Spacer(Modifier.height(10.dp))
                DeadboltTextField(value = name, onValueChange = { name = it }, label = "Name on this device", placeholder = "Shared", enabled = !busy)
            }
        },
        confirmButton = {
            TextButton(onClick = { onJoin(PairingCode.normalize(code), name.trim()) }, enabled = PairingCode.isValid(code) && !busy) {
                Text("Join", color = TextPrimary, fontWeight = FontWeight.SemiBold)
            }
        },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !busy) { Text("Cancel", color = TextMuted) } },
    )
}
