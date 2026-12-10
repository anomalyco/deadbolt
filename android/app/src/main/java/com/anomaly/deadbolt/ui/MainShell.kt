package com.anomaly.deadbolt.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.PendingActions
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.Obsidian
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary

private enum class Tab(val label: String) {
    Items("Items"), Devices("Devices"), Approvals("Approvals"), Settings("Settings")
}

private enum class VaultSheet { Create, Join }

/** Items, Devices, Approvals and Settings, under the vault switcher. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainShell(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var sheet by remember { mutableStateOf<VaultSheet?>(null) }
    val approvals = state.approvals.size

    Scaffold(
        containerColor = Obsidian,
        topBar = {
            TopAppBar(
                title = { VaultSwitcher(state, controller, onSheet = { sheet = it }) },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = Obsidian,
                    titleContentColor = TextPrimary,
                ),
            )
        },
        bottomBar = {
            NavigationBar(containerColor = SurfaceDark, tonalElevation = 0.dp) {
                Tab.entries.forEach { entry ->
                    NavigationBarItem(
                        selected = tab == entry.ordinal,
                        onClick = { tab = entry.ordinal },
                        icon = {
                            val icon = when (entry) {
                                Tab.Items -> Icons.Rounded.Key
                                Tab.Devices -> Icons.Rounded.Devices
                                Tab.Approvals -> Icons.Rounded.PendingActions
                                Tab.Settings -> Icons.Rounded.Settings
                            }
                            if (entry == Tab.Approvals && approvals > 0) {
                                BadgedBox(badge = { Badge { Text(approvals.toString()) } }) {
                                    Icon(icon, contentDescription = entry.label)
                                }
                            } else {
                                Icon(icon, contentDescription = entry.label)
                            }
                        },
                        label = { Text(entry.label, fontSize = 11.sp) },
                        colors = NavigationBarItemDefaults.colors(
                            selectedIconColor = Accent,
                            selectedTextColor = Accent,
                            indicatorColor = Accent.copy(alpha = 0.12f),
                            unselectedIconColor = TextMuted,
                            unselectedTextColor = TextMuted,
                        ),
                    )
                }
            }
        },
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            when {
                Tab.entries[tab] == Tab.Settings -> SettingsScreen(controller, state, activity)
                state.vaults.isEmpty() -> NoVaults(onSheet = { sheet = it })
                Tab.entries[tab] == Tab.Items -> VaultScreen(controller, state, activity)
                Tab.entries[tab] == Tab.Devices -> DevicesScreen(controller, state)
                else -> ApprovalsScreen(controller, state, activity)
            }
        }
    }

    when (sheet) {
        VaultSheet.Create -> NewVaultDialog(
            onCreate = {
                controller.createAdditionalVault(it)
                sheet = null
            },
            onDismiss = { sheet = null },
        )
        VaultSheet.Join -> {
            // Closes once joined; why a join failed shows in it, the code kept.
            var problem by remember { mutableStateOf<String?>(null) }
            JoinVaultDialog(
                busy = state.busy,
                error = problem,
                onJoin = {
                    problem = null
                    controller.joinVault(it) { failed ->
                        if (failed == null) sheet = null else problem = failed
                    }
                },
                onDismiss = { sheet = null },
            )
        }
        null -> {}
    }
}

/** The current vault, and a menu of the vaults, New vault… and Join a vault…. */
@Composable
private fun VaultSwitcher(state: VaultUiState, controller: VaultController, onSheet: (VaultSheet) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        TextButton(onClick = { open = true }) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    state.selectedVault?.name ?: "Deadbolt",
                    color = TextPrimary,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.width(4.dp))
                Icon(Icons.Rounded.ExpandMore, null, tint = TextMuted, modifier = Modifier.size(18.dp))
            }
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            state.vaults.forEach { vault ->
                val current = vault.id == state.selectedVault?.id
                DropdownMenuItem(
                    text = { Text(vault.name, color = TextPrimary) },
                    trailingIcon = {
                        if (current) Icon(Icons.Rounded.Check, null, tint = TextMuted, modifier = Modifier.size(16.dp))
                    },
                    onClick = {
                        controller.selectVault(vault.id)
                        open = false
                    },
                )
            }
            HorizontalDivider()
            DropdownMenuItem(
                text = { Text("New vault…", color = TextPrimary) },
                onClick = {
                    open = false
                    onSheet(VaultSheet.Create)
                },
            )
            DropdownMenuItem(
                text = { Text("Join a vault…", color = TextPrimary) },
                onClick = {
                    open = false
                    onSheet(VaultSheet.Join)
                },
            )
        }
    }
}

/** No vault on this device (the last one left or deleted): create one or join one. */
@Composable
private fun NoVaults(onSheet: (VaultSheet) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        SecondaryButton(
            text = "Create vault",
            modifier = Modifier.fillMaxWidth(),
            onClick = { onSheet(VaultSheet.Create) },
        )
        SecondaryButton(
            text = "Join vault",
            modifier = Modifier.fillMaxWidth(),
            onClick = { onSheet(VaultSheet.Join) },
        )
    }
}

@Composable
private fun NewVaultDialog(onCreate: (String) -> Unit, onDismiss: () -> Unit) {
    var name by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SurfaceDark,
        title = { Text("New vault", color = TextPrimary) },
        text = { DeadboltTextField(value = name, onValueChange = { name = it }, label = "Name") },
        confirmButton = {
            TextButton(onClick = { onCreate(name) }, enabled = name.isNotBlank()) {
                Text("Create", color = TextPrimary)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel", color = TextMuted) }
        },
    )
}
