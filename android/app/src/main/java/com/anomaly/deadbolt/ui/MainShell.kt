package com.anomaly.deadbolt.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PendingActions
import androidx.compose.material.icons.rounded.WifiTethering
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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

private enum class Tab(val label: String) { Vault("Vault"), Approvals("Approvals"), Network("Network") }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainShell(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    val approvals = state.approvals.size

    Scaffold(
        containerColor = Obsidian,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            state.selectedVault?.name ?: "Deadbolt",
                            color = TextPrimary,
                            fontSize = 18.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            state.deviceName.ifBlank { "This device" },
                            color = TextMuted,
                            fontSize = 11.sp,
                        )
                    }
                },
                actions = {
                    IconButton(onClick = { controller.lock() }) {
                        Icon(Icons.Rounded.Lock, contentDescription = "Lock vault", tint = TextMuted)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = Obsidian,
                    titleContentColor = TextPrimary,
                ),
            )
        },
        bottomBar = {
            NavigationBar(containerColor = SurfaceDark, tonalElevation = 0.dp) {
                Tab.entries.forEach { entry ->
                    val selected = tab == entry.ordinal
                    NavigationBarItem(
                        selected = selected,
                        onClick = { tab = entry.ordinal },
                        icon = {
                            if (entry == Tab.Approvals && approvals > 0) {
                                BadgedBox(badge = {
                                    Badge(containerColor = com.anomaly.deadbolt.ui.theme.Danger) {
                                        Text(approvals.toString(), color = TextPrimary)
                                    }
                                }) {
                                    Icon(Icons.Rounded.PendingActions, contentDescription = entry.label)
                                }
                            } else {
                                Icon(
                                    when (entry) {
                                        Tab.Vault -> Icons.Rounded.Key
                                        Tab.Approvals -> Icons.Rounded.PendingActions
                                        Tab.Network -> Icons.Rounded.WifiTethering
                                    },
                                    contentDescription = entry.label,
                                )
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
            when (Tab.entries[tab]) {
                Tab.Vault -> VaultScreen(controller, state, activity)
                Tab.Approvals -> ApprovalsScreen(controller, state, activity)
                Tab.Network -> NetworkScreen(controller, state, activity)
            }
        }
    }
}
