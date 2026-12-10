package com.anomaly.deadbolt.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Computer
import androidx.compose.material.icons.rounded.Laptop
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.anomaly.deadbolt.state.DeviceSeen
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import kotlinx.coroutines.delay
import uniffi.deadbolt_mobile.MobileDeviceInfo

/**
 * Devices: the selected vault's devices, this one first, each online or how
 * long since it was seen. Add device shows a code for a new device; any
 * other device can be removed. Nobody removes themselves here: that's Leave
 * vault, in Settings.
 */
@Composable
fun DevicesScreen(controller: VaultController, state: VaultUiState) {
    val pairing by controller.pairing.collectAsStateWithLifecycle()
    var removing by remember { mutableStateOf<MobileDeviceInfo?>(null) }
    var now by remember { mutableStateOf(System.currentTimeMillis() / 1000) }
    LaunchedEffect(state.selectedVault?.id) {
        controller.refreshDevices()
        while (true) {
            delay(30_000)
            now = System.currentTimeMillis() / 1000
            controller.refreshDevices()
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        val member = state.selectedVault?.isMember == true
        items(state.devices, key = { it.id }) { device ->
            DeviceRow(device, now.toULong(), canRemove = member, onRemove = { removing = device })
        }
        item {
            Spacer(Modifier.size(4.dp))
            SecondaryButton(
                text = "Add device",
                icon = Icons.Rounded.Add,
                enabled = member,
                modifier = Modifier.fillMaxWidth(),
                onClick = { controller.startPairing() },
            )
        }
    }

    pairing?.let {
        AddDeviceDialog(
            pairing = it,
            onExpired = { controller.pairingExpired() },
            onNewCode = { controller.startPairing() },
            onRemove = { controller.removeJoined() },
            onDismiss = { controller.cancelPairing() },
        )
    }

    removing?.let { device ->
        AlertDialog(
            onDismissRequest = { removing = null },
            containerColor = SurfaceDark,
            title = { Text("Remove " + deviceName(device) + "?", color = TextPrimary) },
            text = { Text("Change passwords it could see.", color = TextMuted, fontSize = 13.sp) },
            confirmButton = {
                TextButton(onClick = {
                    controller.removeDevice(device)
                    removing = null
                }) { Text("Remove", color = Danger, fontWeight = FontWeight.SemiBold) }
            },
            dismissButton = {
                TextButton(onClick = { removing = null }) { Text("Cancel", color = TextMuted) }
            },
        )
    }
}

fun deviceName(device: MobileDeviceInfo): String = device.name ?: device.id.take(8)

private fun deviceIcon(device: MobileDeviceInfo): ImageVector {
    val name = (device.name ?: "").lowercase()
    return when {
        device.isThisDevice || listOf("phone", "pixel", "galaxy", "android").any { name.contains(it) } ->
            Icons.Rounded.PhoneAndroid
        listOf("mini", "studio", "desktop", "imac").any { name.contains(it) } -> Icons.Rounded.Computer
        else -> Icons.Rounded.Laptop
    }
}

@Composable
private fun DeviceRow(device: MobileDeviceInfo, now: ULong, canRemove: Boolean, onRemove: () -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = SurfaceDark,
        border = BorderStroke(1.dp, Hairline),
    ) {
        Row(
            modifier = Modifier.padding(start = 14.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box {
                Icon(deviceIcon(device), null, tint = TextMuted, modifier = Modifier.size(20.dp))
                if (DeviceSeen.online(device.isThisDevice, device.lastSeen, now)) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.BottomEnd)
                            .offset(x = 2.dp, y = 2.dp)
                            .size(7.dp)
                            .background(Color(0xFF30D158), CircleShape),
                    )
                }
            }
            Spacer(Modifier.width(12.dp))
            Text(
                deviceName(device),
                color = TextPrimary,
                fontSize = 15.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f, fill = false),
            )
            if (device.isThisDevice) {
                Spacer(Modifier.width(8.dp))
                Text("This device", color = TextMuted, fontSize = 12.sp)
            }
            Spacer(Modifier.weight(1f))
            DeviceSeen.label(device.isThisDevice, device.lastSeen, now)?.let {
                Text(it, color = TextMuted, fontSize = 12.sp)
            }
            if (!device.isThisDevice && canRemove) {
                TextButton(onClick = onRemove) { Text("Remove…", color = TextMuted, fontSize = 12.sp) }
            } else {
                Spacer(Modifier.size(48.dp))
            }
        }
    }
}
