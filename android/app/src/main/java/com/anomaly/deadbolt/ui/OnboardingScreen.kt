package com.anomaly.deadbolt.ui

import android.os.Build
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
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import uniffi.deadbolt_mobile.MobilePassphraseCheck

private enum class Mode { Create, Join }

@Composable
fun OnboardingScreen(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    val pairing by controller.pairing.collectAsStateWithLifecycle()
    val onboardingPairing = pairing?.takeIf { it.onboarding }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .imePadding()
            .padding(horizontal = 22.dp, vertical = 28.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        DeadboltMark(size = 62.dp)
        Spacer(Modifier.height(16.dp))
        Text("Deadbolt", color = TextPrimary, fontSize = 30.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(6.dp))
        Text(
            "Your vaults stay on your device. Nothing leaves it unencrypted.",
            color = TextMuted,
            fontSize = 13.sp,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(0.9f),
        )
        Spacer(Modifier.height(26.dp))

        if (onboardingPairing != null) {
            PairingCard(
                pairing = onboardingPairing,
                onCopy = { controller.copySecret(onboardingPairing.code) },
                onCancel = { controller.cancelPairing() },
                onRetry = { controller.cancelPairing() },
            )
            return@Column
        }

        var mode by rememberSaveable { mutableStateOf(Mode.Create) }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ModeTab(
                text = "Create new vault",
                selected = mode == Mode.Create,
                modifier = Modifier.weight(1f),
                onClick = { mode = Mode.Create },
            )
            ModeTab(
                text = "Join existing",
                selected = mode == Mode.Join,
                modifier = Modifier.weight(1f),
                onClick = { mode = Mode.Join },
            )
        }
        Spacer(Modifier.height(18.dp))

        when (mode) {
            Mode.Create -> CreateVaultForm(controller, state, activity)
            Mode.Join -> JoinVaultForm(controller, state)
        }
    }
}

@Composable
private fun ModeTab(text: String, selected: Boolean, modifier: Modifier, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        modifier = modifier.height(44.dp),
        shape = RoundedCornerShape(12.dp),
        color = if (selected) Accent.copy(alpha = 0.12f) else SurfaceRaised,
        border = BorderStroke(1.dp, if (selected) Accent.copy(alpha = 0.45f) else Outline),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                text,
                color = if (selected) Accent else TextMuted,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@Composable
private fun CreateVaultForm(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    var deviceName by rememberSaveable { mutableStateOf(Build.MODEL ?: "Android device") }
    var vaultName by rememberSaveable { mutableStateOf("Personal") }
    var passphrase by remember { mutableStateOf("") }
    var check by remember { mutableStateOf<MobilePassphraseCheck?>(null) }
    var checkedFor by remember { mutableStateOf("") }

    LaunchedEffect(passphrase) {
        if (passphrase.isBlank()) {
            check = null
            checkedFor = ""
            return@LaunchedEffect
        }
        delay(180)
        val result = withContext(Dispatchers.Default) { controller.checkPassphrase(passphrase) }
        checkedFor = passphrase
        check = result
    }

    var confirm by remember { mutableStateOf("") }
    val mismatch = confirm.isNotEmpty() && confirm != passphrase
    val ready = passphrase.length >= 8 &&
        checkedFor == passphrase &&
        check?.valid == true &&
        confirm == passphrase

    Panel {
        Label("This device")
        Spacer(Modifier.height(8.dp))
        DeadboltTextField(
            value = deviceName,
            onValueChange = { deviceName = it },
            label = "Device name",
            enabled = !state.busy,
        )
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = vaultName,
            onValueChange = { vaultName = it },
            label = "Vault name",
            enabled = !state.busy,
        )
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = passphrase,
            onValueChange = { passphrase = it },
            label = "Passphrase",
            isPassword = true,
            enabled = !state.busy,
            supporting = "At least 8 characters. Longer is stronger; there is no reset.",
        )
        StrengthMeter(check = check, shown = checkedFor.isNotEmpty())
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = confirm,
            onValueChange = { confirm = it },
            label = "Confirm passphrase",
            isPassword = true,
            isError = mismatch,
            enabled = !state.busy,
            supporting = if (mismatch) "Passphrases do not match." else null,
        )
        Spacer(Modifier.height(18.dp))
        PrimaryButton(
            text = "Create vault",
            enabled = ready && !state.busy,
            loading = state.busy,
            onClick = {
                controller.createVault(
                    vaultName = vaultName,
                    deviceName = deviceName,
                    passphrase = passphrase,
                )
            },
        )
        Spacer(Modifier.height(10.dp))
        Text(
            "Deadbolt will show a 24-word recovery kit once. Keep it offline — it is the only way back if every device is lost.",
            color = TextMuted,
            fontSize = 12.sp,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun JoinVaultForm(controller: VaultController, state: VaultUiState) {
    var deviceName by rememberSaveable { mutableStateOf(Build.MODEL ?: "Android device") }
    var passphrase by remember { mutableStateOf("") }
    var check by remember { mutableStateOf<MobilePassphraseCheck?>(null) }
    var checkedFor by remember { mutableStateOf("") }

    LaunchedEffect(passphrase) {
        if (passphrase.isBlank()) {
            check = null
            checkedFor = ""
            return@LaunchedEffect
        }
        delay(180)
        val result = withContext(Dispatchers.Default) { controller.checkPassphrase(passphrase) }
        checkedFor = passphrase
        check = result
    }

    var confirm by remember { mutableStateOf("") }
    val mismatch = confirm.isNotEmpty() && confirm != passphrase
    val ready = passphrase.length >= 8 &&
        checkedFor == passphrase &&
        check?.valid == true &&
        confirm == passphrase

    Panel {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Rounded.Link, null, tint = Accent, modifier = Modifier.size(17.dp))
            Spacer(Modifier.width(7.dp))
            Label("Join with a five-word code", color = TextPrimary)
        }
        Spacer(Modifier.height(4.dp))
        Text(
            "This device shows a code. On a device that already has the vault, run deadbolt approve with that code.",
            color = TextMuted,
            fontSize = 12.sp,
        )
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = deviceName,
            onValueChange = { deviceName = it },
            label = "Device name",
            enabled = !state.busy,
        )
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = passphrase,
            onValueChange = { passphrase = it },
            label = "Passphrase for this device",
            isPassword = true,
            enabled = !state.busy,
            supporting = "Protects this device's copy of the vault. It can differ from other devices.",
        )
        StrengthMeter(check = check, shown = checkedFor.isNotEmpty())
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = confirm,
            onValueChange = { confirm = it },
            label = "Confirm passphrase",
            isPassword = true,
            isError = mismatch,
            enabled = !state.busy,
            supporting = if (mismatch) "Passphrases do not match." else null,
        )
        Spacer(Modifier.height(18.dp))
        PrimaryButton(
            text = "Show 5-word join code",
            enabled = ready && !state.busy,
            loading = state.busy,
            onClick = { controller.startJoinOnboarding(deviceName, passphrase) },
        )
    }
}

@Composable
private fun StrengthMeter(check: MobilePassphraseCheck?, shown: Boolean) {
    if (!shown || check == null) return
    val score = check.score.toInt().coerceIn(0, 4)
    val color = when {
        !check.valid || score <= 1 -> Danger
        score == 2 -> Warn
        score == 3 -> AccentDeep
        else -> Accent
    }
    Spacer(Modifier.height(8.dp))
    LinearProgressIndicator(
        progress = { (score + 1) / 5f },
        modifier = Modifier.fillMaxWidth().height(4.dp),
        color = color,
        trackColor = SurfaceRaised,
        drawStopIndicator = {},
    )
    Spacer(Modifier.height(4.dp))
    Text(
        check.summary.ifBlank { if (check.valid) "Good passphrase" else "Too weak" },
        color = if (check.valid) TextMuted else Danger,
        fontSize = 12.sp,
    )
}

@Composable
private fun PairingCard(
    pairing: PairingUi,
    onCopy: () -> Unit,
    onCancel: () -> Unit,
    onRetry: () -> Unit,
) {
    val words = pairing.code.split("-").filter { it.isNotBlank() }
    Panel(borderColor = Accent.copy(alpha = 0.35f)) {
        Label("Five-word iroh code", color = Accent)
        Spacer(Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            words.forEach { word ->
                Surface(
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp),
                    color = SurfaceRaised,
                    border = BorderStroke(1.dp, Accent.copy(alpha = 0.3f)),
                ) {
                    Text(
                        word,
                        modifier = Modifier.padding(vertical = 10.dp),
                        color = TextPrimary,
                        fontFamily = MonoFamily,
                        fontSize = 13.sp,
                        textAlign = TextAlign.Center,
                        maxLines = 1,
                    )
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        Text(
            "On the device that already has this vault:",
            color = TextMuted,
            fontSize = 12.sp,
        )
        Spacer(Modifier.height(6.dp))
        Surface(
            shape = RoundedCornerShape(10.dp),
            color = Color(0xFF0D1216),
            border = BorderStroke(1.dp, Outline),
        ) {
            Text(
                "deadbolt approve " + pairing.code,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp).fillMaxWidth(),
                color = Accent,
                fontFamily = MonoFamily,
                fontSize = 12.sp,
            )
        }
        Spacer(Modifier.height(14.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (pairing.joined) {
                Icon(Icons.Rounded.Shield, null, tint = AccentDeep, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(7.dp))
            } else {
                CircularProgressIndicator(
                    modifier = Modifier.size(14.dp),
                    strokeWidth = 2.dp,
                    color = if (pairing.failed) Danger else Accent,
                )
                Spacer(Modifier.width(8.dp))
            }
            Text(
                pairing.status,
                color = if (pairing.failed) Danger else TextMuted,
                fontSize = 12.sp,
            )
        }
        Spacer(Modifier.height(16.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            SecondaryButton(text = "Copy code", icon = Icons.Rounded.ContentCopy, onClick = onCopy)
            Spacer(Modifier.weight(1f))
            if (pairing.failed) {
                SecondaryButton(text = "Try again", onClick = onRetry)
            } else if (!pairing.joined) {
                DangerButton(text = "Cancel", onClick = onCancel)
            }
        }
        Spacer(Modifier.height(8.dp))
        Text(
            "The code expires in a few minutes. Keep this screen open while the other device approves.",
            color = TextMuted,
            fontSize = 11.sp,
        )
    }
}
