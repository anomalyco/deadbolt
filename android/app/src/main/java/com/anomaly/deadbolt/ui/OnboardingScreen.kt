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
import androidx.compose.material.icons.rounded.QrCodeScanner
import com.anomaly.deadbolt.state.JoinCode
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

private const val DEVICE_SET = "Device passphrase is already set."

@Composable
fun OnboardingScreen(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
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
        Spacer(Modifier.height(26.dp))

        var mode by rememberSaveable { mutableStateOf(Mode.Create) }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            ModeTab(
                text = "Create vault",
                selected = mode == Mode.Create,
                modifier = Modifier.weight(1f),
                onClick = { mode = Mode.Create },
            )
            ModeTab(
                text = "Join existing vault",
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
        color = if (selected) SurfaceDark else SurfaceRaised,
        border = BorderStroke(1.dp, if (selected) TextMuted else Outline),
    ) {
        Box(contentAlignment = Alignment.Center) {
            Text(
                text,
                color = if (selected) TextPrimary else TextMuted,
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
    // An earlier attempt already set this device up: its name and passphrase stay as they were.
    val deviceSet = state.deviceInitialized
    val mismatch = !deviceSet && confirm.isNotEmpty() && confirm != passphrase
    val ready = deviceSet || (
        passphrase.length >= 8 &&
            checkedFor == passphrase &&
            check?.valid == true &&
            confirm == passphrase
        )

    Panel {
        DeadboltTextField(
            value = deviceName,
            onValueChange = { deviceName = it },
            label = "Device name",
            enabled = !state.busy && !deviceSet,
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
            enabled = !state.busy && !deviceSet,
            supporting = if (deviceSet) DEVICE_SET else null,
        )
        StrengthMeter(check = check, shown = !deviceSet && checkedFor.isNotEmpty())
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = confirm,
            onValueChange = { confirm = it },
            label = "Confirm passphrase",
            isPassword = true,
            isError = mismatch,
            enabled = !state.busy && !deviceSet,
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
    var code by remember { mutableStateOf("") }
    var scanProblem by remember { mutableStateOf<String?>(null) }
    val activity = androidx.compose.ui.platform.LocalContext.current as? android.app.Activity
    val scanAvailable = rememberScanAvailable()
    val deviceSet = state.deviceInitialized
    val mismatch = !deviceSet && confirm.isNotEmpty() && confirm != passphrase
    val ready = (
        deviceSet || (
            passphrase.length >= 8 &&
                checkedFor == passphrase &&
                check?.valid == true &&
                confirm == passphrase
            )
        ) &&
        JoinCode.parse(code) != null

    Panel {
        DeadboltTextField(
            value = deviceName,
            onValueChange = { deviceName = it },
            label = "Device name",
            enabled = !state.busy && !deviceSet,
        )
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = passphrase,
            onValueChange = { passphrase = it },
            label = "Passphrase",
            isPassword = true,
            enabled = !state.busy && !deviceSet,
            supporting = if (deviceSet) DEVICE_SET else null,
        )
        StrengthMeter(check = check, shown = !deviceSet && checkedFor.isNotEmpty())
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = confirm,
            onValueChange = { confirm = it },
            label = "Confirm passphrase",
            isPassword = true,
            isError = mismatch,
            enabled = !state.busy && !deviceSet,
            supporting = if (mismatch) "Passphrases do not match." else null,
        )
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = code,
            onValueChange = { code = it },
            label = "Code",
            enabled = !state.busy,
            supporting = scanProblem,
            keyboardOptions = androidx.compose.foundation.text.KeyboardOptions(
                autoCorrectEnabled = false,
                capitalization = androidx.compose.ui.text.input.KeyboardCapitalization.None,
            ),
        )
        if (activity != null && scanAvailable) {
            Spacer(Modifier.height(10.dp))
            SecondaryButton(
                text = "Scan",
                icon = Icons.Rounded.QrCodeScanner,
                enabled = !state.busy,
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    scanJoinCode(activity, onScan = { scanned ->
                        val parsed = JoinCode.parse(scanned)
                        scanProblem = if (parsed == null) "That isn't a Deadbolt code." else null
                        code = when (parsed) {
                            is JoinCode.Words -> JoinCode.spaced(parsed.code)
                            is JoinCode.Invite -> parsed.payload
                            null -> code
                        }
                    }, onError = { scanProblem = it })
                },
            )
        }
        Spacer(Modifier.height(18.dp))
        PrimaryButton(
            text = "Join",
            enabled = ready && !state.busy,
            loading = state.busy,
            onClick = { controller.startJoinOnboarding(deviceName, passphrase, code) },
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

