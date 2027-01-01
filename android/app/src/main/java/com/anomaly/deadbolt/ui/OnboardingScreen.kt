package com.anomaly.deadbolt.ui

import android.os.Build
import androidx.activity.compose.BackHandler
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.state.OnboardingStep
import com.anomaly.deadbolt.state.OnboardingSteps
import com.anomaly.deadbolt.state.PairingCode
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import com.anomaly.deadbolt.core.MobilePassphraseCheck

/** First run: Welcome, then the passphrase, and a new vault or one joined with a pairing code. */
@Composable
fun OnboardingScreen(
    controller: VaultController,
    state: VaultUiState,
    @Suppress("UNUSED_PARAMETER") activity: FragmentActivity,
) {
    var step by rememberSaveable { mutableStateOf(if (state.legacyStore) OnboardingStep.Legacy else OnboardingStep.Welcome) }
    var passphrase by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var notice by remember { mutableStateOf<String?>(null) }
    val deviceName = remember { Build.MODEL ?: "Android device" }

    LaunchedEffect(state.error) {
        val error = state.error ?: return@LaunchedEffect
        notice = error
        controller.consumeError()
    }

    val back: () -> Unit = {
        if (!state.busy) {
            passphrase = ""
            confirm = ""
            code = ""
            step = OnboardingStep.Welcome
            notice = null
        }
    }
    BackHandler(enabled = step != OnboardingStep.Welcome, onBack = back)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .imePadding()
            .padding(horizontal = 22.dp, vertical = 28.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        if (step != OnboardingStep.Welcome) {
            Box(modifier = Modifier.fillMaxWidth().height(40.dp)) {
                if (!state.busy) {
                    TextButton(onClick = back, modifier = Modifier.align(Alignment.CenterStart)) {
                        Icon(
                            Icons.AutoMirrored.Rounded.ArrowBack,
                            null,
                            tint = TextMuted,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.size(6.dp))
                        Text("Back", color = TextMuted, fontSize = 14.sp)
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
        }

        when (step) {
            OnboardingStep.Welcome -> Welcome(
                onCreate = {
                    notice = null
                    step = OnboardingStep.Create
                },
                onJoin = {
                    notice = null
                    step = OnboardingStep.Join
                },
                onLegacy = if (state.legacyStore) {
                    {
                        notice = null
                        step = OnboardingStep.Legacy
                    }
                } else {
                    null
                },
            )
            OnboardingStep.Legacy -> LegacyPane(
                state = state,
                passphrase = passphrase,
                onPassphrase = { passphrase = it },
                notice = notice,
                onSubmit = {
                    notice = null
                    controller.setupFromLegacy(deviceName = deviceName, passphrase = passphrase)
                },
                onStartFresh = back,
            )
            OnboardingStep.Create -> PassphrasePane(
                controller = controller,
                state = state,
                passphrase = passphrase,
                onPassphrase = { passphrase = it },
                confirm = confirm,
                onConfirm = { confirm = it },
                notice = notice,
                submit = "Create vault",
                onSubmit = {
                    notice = null
                    controller.createVault(
                        vaultName = OnboardingSteps.FIRST_VAULT,
                        deviceName = deviceName,
                        passphrase = passphrase,
                    )
                },
            )
            OnboardingStep.Join -> PassphrasePane(
                controller = controller,
                state = state,
                passphrase = passphrase,
                onPassphrase = { passphrase = it },
                confirm = confirm,
                onConfirm = { confirm = it },
                notice = notice,
                submit = "Join vault",
                extraReady = PairingCode.isValid(code),
                extra = {
                    Text(
                        "On your other device choose Add a device, then paste its pairing code.",
                        color = TextMuted,
                        fontSize = 13.sp,
                    )
                    Spacer(Modifier.height(10.dp))
                    DeadboltTextField(
                        value = code,
                        onValueChange = { code = it },
                        label = "Pairing code",
                        enabled = !state.busy,
                    )
                    Spacer(Modifier.height(14.dp))
                },
                onSubmit = {
                    notice = null
                    controller.joinFirstVault(
                        code = PairingCode.normalize(code),
                        deviceName = deviceName,
                        passphrase = passphrase,
                    )
                },
            )
        }
    }
}

@Composable
private fun Welcome(onCreate: () -> Unit, onJoin: () -> Unit, onLegacy: (() -> Unit)?) {
    DeadboltMark(size = 62.dp)
    Spacer(Modifier.height(16.dp))
    Text("Deadbolt", color = TextPrimary, fontSize = 30.sp, fontWeight = FontWeight.Bold)
    Spacer(Modifier.height(28.dp))
    Choice(icon = Icons.Rounded.Add, label = "Create a vault", onClick = onCreate)
    Spacer(Modifier.height(10.dp))
    Choice(icon = Icons.Rounded.Link, label = "Join with a code", onClick = onJoin)
    if (onLegacy != null) {
        Spacer(Modifier.height(10.dp))
        Choice(icon = Icons.Rounded.History, label = "Bring over your old vault", onClick = onLegacy)
    }
}

/** The old Deadbolt app's vaults are here: their passphrase brings them over and unlocks this device from now on. */
@Composable
private fun LegacyPane(
    state: VaultUiState,
    passphrase: String,
    onPassphrase: (String) -> Unit,
    notice: String?,
    onSubmit: () -> Unit,
    onStartFresh: () -> Unit,
) {
    Heading("Bring over your vault", OnboardingSteps.LEGACY_PROMPT)
    Panel {
        DeadboltTextField(
            value = passphrase,
            onValueChange = onPassphrase,
            label = "Old passphrase",
            isPassword = true,
            enabled = !state.busy,
        )
        notice?.let { InfoLine(it) }
        Spacer(Modifier.height(18.dp))
        PrimaryButton(
            text = "Import",
            enabled = passphrase.isNotEmpty() && !state.busy,
            loading = state.busy,
            onClick = onSubmit,
        )
    }
    if (!state.busy) {
        Spacer(Modifier.height(8.dp))
        LinkButton("Start fresh", color = TextMuted, onClick = onStartFresh)
    }
}

@Composable
private fun Choice(icon: ImageVector, label: String, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = SurfaceRaised,
        border = BorderStroke(1.dp, Outline),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier.size(32.dp).background(SurfaceDark, RoundedCornerShape(10.dp)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, null, tint = TextPrimary, modifier = Modifier.size(18.dp))
            }
            Text(
                label,
                color = TextPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f),
            )
            Icon(Icons.Rounded.ChevronRight, null, tint = TextMuted, modifier = Modifier.size(18.dp))
        }
    }
}

/** A step's title and the one line under it. */
@Composable
private fun Heading(title: String, line: String) {
    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title, color = TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
        Text(line, color = TextMuted, fontSize = 14.sp)
    }
    Spacer(Modifier.height(18.dp))
}

/** A notice as one calm line: no box, colour only in the glyph. */
@Composable
private fun InfoLine(text: String) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Icon(Icons.Rounded.Info, null, tint = TextMuted, modifier = Modifier.padding(top = 2.dp).size(14.dp))
        Text(text, color = TextPrimary, fontSize = 13.sp, modifier = Modifier.weight(1f))
    }
}

/** The passphrase this device's vaults are sealed under. */
@Composable
private fun PassphrasePane(
    controller: VaultController,
    state: VaultUiState,
    passphrase: String,
    onPassphrase: (String) -> Unit,
    confirm: String,
    onConfirm: (String) -> Unit,
    notice: String?,
    submit: String,
    onSubmit: () -> Unit,
    extraReady: Boolean = true,
    extra: @Composable () -> Unit = {},
) {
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

    val mismatch = confirm.isNotEmpty() && confirm != passphrase
    val ready = extraReady && passphrase.length >= 8 && checkedFor == passphrase && check?.valid == true && confirm == passphrase

    Heading("Create a passphrase", "It unlocks Deadbolt on this device. There’s no reset.")
    Panel {
        extra()
        DeadboltTextField(
            value = passphrase,
            onValueChange = onPassphrase,
            label = "Passphrase",
            isPassword = true,
            enabled = !state.busy,
        )
        StrengthMeter(check = check, shown = checkedFor.isNotEmpty())
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = confirm,
            onValueChange = onConfirm,
            label = "Repeat passphrase",
            isPassword = true,
            enabled = !state.busy,
        )
        if (mismatch) InfoLine("Doesn’t match the passphrase.")
        notice?.let { InfoLine(it) }
        Spacer(Modifier.height(18.dp))
        PrimaryButton(
            text = submit,
            enabled = ready && !state.busy,
            loading = state.busy,
            onClick = onSubmit,
        )
    }
}

/** Three bars and a word, as the desktop's. */
@Composable
private fun StrengthMeter(check: MobilePassphraseCheck?, shown: Boolean) {
    if (!shown || check == null) return
    val score = check.score.toInt()
    val bars = OnboardingSteps.strengthBars(check.valid, score)
    val ink = if (check.valid || bars == 0) TextPrimary else Danger
    Spacer(Modifier.height(8.dp))
    Row(verticalAlignment = Alignment.CenterVertically) {
        LinearProgressIndicator(
            progress = { bars / 3f },
            modifier = Modifier.size(width = 72.dp, height = 3.dp),
            color = ink,
            trackColor = SurfaceRaised,
            gapSize = 0.dp,
            drawStopIndicator = {},
        )
        Spacer(Modifier.size(10.dp))
        Text(OnboardingSteps.strengthLabel(check.valid, score), color = TextMuted, fontSize = 12.sp)
    }
}
