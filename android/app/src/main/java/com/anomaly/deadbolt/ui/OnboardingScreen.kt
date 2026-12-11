package com.anomaly.deadbolt.ui

import android.app.Activity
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Laptop
import androidx.compose.material.icons.rounded.PhoneAndroid
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Terminal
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
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.state.JoinCode
import com.anomaly.deadbolt.state.OnboardingStep
import com.anomaly.deadbolt.state.OnboardingSteps
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.state.VaultUiState
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.MonoFamily
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import uniffi.deadbolt_mobile.MobilePassphraseCheck

private enum class Source { App, Mobile, Cli }

private const val DEVICE_SET = "Device passphrase is already set."

/**
 * First run, as the desktop app's: Welcome's two choices, then Create's
 * passphrase, or Join's code and then its passphrase. The code step pairs
 * (`startJoinOnboarding`) and the vault waits in memory; only the
 * passphrase step (`finishJoin`) saves anything.
 */
@Composable
fun OnboardingScreen(
    controller: VaultController,
    state: VaultUiState,
    activity: FragmentActivity,
) {
    var step by rememberSaveable { mutableStateOf(OnboardingStep.Welcome) }
    var code by rememberSaveable { mutableStateOf("") }
    var passphrase by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var notice by remember { mutableStateOf<String?>(null) }
    val deviceName = remember { Build.MODEL ?: "Android device" }

    // A failure is one calm line on its step. A join that lost its vault
    // goes back to its code, the words kept.
    LaunchedEffect(state.error) {
        val error = state.error ?: return@LaunchedEffect
        notice = error
        if (step == OnboardingStep.JoinPassphrase && state.pendingJoin == null) step = OnboardingStep.JoinCode
        controller.consumeError()
    }

    // The vault arrived: choose this device's passphrase.
    LaunchedEffect(state.pendingJoin) {
        if (state.pendingJoin != null && step == OnboardingStep.JoinCode) {
            notice = null
            passphrase = ""
            confirm = ""
            step = OnboardingStep.JoinPassphrase
        }
    }

    // Back ends a running join, and Cancel on the passphrase discards the
    // vault waiting for it: nothing is saved either way.
    val joining = step == OnboardingStep.JoinCode || step == OnboardingStep.JoinPassphrase
    val back: () -> Unit = {
        if (!state.busy || (step == OnboardingStep.JoinCode && !state.deviceInitialized)) {
            if (joining) controller.cancelJoin()
            passphrase = ""
            confirm = ""
            // Cancel on the passphrase goes back to the code, its words kept,
            // and says so as the desktop does.
            if (step == OnboardingStep.JoinPassphrase) {
                step = OnboardingStep.JoinCode
                notice = "Join cancelled. Nothing was saved."
            } else {
                step = OnboardingStep.Welcome
                code = ""
                notice = null
            }
        }
    }
    BackHandler(enabled = step != OnboardingStep.Welcome, onBack = back)

    val submitCode: () -> Unit = {
        if (OnboardingSteps.joinCodeReady(code) && !state.busy) {
            notice = null
            controller.startJoinOnboarding(deviceName, code)
        }
    }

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
                if (!state.busy || (step == OnboardingStep.JoinCode && !state.deviceInitialized)) {
                    TextButton(onClick = back, modifier = Modifier.align(Alignment.CenterStart)) {
                        Icon(
                            Icons.AutoMirrored.Rounded.ArrowBack,
                            null,
                            tint = TextMuted,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.size(6.dp))
                        Text(
                            if (step == OnboardingStep.JoinPassphrase) "Cancel" else "Back",
                            color = TextMuted,
                            fontSize = 14.sp,
                        )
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
                    step = OnboardingStep.JoinCode
                },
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
            OnboardingStep.JoinCode -> JoinCodePane(
                activity = activity,
                state = state,
                code = code,
                onCode = { next ->
                    val pasted = OnboardingSteps.pastedCode(code, next)
                    code = next
                    if (pasted) submitCode()
                },
                onScanned = { scanned ->
                    code = scanned
                    submitCode()
                },
                notice = notice,
                onSubmit = submitCode,
            )
            OnboardingStep.JoinPassphrase -> PassphrasePane(
                controller = controller,
                state = state,
                passphrase = passphrase,
                onPassphrase = { passphrase = it },
                confirm = confirm,
                onConfirm = { confirm = it },
                notice = notice,
                submit = "Open vault",
                onSubmit = {
                    notice = null
                    controller.finishJoin(passphrase)
                },
            )
        }
    }
}

@Composable
private fun Welcome(onCreate: () -> Unit, onJoin: () -> Unit) {
    DeadboltMark(size = 62.dp)
    Spacer(Modifier.height(16.dp))
    Text("Deadbolt", color = TextPrimary, fontSize = 30.sp, fontWeight = FontWeight.Bold)
    Spacer(Modifier.height(28.dp))
    Choice(icon = Icons.Rounded.Add, label = "Create a vault", onClick = onCreate)
    Spacer(Modifier.height(8.dp))
    Choice(icon = Icons.Rounded.Devices, label = "Join from another device", onClick = onJoin)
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

/** The passphrase this device is protected by, chosen twice: Create's, and Join's after its code. */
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

    // An earlier attempt already set this device up: its name and passphrase stay as they were.
    val deviceSet = state.deviceInitialized
    val mismatch = !deviceSet && confirm.isNotEmpty() && confirm != passphrase
    val ready = deviceSet || (
        passphrase.length >= 8 &&
            checkedFor == passphrase &&
            check?.valid == true &&
            confirm == passphrase
        )

    Heading("Create a passphrase", "It unlocks Deadbolt on this device. There’s no reset.")
    Panel {
        DeadboltTextField(
            value = passphrase,
            onValueChange = onPassphrase,
            label = "Passphrase",
            isPassword = true,
            enabled = !state.busy && !deviceSet,
            supporting = if (deviceSet) DEVICE_SET else null,
        )
        StrengthMeter(check = check, shown = !deviceSet && checkedFor.isNotEmpty())
        Spacer(Modifier.height(12.dp))
        DeadboltTextField(
            value = confirm,
            onValueChange = onConfirm,
            label = "Repeat passphrase",
            isPassword = true,
            enabled = !state.busy && !deviceSet,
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

/** Join's first step: the other device's code, and where to get one. */
@Composable
private fun JoinCodePane(
    activity: Activity,
    state: VaultUiState,
    code: String,
    onCode: (String) -> Unit,
    onScanned: (String) -> Unit,
    notice: String?,
    onSubmit: () -> Unit,
) {
    var scanProblem by remember { mutableStateOf<String?>(null) }
    val scanAvailable = rememberScanAvailable()

    Heading("Join from another device", "Enter the code shown on a device with your vault.")
    Panel {
        DeadboltTextField(
            value = code,
            onValueChange = onCode,
            label = "Code",
            placeholder = "violin garden tiger lamp",
            enabled = !state.busy,
            supporting = scanProblem,
            mono = true,
            keyboardOptions = KeyboardOptions(
                autoCorrectEnabled = false,
                capitalization = KeyboardCapitalization.None,
                imeAction = ImeAction.Go,
            ),
            keyboardActions = KeyboardActions(onGo = { onSubmit() }),
        )
        notice?.let { InfoLine(it) }
        if (scanAvailable) {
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
                        when (parsed) {
                            is JoinCode.Words -> onScanned(JoinCode.spaced(parsed.code))
                            is JoinCode.Invite -> onScanned(parsed.payload)
                            null -> Unit
                        }
                    }, onError = { scanProblem = it })
                },
            )
        }
        Spacer(Modifier.height(18.dp))
        PrimaryButton(
            text = "Join",
            enabled = OnboardingSteps.joinCodeReady(code) && !state.busy,
            loading = state.busy,
            onClick = onSubmit,
        )
    }
    Spacer(Modifier.height(22.dp))
    Sources()
}

/** "Get a code from", a tab for each way, and the two steps there. */
@Composable
private fun Sources() {
    var source by rememberSaveable { mutableStateOf(Source.App) }
    Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Get a code from", color = TextMuted, fontSize = 13.sp)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            SourceTab("App", Icons.Rounded.Laptop, source == Source.App, Modifier.weight(1f)) { source = Source.App }
            SourceTab("Mobile", Icons.Rounded.PhoneAndroid, source == Source.Mobile, Modifier.weight(1f)) {
                source = Source.Mobile
            }
            SourceTab("CLI", Icons.Rounded.Terminal, source == Source.Cli, Modifier.weight(1f)) { source = Source.Cli }
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(SurfaceRaised, RoundedCornerShape(12.dp))
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            when (source) {
                Source.App -> {
                    SourceStep(1) { Say("Open Deadbolt on a device with your vault") }
                    SourceStep(2) { Say("Devices › Add device", strong = true) }
                }
                Source.Mobile -> {
                    SourceStep(1) { Say("Open Deadbolt on your phone") }
                    SourceStep(2) { Say("Devices › Add device", strong = true) }
                }
                Source.Cli -> {
                    SourceStep(1) { Say("Open a terminal on a machine with your vault") }
                    SourceStep(2) {
                        Say("Run")
                        Spacer(Modifier.size(8.dp))
                        Text(
                            "deadbolt devices add",
                            color = TextPrimary,
                            fontSize = 12.sp,
                            fontFamily = MonoFamily,
                            modifier = Modifier
                                .background(SurfaceDark, RoundedCornerShape(6.dp))
                                .padding(horizontal = 7.dp, vertical = 3.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SourceTab(text: String, icon: ImageVector, selected: Boolean, modifier: Modifier, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        modifier = modifier.height(40.dp),
        shape = RoundedCornerShape(12.dp),
        color = if (selected) SurfaceDark else SurfaceRaised,
        border = BorderStroke(1.dp, if (selected) TextMuted else Outline),
    ) {
        Row(
            horizontalArrangement = Arrangement.Center,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(icon, null, tint = if (selected) TextPrimary else TextMuted, modifier = Modifier.size(15.dp))
            Spacer(Modifier.size(6.dp))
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
private fun SourceStep(n: Int, content: @Composable () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().height(22.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier.size(16.dp).background(SurfaceDark, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Text("$n", color = TextMuted, fontSize = 10.sp)
        }
        Spacer(Modifier.size(10.dp))
        content()
    }
}

@Composable
private fun Say(words: String, strong: Boolean = false) {
    Text(
        words,
        color = TextPrimary,
        fontSize = 13.sp,
        fontWeight = if (strong) FontWeight.SemiBold else FontWeight.Normal,
    )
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
