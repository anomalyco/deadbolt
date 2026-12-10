package com.anomaly.deadbolt.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.anomaly.deadbolt.state.Phase
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.Obsidian
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import kotlinx.coroutines.delay

@Composable
fun DeadboltRoot(controller: VaultController, activity: FragmentActivity) {
    val state by controller.state.collectAsStateWithLifecycle()
    val recoveryKit by controller.recoveryKit.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }

    LaunchedEffect(state.message) {
        state.message?.let {
            snackbar.showSnackbar(it)
            controller.consumeMessage()
        }
    }
    LaunchedEffect(state.error) {
        // Onboarding shows its own, as one line on the step they're about.
        if (state.phase == Phase.Onboarding) return@LaunchedEffect
        state.error?.let {
            snackbar.showSnackbar(it)
            controller.consumeError()
        }
    }

    Box(modifier = Modifier.fillMaxSize().background(Obsidian)) {
        Box(modifier = Modifier.fillMaxSize().safeDrawingPadding()) {
            when (state.phase) {
                Phase.Starting -> Splash()
                Phase.Onboarding -> OnboardingScreen(controller, state, activity)
                Phase.Locked -> UnlockScreen(controller, state, activity)
                Phase.Unlocked -> MainShell(controller, state, activity)
            }
        }
        SnackbarHost(
            hostState = snackbar,
            modifier = Modifier.align(Alignment.BottomCenter).padding(16.dp),
        )
        recoveryKit?.let { kit ->
            RecoveryKitDialog(kit = kit, onDone = { controller.acknowledgeRecoveryKit() })
        }
    }
}

@Composable
private fun Splash() {
    Column(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        DeadboltMark(size = 64.dp)
        Spacer(Modifier.height(18.dp))
        Text("Deadbolt", color = TextPrimary, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
        Spacer(Modifier.height(18.dp))
        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp, color = TextMuted)
    }
}

@Composable
private fun RecoveryKitDialog(kit: String, onDone: () -> Unit) {
    val words = remember(kit) { kit.trim().split(Regex("\\s+")).filter { it.isNotBlank() } }
    Dialog(onDismissRequest = {}) {
        Surface(
            modifier = Modifier.widthIn(max = 380.dp),
            shape = RoundedCornerShape(20.dp),
            color = SurfaceDark,
            border = androidx.compose.foundation.BorderStroke(1.dp, Accent.copy(alpha = 0.35f)),
        ) {
            Column(modifier = Modifier.padding(20.dp)) {
                Text(
                    "Save your recovery kit",
                    color = TextPrimary,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    "Deadbolt won't show these 24 words again.",
                    color = TextMuted,
                    fontSize = 13.sp,
                )
                Spacer(Modifier.height(14.dp))
                Column(
                    modifier = Modifier
                        .height(280.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    words.chunked(3).forEachIndexed { rowIndex, row ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            row.forEachIndexed { colIndex, word ->
                                Row(
                                    modifier = Modifier.weight(1f),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                                ) {
                                    Text(
                                        (rowIndex * 3 + colIndex + 1).toString(),
                                        color = TextMuted,
                                        fontSize = 11.sp,
                                        modifier = Modifier.widthIn(min = 16.dp),
                                        textAlign = TextAlign.End,
                                    )
                                    Text(
                                        word,
                                        color = TextPrimary,
                                        fontSize = 14.sp,
                                        fontFamily = com.anomaly.deadbolt.ui.theme.MonoFamily,
                                    )
                                }
                            }
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
                PrimaryButton(text = "I’ve saved these words", onClick = onDone)
                Spacer(Modifier.height(2.dp))
                TextButton(onClick = onDone, modifier = Modifier.fillMaxWidth()) {
                    Text("Hide", color = TextMuted, fontSize = 13.sp)
                }
            }
        }
    }
}
