package com.anomaly.deadbolt.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.BottomSheetDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.anomaly.deadbolt.state.VaultController
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.MonoFamily
import com.anomaly.deadbolt.ui.theme.OnAccent
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import kotlin.math.roundToInt

/** A new password or passphrase, handed back with Use. `url` lets a site's own rules shape the password. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GeneratorSheet(
    controller: VaultController,
    url: String?,
    onUse: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var passphrase by remember { mutableStateOf(false) }
    var length by remember { mutableFloatStateOf(24f) }
    var symbols by remember { mutableStateOf(true) }
    var words by remember { mutableFloatStateOf(4f) }
    var refresh by remember { mutableIntStateOf(0) }
    var value by remember { mutableStateOf<String?>(null) }
    val chars = length.roundToInt()
    val count = words.roundToInt()

    LaunchedEffect(passphrase, chars, symbols, count, refresh) {
        value = if (passphrase) {
            controller.generatePassphrase(count)
        } else {
            controller.generatePassword(chars, symbols, url)
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = SurfaceDark,
        dragHandle = { BottomSheetDefaults.DragHandle(color = TextMuted) },
    ) {
        Column(
            modifier = Modifier.padding(start = 20.dp, end = 20.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text("Generate", color = TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                listOf("Password", "Passphrase").forEachIndexed { index, title ->
                    SegmentedButton(
                        selected = passphrase == (index == 1),
                        onClick = { passphrase = index == 1 },
                        shape = SegmentedButtonDefaults.itemShape(index = index, count = 2),
                        colors = SegmentedButtonDefaults.colors(
                            activeContainerColor = Accent.copy(alpha = 0.14f),
                            activeContentColor = TextPrimary,
                            activeBorderColor = Outline,
                            inactiveContainerColor = SurfaceRaised,
                            inactiveContentColor = TextMuted,
                            inactiveBorderColor = Outline,
                        ),
                        label = { Text(title, fontSize = 13.sp) },
                    )
                }
            }

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = SurfaceRaised,
                border = BorderStroke(1.dp, Hairline),
            ) {
                Row(
                    modifier = Modifier.padding(start = 14.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    SelectionContainer(Modifier.weight(1f).padding(vertical = 8.dp)) {
                        Text(
                            value ?: "",
                            color = TextPrimary,
                            fontSize = 17.sp,
                            fontFamily = MonoFamily,
                            minLines = 2,
                        )
                    }
                    val copyLabel = if (passphrase) "Passphrase" else "Password"
                    IconButton(onClick = { value?.let { controller.copySecret(it, copyLabel) } }) {
                        Icon(Icons.Rounded.ContentCopy, "Copy", tint = TextMuted, modifier = Modifier.size(18.dp))
                    }
                    IconButton(onClick = { refresh++ }) {
                        Icon(Icons.Rounded.Refresh, "Regenerate", tint = TextPrimary, modifier = Modifier.size(20.dp))
                    }
                }
            }

            if (passphrase) {
                SliderRow("Words", count.toString(), words, 3f..8f, steps = 4) { words = it }
            } else {
                SliderRow("Length", chars.toString(), length, 8f..64f, steps = 0) { length = it }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Symbols", color = TextPrimary, fontSize = 15.sp, modifier = Modifier.weight(1f))
                    Switch(
                        checked = symbols,
                        onCheckedChange = { symbols = it },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = OnAccent,
                            checkedTrackColor = Accent,
                            uncheckedThumbColor = TextMuted,
                            uncheckedTrackColor = SurfaceRaised,
                            uncheckedBorderColor = Outline,
                        ),
                    )
                }
            }

            Spacer(Modifier.height(2.dp))
            PrimaryButton(
                text = if (passphrase) "Use passphrase" else "Use password",
                enabled = value != null,
            ) { value?.let(onUse) }
        }
    }
}

@Composable
private fun SliderRow(
    title: String,
    shown: String,
    value: Float,
    range: ClosedFloatingPointRange<Float>,
    steps: Int,
    onChange: (Float) -> Unit,
) {
    Column {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(title, color = TextPrimary, fontSize = 15.sp, modifier = Modifier.weight(1f))
            Text(shown, color = TextMuted, fontSize = 14.sp, fontFamily = MonoFamily)
        }
        Slider(
            value = value,
            onValueChange = onChange,
            valueRange = range,
            steps = steps,
            colors = SliderDefaults.colors(
                thumbColor = Accent,
                activeTrackColor = Accent,
                inactiveTrackColor = SurfaceRaised,
                activeTickColor = Color.Transparent,
                inactiveTickColor = Color.Transparent,
            ),
        )
    }
}
