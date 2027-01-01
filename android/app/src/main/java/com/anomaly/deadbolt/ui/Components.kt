package com.anomaly.deadbolt.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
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
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.anomaly.deadbolt.ui.theme.Accent
import com.anomaly.deadbolt.ui.theme.AccentDeep
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.Ink
import com.anomaly.deadbolt.ui.theme.OnAccent
import com.anomaly.deadbolt.ui.theme.MonoFamily
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.ui.theme.Warn

@Composable
fun Panel(
    modifier: Modifier = Modifier,
    color: Color = SurfaceDark,
    borderColor: Color = Hairline,
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = color,
        border = BorderStroke(1.dp, borderColor),
    ) {
        Column(modifier = Modifier.padding(16.dp), content = content)
    }
}

@Composable
fun Label(text: String, color: Color = TextMuted, modifier: Modifier = Modifier) {
    Text(
        text = text.uppercase(),
        modifier = modifier,
        color = color,
        fontSize = 11.sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = 1.1.sp,
    )
}

@Composable
fun Pill(
    text: String,
    color: Color = Accent,
    icon: ImageVector? = null,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier
            .background(color.copy(alpha = 0.12f), CircleShape)
            .border(1.dp, color.copy(alpha = 0.35f), CircleShape)
            .padding(horizontal = 10.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        if (icon != null) Icon(icon, null, tint = color, modifier = Modifier.size(13.dp))
        Text(text, color = color, fontSize = 12.sp, fontWeight = FontWeight.Medium, maxLines = 1)
    }
}

@Composable
fun PrimaryButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    loading: Boolean = false,
    onClick: () -> Unit,
) {
    val container = if (enabled) AccentDeep else SurfaceRaised
    Surface(
        onClick = { if (enabled && !loading) onClick() },
        modifier = modifier.fillMaxWidth().height(50.dp),
        shape = RoundedCornerShape(14.dp),
        color = container,
        contentColor = if (enabled) OnAccent else TextMuted,
    ) {
        Box(contentAlignment = Alignment.Center) {
            if (loading) {
                CircularProgressIndicator(
                    modifier = Modifier.size(20.dp),
                    strokeWidth = 2.dp,
                    color = if (enabled) OnAccent else TextMuted,
                )
            } else {
                Text(text, fontWeight = FontWeight.SemiBold, fontSize = 15.sp)
            }
        }
    }
}

@Composable
fun SecondaryButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    color: Color = TextPrimary,
    icon: ImageVector? = null,
    onClick: () -> Unit,
) {
    Surface(
        onClick = { if (enabled) onClick() },
        modifier = modifier.height(46.dp),
        shape = RoundedCornerShape(12.dp),
        color = SurfaceRaised,
        border = BorderStroke(1.dp, if (enabled) Outline else Hairline),
        contentColor = if (enabled) color else TextMuted,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(7.dp),
        ) {
            if (icon != null) Icon(icon, null, modifier = Modifier.size(16.dp))
            Text(text, fontSize = 14.sp, fontWeight = FontWeight.Medium, maxLines = 1)
        }
    }
}

@Composable
fun DangerButton(
    text: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null,
    onClick: () -> Unit,
) {
    Surface(
        onClick = { if (enabled) onClick() },
        modifier = modifier.height(46.dp),
        shape = RoundedCornerShape(12.dp),
        color = Danger.copy(alpha = 0.14f),
        border = BorderStroke(1.dp, Danger.copy(alpha = 0.45f)),
        contentColor = Danger,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(7.dp),
        ) {
            if (icon != null) Icon(icon, null, modifier = Modifier.size(16.dp))
            Text(text, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
fun DeadboltTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    placeholder: String? = null,
    enabled: Boolean = true,
    singleLine: Boolean = true,
    isPassword: Boolean = false,
    isError: Boolean = false,
    minLines: Int = 1,
    supporting: String? = null,
    mono: Boolean = false,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    keyboardActions: androidx.compose.foundation.text.KeyboardActions = androidx.compose.foundation.text.KeyboardActions.Default,
    trailing: @Composable (() -> Unit)? = null,
) {
    var revealed by remember(isPassword) { mutableStateOf(false) }
    val effectiveKeyboardOptions = if (isPassword) {
        keyboardOptions.copy(
            keyboardType = KeyboardType.Password,
            autoCorrectEnabled = false,
            capitalization = KeyboardCapitalization.None,
        )
    } else {
        keyboardOptions
    }
    val effectiveTrailing: @Composable (() -> Unit)? = trailing ?: if (isPassword) {
        {
            IconButton(onClick = { revealed = !revealed }, enabled = enabled) {
                Icon(
                    imageVector = if (revealed) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                    contentDescription = if (revealed) "Hide passphrase" else "Show passphrase",
                    tint = TextMuted,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    } else {
        null
    }
    Column(modifier = modifier) {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            modifier = Modifier.fillMaxWidth(),
            enabled = enabled,
            isError = isError,
            singleLine = singleLine,
            minLines = minLines,
            shape = RoundedCornerShape(12.dp),
            label = { Text(label, fontSize = 13.sp) },
            placeholder = placeholder?.let {
                { Text(it, color = TextMuted, fontSize = 14.sp, fontFamily = if (mono) MonoFamily else null) }
            },
            keyboardOptions = effectiveKeyboardOptions,
            keyboardActions = keyboardActions,
            visualTransformation = if (isPassword && !revealed) {
                androidx.compose.ui.text.input.PasswordVisualTransformation()
            } else {
                androidx.compose.ui.text.input.VisualTransformation.None
            },
            textStyle = LocalTextStyle.current.merge(
                TextStyle(fontSize = 15.sp, fontFamily = if (mono) MonoFamily else null),
            ),
            trailingIcon = effectiveTrailing,
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = Accent,
                unfocusedBorderColor = Outline,
                focusedLabelColor = Accent,
                unfocusedLabelColor = TextMuted,
                errorBorderColor = Danger,
                errorLabelColor = Danger,
                cursorColor = Accent,
                focusedTextColor = TextPrimary,
                unfocusedTextColor = TextPrimary,
                disabledBorderColor = Hairline,
            ),
        )
        if (supporting != null) {
            Text(
                supporting,
                color = if (isError) Danger else TextMuted,
                fontSize = 12.sp,
                modifier = Modifier.padding(start = 4.dp, top = 4.dp),
            )
        }
    }
}

@Composable
fun EmptyState(icon: ImageVector, title: String, body: String, tint: Color = TextMuted) {
    Column(
        modifier = Modifier.fillMaxWidth().padding(vertical = 56.dp, horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .size(56.dp)
                .background(tint.copy(alpha = 0.08f), CircleShape)
                .border(1.dp, tint.copy(alpha = 0.2f), CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(icon, null, tint = tint, modifier = Modifier.size(24.dp))
        }
        Spacer(Modifier.height(14.dp))
        Text(title, color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 16.sp)
        Spacer(Modifier.height(4.dp))
        Text(
            body,
            color = TextMuted,
            fontSize = 13.sp,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
        )
    }
}

@Composable
fun KeyValueRow(label: String, value: String, mono: Boolean = false) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top,
    ) {
        Text(label, color = TextMuted, fontSize = 12.sp, modifier = Modifier.width(120.dp))
        Text(
            value,
            color = TextPrimary,
            fontSize = 12.sp,
            fontFamily = if (mono) MonoFamily else null,
            textAlign = androidx.compose.ui.text.style.TextAlign.End,
            maxLines = 3,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
fun DividerLine(modifier: Modifier = Modifier) {
    Box(modifier.fillMaxWidth().height(1.dp).background(Hairline))
}

@Composable
fun LinkButton(text: String, color: Color = Accent, onClick: () -> Unit) {
    TextButton(onClick = onClick) {
        Text(text, color = color, fontSize = 13.sp, fontWeight = FontWeight.Medium)
    }
}

val WarnBoxColor = Warn

/** The Deadbolt mark: the monochrome white mark from `assets/Deadbolt.icon/Assets/mark.svg` on a #090909 tile. */
@Composable
fun DeadboltMark(size: Dp = 64.dp, modifier: Modifier = Modifier) {
    val corner = size * 0.24f
    Box(
        modifier = modifier
            .size(size)
            .background(Ink, RoundedCornerShape(corner))
            .border(1.dp, Color.White.copy(alpha = 0.09f), RoundedCornerShape(corner)),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(size)) {
            val s = minOf(this.size.width, this.size.height) / 1024f
            val ox = this.size.width * 0.5f - 512f * s
            val oy = this.size.height * 0.5f - 512f * s
            fun x(v: Float) = ox + v * s
            fun y(v: Float) = oy + v * s
            val mark = Path().apply {
                fillType = PathFillType.EvenOdd
                moveTo(x(445.33f), y(562.49f))
                cubicTo(x(449.21f), y(548.5f), x(442.53f), y(533.74f), x(429.47f), y(527.41f))
                cubicTo(x(350.07f), y(488.95f), x(307.77f), y(400.72f), x(327.5f), y(314.72f))
                cubicTo(x(347.24f), y(228.73f), x(423.77f), y(167.77f), x(512f), y(167.77f))
                cubicTo(x(600.23f), y(167.77f), x(676.76f), y(228.73f), x(696.5f), y(314.72f))
                cubicTo(x(716.23f), y(400.72f), x(673.93f), y(488.95f), x(594.53f), y(527.41f))
                cubicTo(x(581.47f), y(533.74f), x(574.79f), y(548.5f), x(578.67f), y(562.49f))
                lineTo(x(644.24f), y(799.27f))
                cubicTo(x(650.44f), y(821.67f), x(633.6f), y(843.81f), x(610.36f), y(843.81f))
                lineTo(x(413.64f), y(843.81f))
                cubicTo(x(390.4f), y(843.81f), x(373.56f), y(821.67f), x(379.76f), y(799.27f))
                close()
                for (dx in floatArrayOf(0f, 154.46f)) {
                    moveTo(x(dx + 400.26f), y(344.89f))
                    lineTo(x(dx + 469.27f), y(344.89f))
                    cubicTo(x(dx + 483.53f), y(344.89f), x(dx + 493.01f), y(355.32f), x(dx + 488.97f), y(370.64f))
                    cubicTo(x(dx + 480.85f), y(401.49f), x(dx + 459.14f), y(422.12f), x(dx + 434.77f), y(422.12f))
                    cubicTo(x(dx + 410.41f), y(422.12f), x(dx + 388.69f), y(401.49f), x(dx + 380.56f), y(370.64f))
                    cubicTo(x(dx + 376.53f), y(355.32f), x(dx + 386.01f), y(344.89f), x(dx + 400.26f), y(344.89f))
                    close()
                }
            }
            drawPath(mark, color = Color.White)
        }
    }
}

