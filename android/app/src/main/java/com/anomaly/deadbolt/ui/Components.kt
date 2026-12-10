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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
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
import com.anomaly.deadbolt.ui.theme.DeadboltRed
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

/** The Deadbolt mark: the brand's #FF2A2A keyhole on a #090909 tile (matching ios/Shared/Theme.swift). */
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
        Canvas(modifier = Modifier.size(width = size * 0.32f, height = size * 0.55f)) {
            val w = this.size.width
            val h = this.size.height
            val r = w / 2f
            drawCircle(color = DeadboltRed, radius = r, center = Offset(r, r))
            val neck = r * 1.6f
            val stem = Path().apply {
                moveTo(w * 0.5f - w * 0.19f, neck)
                lineTo(w * 0.5f + w * 0.19f, neck)
                lineTo(w - w * 0.12f, h)
                lineTo(w * 0.12f, h)
                close()
            }
            drawPath(stem, color = DeadboltRed)
        }
    }
}

