package com.anomaly.deadbolt.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.DeadboltRed
import com.anomaly.deadbolt.ui.theme.MonoFamily
import com.anomaly.deadbolt.ui.theme.Outline
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.ui.theme.Warn
import kotlinx.coroutines.delay
import uniffi.deadbolt_mobile.MobilePendingApproval

/**
 * Pending requests, above the bottom bar: who's asking in the newest one and
 * the time it has left. The whole bar opens it; with more than one, "+N"
 * steps through them.
 */
@Composable
fun ApprovalBanner(
    approvals: List<MobilePendingApproval>,
    onOpen: (MobilePendingApproval) -> Unit,
    modifier: Modifier = Modifier,
) {
    val newest = remember(approvals) { approvals.sortedByDescending { it.issuedUnix } }
    var shown by remember { mutableLongStateOf(0L) }
    val approval = newest.getOrNull((shown % newest.size.coerceAtLeast(1)).toInt()) ?: return
    val left = approvalSecondsLeft(approval.expiresUnix, rememberWallClockUnix())
    Surface(
        onClick = { onOpen(approval) },
        modifier = modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
        shape = RoundedCornerShape(16.dp),
        color = SurfaceRaised,
        border = BorderStroke(1.dp, DeadboltRed.copy(alpha = 0.35f)),
    ) {
        Row(Modifier.padding(horizontal = 12.dp, vertical = 10.dp), Arrangement.spacedBy(12.dp), Alignment.CenterVertically) {
            Box(
                modifier = Modifier.size(32.dp).background(DeadboltRed.copy(alpha = 0.14f), CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.Rounded.Key, null, tint = DeadboltRed, modifier = Modifier.size(17.dp))
            }
            Column(modifier = Modifier.weight(1f)) {
                val vault = cleanApprovalText(approval.vaultName, 80) + " vault"
                Text(approvalHeadline(approval), color = TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(vault, color = TextMuted, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Text(formatApprovalTimeLeft(left), color = approvalTimeColor(left), fontSize = 13.sp, fontFamily = MonoFamily)
            if (newest.size > 1) {
                Text(
                    "+" + (newest.size - 1),
                    color = TextPrimary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier
                        .background(Outline, CircleShape)
                        .clickable { shown += 1 }
                        .padding(horizontal = 9.dp, vertical = 4.dp),
                )
            }
        }
    }
}

/** "Work Laptop is asking for a secret": the verified device, as the desktop words it. */
internal fun approvalHeadline(approval: MobilePendingApproval): String =
    cleanApprovalText(approval.originDeviceName, 80).ifEmpty { approval.originDeviceId.take(8) } +
        " is asking for a secret"

/**
 * Defense in depth over Rust's own stripping: drops control characters and
 * bidi overrides, keeps newlines, and bounds the length.
 */
internal fun cleanApprovalText(text: String, limit: Int = 600): String {
    val kept = buildString {
        text.codePoints().forEach { cp ->
            val bidi = cp in 0x202A..0x202E || cp in 0x2066..0x2069 || cp == 0x200E || cp == 0x200F || cp == 0x061C
            val type = Character.getType(cp)
            val hidden = type == Character.CONTROL.toInt() || type == Character.FORMAT.toInt()
            if (cp == '\n'.code || (!bidi && !hidden)) appendCodePoint(cp)
        }
    }.trim()
    return if (kept.length > limit) kept.take(limit) + "…" else kept
}

/** The wall clock in Unix seconds, ticking every second while shown. */
@Composable
internal fun rememberWallClockUnix(): Long {
    var now by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    LaunchedEffect(Unit) {
        while (true) {
            now = System.currentTimeMillis() / 1000L
            delay(1000)
        }
    }
    return now
}

internal fun approvalSecondsLeft(expiresUnix: ULong, nowUnix: Long): Long = (expiresUnix.toLong() - nowUnix).coerceAtLeast(0L)

/** "4:00", "0:09". */
internal fun formatApprovalTimeLeft(seconds: Long): String = "${seconds / 60}:" + (seconds % 60).toString().padStart(2, '0')

internal fun approvalTimeColor(seconds: Long): Color = when {
    seconds < 15 -> Danger
    seconds < 60 -> Warn
    else -> TextMuted
}