package com.anomaly.deadbolt.ui

import android.app.Activity
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.DialogProperties
import com.anomaly.deadbolt.state.JoinCode
import com.anomaly.deadbolt.state.PairingUi
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailability
import com.google.android.gms.common.moduleinstall.ModuleInstall
import com.google.android.gms.common.moduleinstall.ModuleInstallRequest
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.common.BitMatrix
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import com.anomaly.deadbolt.ui.theme.MonoFamily
import kotlin.math.floor
import kotlinx.coroutines.delay

/**
 * Whether Google's code scanner can run here (it needs Play services), and
 * asks Play services to fetch its module ahead of the first scan.
 */
@Composable
fun rememberScanAvailable(): Boolean {
    val context = LocalContext.current
    val available = remember {
        GoogleApiAvailability.getInstance().isGooglePlayServicesAvailable(context) == ConnectionResult.SUCCESS
    }
    LaunchedEffect(available) {
        if (available) {
            runCatching {
                ModuleInstall.getClient(context)
                    .installModules(
                        ModuleInstallRequest.newBuilder().addApi(GmsBarcodeScanning.getClient(context)).build(),
                    )
                    .addOnFailureListener { }
            }
        }
    }
    return available
}

/** Opens Google's code scanner (no camera permission needed) and hands back a Deadbolt code's text. */
fun scanJoinCode(activity: Activity, onScan: (String) -> Unit, onError: (String) -> Unit) {
    val options = GmsBarcodeScannerOptions.Builder()
        .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
        .build()
    runCatching {
        GmsBarcodeScanning.getClient(activity, options)
            .startScan()
            .addOnSuccessListener { barcode ->
                val raw = barcode.rawValue
                if (raw == null || JoinCode.parse(raw) == null) onError(UNREADABLE_QR) else onScan(raw)
            }
            .addOnFailureListener { onError(SCAN_UNAVAILABLE) }
    }.onFailure { onError(SCAN_UNAVAILABLE) }
}

private const val SCAN_UNAVAILABLE = "Scanning isn't available. Type the four words."
private const val UNREADABLE_QR = "Couldn't read a code from that QR."

/**
 * Join a vault: the four words another device's Add device shows, typed, or
 * its QR code scanned; `initialCode` fills it from a `dbjoin1:` link.
 */
@Composable
fun JoinVaultDialog(
    busy: Boolean,
    error: String?,
    onJoin: (String) -> Unit,
    onDismiss: () -> Unit,
    initialCode: String = "",
) {
    val activity = LocalContext.current as? Activity
    val scanAvailable = rememberScanAvailable()
    var code by remember(initialCode) { mutableStateOf(initialCode) }
    var problem by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(error) { if (error != null) problem = error }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        containerColor = SurfaceDark,
        title = { Text("Join a vault", color = TextPrimary) },
        text = {
            Column {
                DeadboltTextField(
                    value = code,
                    onValueChange = {
                        code = it
                        problem = null
                    },
                    label = "Code",
                    enabled = !busy,
                    keyboardOptions = KeyboardOptions(
                        autoCorrectEnabled = false,
                        capitalization = KeyboardCapitalization.None,
                    ),
                )
                problem?.let {
                    Spacer(Modifier.height(8.dp))
                    Text(it, color = TextMuted, fontSize = 12.sp)
                }
                if (activity != null && scanAvailable) {
                    Spacer(Modifier.height(12.dp))
                    SecondaryButton(
                        text = "Scan",
                        icon = Icons.Rounded.QrCodeScanner,
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = {
                            scanJoinCode(activity, onScan = { scanned ->
                                code = when (val parsed = JoinCode.parse(scanned)) {
                                    is JoinCode.Words -> JoinCode.spaced(parsed.code)
                                    else -> scanned.trim()
                                }
                                problem = null
                                onJoin(scanned)
                            }, onError = { problem = it })
                        },
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onJoin(code) }, enabled = !busy && JoinCode.parse(code) != null) {
                Text(if (busy) "Joining…" else "Join", color = TextPrimary)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !busy) { Text("Cancel", color = TextMuted) }
        },
    )
}

/**
 * Add device: the code and its QR code, counting down. It waits; when a
 * device uses the code it says who joined, with a quiet Remove, and closes
 * itself. Closing it ends the code.
 */
@Composable
fun AddDeviceDialog(
    pairing: PairingUi,
    onExpired: () -> Unit,
    onNewCode: () -> Unit,
    onRemove: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        // A stray tap outside shouldn't end a live code.
        properties = DialogProperties(dismissOnClickOutside = false),
        containerColor = SurfaceDark,
        title = { Text("Add device", color = TextPrimary) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                val joined = pairing.joined
                val code = pairing.code
                when {
                    joined != null -> {
                        Text(
                            (joined.name ?: joined.id.take(8)) + " joined",
                            color = TextPrimary,
                            fontSize = 17.sp,
                            fontWeight = FontWeight.SemiBold,
                            textAlign = TextAlign.Center,
                        )
                        TextButton(onClick = onRemove) { Text("Remove", color = TextMuted, fontSize = 13.sp) }
                    }
                    code != null -> {
                        QrCode(code, Modifier.size(220.dp))
                        Text(
                            JoinCode.spaced(code),
                            color = TextPrimary,
                            fontFamily = MonoFamily,
                            fontSize = 16.sp,
                            textAlign = TextAlign.Center,
                        )
                        Countdown(pairing.expiresUnix, onExpired)
                    }
                    pairing.problem != null -> {
                        Text(pairing.problem, color = TextMuted, fontSize = 13.sp, textAlign = TextAlign.Center)
                        SecondaryButton(text = "New code", onClick = onNewCode)
                    }
                    else -> CircularProgressIndicator(
                        modifier = Modifier.size(22.dp),
                        strokeWidth = 2.dp,
                        color = TextMuted,
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) {
                Text(if (pairing.joined != null) "Done" else "Cancel", color = TextMuted)
            }
        },
    )
}

@Composable
private fun Countdown(expiresUnix: ULong, onExpired: () -> Unit) {
    var left by remember(expiresUnix) { mutableLongStateOf(secondsLeft(expiresUnix)) }
    LaunchedEffect(expiresUnix) {
        while (left > 0) {
            delay(1000)
            left = secondsLeft(expiresUnix)
        }
        onExpired()
    }
    Text(
        (left / 60).toString() + ":" + (left % 60).toString().padStart(2, '0'),
        color = TextMuted,
        fontSize = 12.sp,
        fontFamily = MonoFamily,
    )
}

private fun secondsLeft(expiresUnix: ULong): Long =
    (expiresUnix.toLong() - System.currentTimeMillis() / 1000).coerceAtLeast(0)

/** A QR code for `text`, drawn module by module on white. */
@Composable
fun QrCode(text: String, modifier: Modifier = Modifier) {
    val matrix: BitMatrix? = remember(text) {
        runCatching {
            QRCodeWriter().encode(
                text,
                BarcodeFormat.QR_CODE,
                0,
                0,
                mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 4),
            )
        }.getOrNull()
    }
    Box(
        modifier = modifier
            .background(Color.White, RoundedCornerShape(14.dp))
            .padding(14.dp),
    ) {
        if (matrix != null) {
            Canvas(modifier = Modifier.fillMaxWidth().height(192.dp)) {
                // Whole pixels per module, so no seams between them.
                val cell = floor(minOf(size.width, size.height) / matrix.width).coerceAtLeast(1f)
                val left = floor((size.width - cell * matrix.width) / 2)
                val top = floor((size.height - cell * matrix.height) / 2)
                for (y in 0 until matrix.height) {
                    for (x in 0 until matrix.width) {
                        if (matrix[x, y]) {
                            drawRect(Color.Black, Offset(left + x * cell, top + y * cell), Size(cell, cell))
                        }
                    }
                }
            }
        }
    }
}
