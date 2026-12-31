package com.anomaly.deadbolt.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import com.google.android.gms.common.ConnectionResult
import com.google.android.gms.common.GoogleApiAvailability
import com.google.android.gms.common.moduleinstall.ModuleInstall
import com.google.android.gms.common.moduleinstall.ModuleInstallRequest
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning

/** Whether Google's code scanner can run here; asks Play services to fetch it ahead of the first scan. */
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
