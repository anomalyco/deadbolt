package com.anomaly.deadbolt.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.Presentations
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.widget.RemoteViews
import com.anomaly.deadbolt.core.MobileSession
import com.anomaly.deadbolt.crypto.BiometricKeyStore

/**
 * Offers "Unlock Deadbolt" on login forms and never fills a secret itself.
 * Choosing the presentation opens the app's auth activity with the field ids;
 * only that activity, after biometric authentication, may fill.
 *
 * Nothing is stored on save: unauthenticated plaintext submitted by an app is
 * never trusted or persisted.
 */
class DeadboltAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        val parsed = structure?.let { parseAssistStructure(it) }
        val ids = listOfNotNull(parsed?.usernameId, parsed?.passwordId, parsed?.otpId)
        if (parsed == null || ids.isEmpty() || !ready()) {
            callback.onSuccess(null)
            return
        }

        val intent = Intent(ACTION_AUTOFILL_AUTH)
            .setClassName(packageName, AUTH_ACTIVITY)
            .setPackage(packageName)
        parsed.webDomain?.let { intent.putExtra(EXTRA_WEB_DOMAIN, it) }
        parsed.packageName?.let { intent.putExtra(EXTRA_PACKAGE_NAME, it) }
        parsed.usernameId?.let { intent.putExtra(EXTRA_USERNAME_ID, it) }
        parsed.passwordId?.let { intent.putExtra(EXTRA_PASSWORD_ID, it) }
        parsed.otpId?.let { intent.putExtra(EXTRA_OTP_ID, it) }

        // A stable request code keeps one pending intent per form, not one per
        // fill request, and never leaks stale extras into a later request.
        val pending = PendingIntent.getActivity(
            this,
            REQUEST_CODE,
            intent,
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val target = parsed.webDomain ?: parsed.packageName
        val label = target?.let { "Unlock Deadbolt for $it" } ?: "Unlock Deadbolt"
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1)
            .apply { setTextViewText(android.R.id.text1, label) }

        val response = runCatching {
            FillResponse.Builder().apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val presentations = Presentations.Builder()
                        .setMenuPresentation(presentation)
                        .build()
                    setAuthentication(ids.toTypedArray(), pending.intentSender, presentations)
                } else {
                    @Suppress("DEPRECATION")
                    setAuthentication(ids.toTypedArray(), pending.intentSender, presentation)
                }
            }.build()
        }.getOrNull()
        callback.onSuccess(response)
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // Plaintext from an unauthenticated app is never persisted.
        callback.onSuccess()
    }

    /** Biometric unlock is what opens the vaults for AutoFill, so both must be there. */
    private fun ready(): Boolean =
        BiometricKeyStore(this).isEnrolled() &&
            MobileSession.isInitialized(java.io.File(filesDir, "deadbolt2").absolutePath)

    private companion object {
        const val REQUEST_CODE = 0
        const val AUTH_ACTIVITY = "com.anomaly.deadbolt.ui.AutofillAuthActivity"
    }
}
