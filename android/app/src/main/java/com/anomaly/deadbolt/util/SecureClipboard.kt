package com.anomaly.deadbolt.util

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Copies secrets as sensitive clipboard content (Android 13+ hides the preview
 * and keeps it off clipboard sync) and clears it after 30 seconds, unless the
 * user has replaced it in the meantime.
 */
object SecureClipboard {
    const val CLEAR_AFTER_MS = 30_000L

    fun copy(context: Context, text: String, scope: CoroutineScope, clearAfterMs: Long = CLEAR_AFTER_MS) {
        val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("Deadbolt", text)
        if (Build.VERSION.SDK_INT >= 33) {
            val extras = PersistableBundle()
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            clip.description.extras = extras
        }
        manager.setPrimaryClip(clip)

        scope.launch {
            delay(clearAfterMs)
            val current = manager.primaryClip
            val currentText = current?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
            if (currentText == text) {
                if (Build.VERSION.SDK_INT >= 28) {
                    manager.clearPrimaryClip()
                } else {
                    manager.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            }
        }
    }
}
