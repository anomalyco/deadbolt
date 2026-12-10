package com.anomaly.deadbolt.util

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Copies secrets as sensitive clipboard content (Android 13+ hides the preview
 * and keeps it off clipboard sync) and clears it after 30 seconds, unless
 * another copy from this app replaced it in the meantime. Android 10+ hides
 * the clipboard from apps in the background, so the clear can't read it back
 * to check it's still ours.
 */
object SecureClipboard {
    const val CLEAR_AFTER_MS = 30_000L

    private val generation = AtomicLong(0)

    @Volatile
    private var pending = false

    fun copy(context: Context, text: String, scope: CoroutineScope, clearAfterMs: Long = CLEAR_AFTER_MS) {
        val manager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("Deadbolt", text)
        if (Build.VERSION.SDK_INT >= 33) {
            val extras = PersistableBundle()
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            clip.description.extras = extras
        }
        manager.setPrimaryClip(clip)
        val copied = generation.incrementAndGet()
        pending = true

        scope.launch {
            delay(clearAfterMs)
            if (generation.get() == copied) clear(manager)
        }
    }

    /** Clears a secret this app copied that hasn't been cleared yet (on lock). */
    fun clearNow(context: Context) {
        generation.incrementAndGet()
        if (!pending) return
        clear(context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
    }

    private fun clear(manager: ClipboardManager) {
        pending = false
        if (Build.VERSION.SDK_INT >= 28) {
            manager.clearPrimaryClip()
        } else {
            manager.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }
}
