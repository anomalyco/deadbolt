package com.anomaly.deadbolt

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.fragment.app.FragmentActivity
import com.anomaly.deadbolt.ui.DeadboltRoot
import com.anomaly.deadbolt.ui.theme.DeadboltTheme

class MainActivity : FragmentActivity() {

    private val controller
        get() = (application as DeadboltApplication).controller

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Passwords, Add device codes and the recovery kit stay out of
        // screenshots and the Recents thumbnail.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        // An otpauth: or dbjoin1: link that launched the app; once, not again on recreation.
        if (savedInstanceState == null) intent?.let(::consumeLink)
        setContent {
            DeadboltTheme {
                DeadboltRoot(controller = controller, activity = this)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        consumeLink(intent)
        setIntent(intent)
    }

    /**
     * Hands a link to the controller once, then drops it from the intent so
     * the otpauth: secret isn't kept in Recents or handled again on a relaunch
     * from there.
     */
    private fun consumeLink(intent: Intent) {
        if ((intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) == 0) {
            intent.dataString?.let { controller.handleIncomingUri(it) }
        }
        intent.data = null
    }

    override fun onResume() {
        super.onResume()
        controller.refreshItems()
        controller.onAppForegrounded()
    }

    // Revealed secrets hide as soon as the app leaves the foreground or shows in the app switcher.
    override fun onPause() {
        super.onPause()
        controller.onAppBackgrounded()
    }

    override fun onStop() {
        super.onStop()
        controller.onAppBackgrounded()
    }
}