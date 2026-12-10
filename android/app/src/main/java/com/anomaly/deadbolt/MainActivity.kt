package com.anomaly.deadbolt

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
        setContent {
            DeadboltTheme {
                DeadboltRoot(controller = controller, activity = this)
            }
        }
    }

    override fun onResume() {
        super.onResume()
        controller.refreshItems()
    }
}
