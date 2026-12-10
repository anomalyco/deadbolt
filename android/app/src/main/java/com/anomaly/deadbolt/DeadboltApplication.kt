package com.anomaly.deadbolt

import android.app.Application
import com.anomaly.deadbolt.state.VaultController

class DeadboltApplication : Application() {
    val controller: VaultController by lazy { VaultController(this) }
}
