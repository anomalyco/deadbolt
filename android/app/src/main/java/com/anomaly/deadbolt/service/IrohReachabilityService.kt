package com.anomaly.deadbolt.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.anomaly.deadbolt.DeadboltApplication
import com.anomaly.deadbolt.MainActivity
import com.anomaly.deadbolt.R

/**
 * Keeps the process (and so the iroh socket owned by the unlocked session)
 * alive while waiting for cross-device "deadbolt ask" approvals. Android
 * suspends background sockets aggressively; a dataSync foreground service
 * with a low-importance notification is the clean way to stay reachable.
 */
class IrohReachabilityService : Service() {

    override fun onCreate() {
        super.onCreate()
        createChannel()
        running = true
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            buildNotification(statusText),
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            } else {
                0
            },
        )
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, ACTION_UPDATE -> {
                intent.getStringExtra(EXTRA_TEXT)?.let {
                    statusText = it
                    notify(buildNotification(it))
                }
            }
        }
        // Without an unlocked session a restarted service has nothing to keep reachable.
        return START_NOT_STICKY
    }

    // Android 15 caps dataSync foreground services at six hours a day.
    override fun onTimeout(startId: Int, fgsType: Int) {
        (application as DeadboltApplication).controller.onReachabilityTimeout()
        stopSelf()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        running = false
        super.onDestroy()
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            if (manager.getNotificationChannel(CHANNEL_ID) == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.reachability_channel),
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = "Reachable over iroh while awaiting approvals"
                    setShowBadge(false)
                }
                manager.createNotificationChannel(channel)
            }
        }
    }

    private fun buildNotification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_deadbolt)
            .setContentTitle(getString(R.string.reachability_title))
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .setSilent(true)
            .setShowWhen(false)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    private fun notify(notification: Notification) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.notify(NOTIFICATION_ID, notification)
    }

    companion object {
        private const val CHANNEL_ID = "deadbolt_reachability"
        private const val NOTIFICATION_ID = 42
        const val ACTION_START = "com.anomaly.deadbolt.reachability.START"
        const val ACTION_UPDATE = "com.anomaly.deadbolt.reachability.UPDATE"
        const val ACTION_STOP = "com.anomaly.deadbolt.reachability.STOP"
        const val EXTRA_TEXT = "text"

        @Volatile
        var running: Boolean = false
            private set

        private var statusText: String = "Waiting for cross-device approvals"

        fun start(context: Context, text: String = "Waiting for cross-device approvals") {
            statusText = text
            running = true
            ContextCompat.startForegroundService(
                context,
                Intent(context, IrohReachabilityService::class.java)
                    .setAction(ACTION_START)
                    .putExtra(EXTRA_TEXT, text),
            )
        }

        fun update(context: Context, text: String) {
            statusText = text
            if (!running) return
            context.startService(
                Intent(context, IrohReachabilityService::class.java)
                    .setAction(ACTION_UPDATE)
                    .putExtra(EXTRA_TEXT, text),
            )
        }

        fun stop(context: Context) {
            running = false
            context.stopService(Intent(context, IrohReachabilityService::class.java))
        }
    }
}
