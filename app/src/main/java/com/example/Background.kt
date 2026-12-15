package com.example

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.ServiceCompat

/**
 * שומר על האפליקציה פעילה כשהיא ברקע. בלעדיו אנדרואיד מקפיא אותה זמן קצר אחרי יציאה מהמסך:
 * העברות נקטעות והמחשב כבר לא רואה את הטלפון. הלוגיקה עצמה נשארת ב-MainViewModel.
 */
class KeepAliveService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val type = if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE else 0
        runCatching { ServiceCompat.startForeground(this, Notifications.SERVICE_ID, Notifications.service(this, null, 0), type) }
            .onFailure { stopSelf() }
        return START_NOT_STICKY
    }

    /** האפליקציה הוסרה מרשימת האחרונות. */
    override fun onTaskRemoved(rootIntent: Intent?) = stopSelf()

    companion object {
        fun start(context: Context) {
            // אנדרואיד 12+ זורק אם האפליקציה לא בחזית; אז פשוט ממשיכים בלי שירות
            runCatching { androidx.core.content.ContextCompat.startForegroundService(context, Intent(context, KeepAliveService::class.java)) }
        }

        fun stop(context: Context) { context.stopService(Intent(context, KeepAliveService::class.java)) }
    }
}

object Notifications {
    const val SERVICE_ID = 1
    const val ACTION_EXIT = "com.example.EXIT"
    private const val QUIET = "background"
    private const val ALERTS = "messages"

    fun createChannels(context: Context) {
        if (Build.VERSION.SDK_INT < 26) return
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(QUIET, "פעילות ברקע", NotificationManager.IMPORTANCE_LOW))
        manager.createNotificationChannel(NotificationChannel(ALERTS, "הודעות וקבצים", NotificationManager.IMPORTANCE_HIGH))
    }

    private fun open(context: Context, action: String? = null): PendingIntent = PendingIntent.getActivity(
        context, if (action == null) 0 else 1,
        Intent(context, MainActivity::class.java).setAction(action ?: Intent.ACTION_MAIN).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    /** text=null: זמין לקבלה. percent=-1: התקדמות לא ידועה. */
    fun service(context: Context, text: String?, percent: Int): Notification =
        NotificationCompat.Builder(context, QUIET)
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle(text ?: "זמין לקבלת קבצים והודעות")
            .setOngoing(true).setOnlyAlertOnce(true).setSilent(true)
            .setContentIntent(open(context))
            .addAction(0, "יציאה", open(context, ACTION_EXIT))
            .apply { if (text != null) setProgress(100, percent.coerceAtLeast(0), percent < 0) }
            .build()

    fun updateService(context: Context, text: String?, percent: Int) = post(context, SERVICE_ID, service(context, text, percent))

    fun alert(context: Context, key: String, title: String, text: String) = post(context, key.hashCode() or 0x100,
        NotificationCompat.Builder(context, ALERTS)
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentTitle(title).setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_HIGH).setAutoCancel(true)
            .setContentIntent(open(context)).build())

    fun clear(context: Context, key: String) = NotificationManagerCompat.from(context).cancel(key.hashCode() or 0x100)

    private fun post(context: Context, id: Int, n: Notification) {
        try { NotificationManagerCompat.from(context).notify(id, n) } catch (_: SecurityException) { /* המשתמש לא אישר התראות */ }
    }
}

/** בזמן העברה: המעבד וה-Wi-Fi לא נרדמים כשהמסך כבוי. */
class TransferLocks(context: Context) {
    private val wake = (context.getSystemService(Context.POWER_SERVICE) as PowerManager)
        .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "QuickShare:transfer").apply { setReferenceCounted(false) }
    @Suppress("DEPRECATION")
    private val wifi = (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager)
        .createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "QuickShare:transfer").apply { setReferenceCounted(false) }

    fun set(active: Boolean) {
        runCatching {
            if (active) { wake.acquire(60 * 60 * 1000L); wifi.acquire() }
            else { if (wake.isHeld) wake.release(); if (wifi.isHeld) wifi.release() }
        }
    }
}
