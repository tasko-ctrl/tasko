package com.taskoworkspace.desktop

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.webkit.CookieManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Best-effort background check used while Tasko is not open.
 * WorkManager executes this roughly every 15 minutes (Android may delay it in Doze).
 * It reuses the existing authenticated WebView session cookie and never stores the
 * cookie in plain SharedPreferences.
 */
class ActivityCheckWorker(
    appContext: Context,
    params: WorkerParameters
) : Worker(appContext, params) {
    companion object {
        const val BASE_URL = "https://taskoworkspace.up.railway.app"
        const val CHANNEL_ID = "tasko_activity"
        const val WORK_NAME = "tasko-activity-check"
        private const val PREFS = "tasko_background"
        private const val LAST_UNREAD = "last_unread_count"
    }

    override fun doWork(): Result {
        return try {
            val cookie = readWebViewCookie() ?: return Result.success()
            // The user's in-app notification toggle mirrors into this lightweight cookie.
            if (!cookie.contains("tasko_bg_notifications=1")) return Result.success()
            val connection = URL("$BASE_URL/api/notifications/count").openConnection() as HttpURLConnection
            connection.connectTimeout = 15000
            connection.readTimeout = 15000
            connection.requestMethod = "GET"
            connection.setRequestProperty("Cookie", cookie)
            connection.setRequestProperty("Accept", "application/json")
            connection.setRequestProperty("User-Agent", "Tasko-Android-Background/1.0")
            try {
                val code = connection.responseCode
                if (code == 401 || code == 403) return Result.success()
                if (code !in 200..299) return Result.retry()
                val body = connection.inputStream.bufferedReader().use { it.readText() }
                val unread = JSONObject(body).optInt("unread_count", 0)
                val prefs = applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                val previous = prefs.getInt(LAST_UNREAD, -1)
                prefs.edit().putInt(LAST_UNREAD, unread).apply()
                // First run establishes a baseline so old unread items do not spam.
                if (previous >= 0 && unread > previous) showNotification(unread)
            } finally {
                connection.disconnect()
            }
            Result.success()
        } catch (err: Exception) {
            Result.retry()
        }
    }

    private fun readWebViewCookie(): String? {
        // WebView's cookie store must be touched on the main looper.
        var cookie: String? = null
        val latch = CountDownLatch(1)
        Handler(Looper.getMainLooper()).post {
            try {
                cookie = CookieManager.getInstance().getCookie("$BASE_URL/")
            } catch (_: Exception) {
                cookie = null
            } finally {
                latch.countDown()
            }
        }
        latch.await(3, TimeUnit.SECONDS)
        return cookie
    }

    private fun showNotification(unread: Int) {
        val manager = NotificationManagerCompat.from(applicationContext)
        if (!manager.areNotificationsEnabled()) return
        ensureChannel()
        val intent = Intent(applicationContext, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            applicationContext, 0, intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val text = if (unread == 1) {
            "You have a new update in your workspace."
        } else {
            "You have $unread unread updates in your workspace."
        }
        val notification = NotificationCompat.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("Tasko Workspace")
            .setContentText(text)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .build()
        try {
            manager.notify(41001, notification)
        } catch (err: SecurityException) {
            // Android 13+ permission was not granted; the in-app permission toggle will ask again.
        }
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            if (manager.getNotificationChannel(CHANNEL_ID) == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID, "Tasko activity", NotificationManager.IMPORTANCE_DEFAULT
                ).apply { description = "New activity in your Tasko workspace" }
                manager.createNotificationChannel(channel)
            }
        }
    }
}

fun scheduleActivityCheck(context: Context) {
    val constraints = Constraints.Builder()
        .setRequiredNetworkType(NetworkType.CONNECTED)
        .build()
    val request = PeriodicWorkRequestBuilder<ActivityCheckWorker>(15, TimeUnit.MINUTES)
        .setConstraints(constraints)
        .build()
    WorkManager.getInstance(context).enqueueUniquePeriodicWork(
        ActivityCheckWorker.WORK_NAME,
        ExistingPeriodicWorkPolicy.UPDATE,
        request
    )
}
