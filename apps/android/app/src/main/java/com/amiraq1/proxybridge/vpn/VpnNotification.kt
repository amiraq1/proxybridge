package com.amiraq1.proxybridge.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import com.amiraq1.proxybridge.MainActivity

/** Persistent foreground notification required while the VPN service runs. */
object VpnNotification {
    const val CHANNEL_ID = "proxybridge_vpn"
    const val NOTIFICATION_ID = 1001

    fun build(context: Context, status: VpnStatus): Notification {
        ensureChannel(context)
        val openIntent = PendingIntent.getActivity(
            context,
            0,
            Intent(context, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val text = when (status.state) {
            VpnState.CONNECTED -> "VPN connected"
            VpnState.CONNECTING, VpnState.RECONNECTING -> "VPN connecting…"
            VpnState.STOPPING -> "VPN stopping…"
            else -> "VPN active"
        }
        return NotificationCompat.Builder(context, CHANNEL_ID)
            .setContentTitle("ProxyBridge")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build()
    }

    private fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                "ProxyBridge VPN",
                NotificationManager.IMPORTANCE_LOW,
            ).apply { description = "Shows while the ProxyBridge VPN is active" },
        )
    }
}
