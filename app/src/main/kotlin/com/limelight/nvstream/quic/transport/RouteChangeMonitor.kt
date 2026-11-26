package com.limelight.nvstream.quic.transport

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.util.Log
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * Moves live QUIC connections onto the new local address when the device changes networks.
 *
 * <p>A switch between Wi-Fi and mobile data takes the old address away, and a connection still
 * sending from it would only end at its idle timeout. On every change to the default network or
 * to any non-VPN network, each registered transport is asked to follow the current route: once
 * shortly after the change, and once more after the system has finished moving its routes.
 */
internal object RouteChangeMonitor {
    private const val FIRST_CHECK_MILLIS = 300L
    private const val SECOND_CHECK_MILLIS = 1_500L

    private val transports = CopyOnWriteArraySet<NativeQuicTransport>()
    private val scheduler =
        Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "artemis-route-change").apply { isDaemon = true }
        }
    private val pendingChecks = ArrayList<ScheduledFuture<*>>()

    /**
     * Start watching networks for the lifetime of the process.
     */
    fun install(context: Context) {
        val connectivity = context.getSystemService(ConnectivityManager::class.java) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            connectivity.registerDefaultNetworkCallback(changeCallback())
        }
        connectivity.registerNetworkCallback(
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(),
            changeCallback(),
        )
    }

    fun register(transport: NativeQuicTransport) {
        transports.add(transport)
    }

    fun unregister(transport: NativeQuicTransport) {
        transports.remove(transport)
    }

    private fun changeCallback() =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = scheduleChecks()

            override fun onLost(network: Network) = scheduleChecks()

            override fun onLinkPropertiesChanged(
                network: Network,
                linkProperties: LinkProperties,
            ) = scheduleChecks()
        }

    private fun scheduleChecks() {
        synchronized(pendingChecks) {
            pendingChecks.forEach { it.cancel(false) }
            pendingChecks.clear()
            for (delay in longArrayOf(FIRST_CHECK_MILLIS, SECOND_CHECK_MILLIS)) {
                pendingChecks += scheduler.schedule(::followCurrentRoutes, delay, TimeUnit.MILLISECONDS)
            }
        }
    }

    private fun followCurrentRoutes() {
        for (transport in transports) {
            if (transport.followCurrentRoute()) {
                Log.i("Artemis", "QUIC connection moved to the current network route")
            }
        }
    }
}
