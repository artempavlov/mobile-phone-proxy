package com.stepanic.mobilephoneproxy

import android.net.Network
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

internal class OutboundNetwork(private val cellular: Network?) {
    // Android can refuse binding to a network that is gone or inaccessible to
    // the app. In that case, keep both DNS and the socket on the default route.
    fun bind(bindSocket: (Network) -> Unit): Network? {
        if (cellular == null) {
            ProxyState.log("Cellular network unavailable; using default route")
            return null
        }
        return try {
            bindSocket(cellular)
            cellular
        } catch (error: IOException) {
            ProxyState.log("Bind to cellular refused (${error.message}); using default route")
            null
        }
    }

    fun connect(destination: (Network?) -> InetSocketAddress): Socket {
        val socket = Socket()
        try {
            val network = bind { it.bindSocket(socket) }
            socket.connect(destination(network), 15_000)
            return socket
        } catch (error: Exception) {
            runCatching { socket.close() }
            throw error
        }
    }

    companion object {
        fun resolve(host: String, port: Int, network: Network?): InetSocketAddress {
            val address = if (network != null) network.getByName(host) else InetAddress.getByName(host)
            return InetSocketAddress(address, port)
        }
    }
}
