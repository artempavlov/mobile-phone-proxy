package com.stepanic.mobilephoneproxy

import android.net.Network
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

internal class Socks5Handler(
    private val client: Socket,
    private val outbound: OutboundNetwork,
    private val clientNetwork: () -> Network?,
    input: InputStream,
    private val output: OutputStream,
) {
    private val input = DataInputStream(input)

    fun run(relay: (Socket) -> Unit) {
        client.soTimeout = TIMEOUT_MS
        input.readUnsignedByte() // version, checked by the dispatcher
        val methods = ByteArray(input.readUnsignedByte()).also(input::readFully)
        val noAuth = 0.toByte() in methods
        output.write(byteArrayOf(5, if (noAuth) 0 else 0xff.toByte()))
        output.flush()
        if (!noAuth) return

        val version = input.readUnsignedByte()
        val command = input.readUnsignedByte()
        val reserved = input.readUnsignedByte()
        if (version != 5 || reserved != 0) return reply(1)
        if (command != 1 && command != 3) return reply(7)
        val destination = readAddress(input) ?: return reply(8)
        client.soTimeout = 0
        if (command == 1) connect(destination, relay)
        else associate(destination)
    }

    private fun connect(destination: Address, relay: (Socket) -> Unit) {
        if (destination.port == 0) return reply(1)
        val remote = try {
            outbound.connect(destination::resolve)
        } catch (error: IOException) {
            ProxyState.log("SOCKS5 CONNECT failed (${destination.host}:${destination.port}): ${error.message}")
            return reply(when (error) {
                is NoRouteToHostException -> 3
                is UnknownHostException, is SocketTimeoutException -> 4
                is ConnectException -> 5
                else -> 1
            })
        }
        remote.use { upstream ->
            upstream.tcpNoDelay = true
            reply(0, upstream.localSocketAddress as InetSocketAddress)
            relay(upstream)
        }
    }

    private fun associate(destination: Address) {
        // Always restrict ingress to the TCP peer. A supplied port further
        // restricts ingress; with port 0, the first valid datagram pins it.
        val peer = AtomicReference(
            destination.port.takeIf { it != 0 }?.let { InetSocketAddress(client.inetAddress, it) }
        )
        DatagramSocket(null).use { local ->
            DatagramSocket(null).use { upstream ->
                val network = try {
                    // Reply on the ingress network even if the default route
                    // to the client's subnet points through a VPN.
                    try {
                        clientNetwork()?.bindSocket(local)
                    } catch (error: IOException) {
                        ProxyState.log("SOCKS5 UDP relay could not bind to client network: ${error.message}")
                    }
                    local.bind(InetSocketAddress(client.localAddress, 0))
                    val network = outbound.bind { it.bindSocket(upstream) }
                    upstream.bind(InetSocketAddress(0))
                    network
                } catch (error: IOException) {
                    ProxyState.log("SOCKS5 UDP relay setup failed: ${error.message}")
                    return reply(1)
                }
                val targets = mutableSetOf<InetSocketAddress>()
                reply(0, local.localSocketAddress as InetSocketAddress)
                thread(isDaemon = true, name = "socks-udp-up") {
                    receive(local) { packet ->
                        val source = packet.socketAddress as InetSocketAddress
                        if (source.address != client.inetAddress) return@receive
                        if (peer.get()?.let { it != source } == true) return@receive
                        val data = parseDatagram(packet) ?: return@receive
                        peer.compareAndSet(null, source)
                        val target = data.first.resolve(network)
                        synchronized(targets) {
                            if (targets.size >= MAX_TARGETS && target !in targets) return@receive
                            targets.add(target)
                        }
                        upstream.send(DatagramPacket(data.second, data.second.size, target))
                        ProxyState.recordUp(data.second.size)
                    }
                }
                thread(isDaemon = true, name = "socks-udp-down") {
                    receive(upstream) { packet ->
                        val target = packet.socketAddress as InetSocketAddress
                        val destinationPeer = peer.get() ?: return@receive
                        if (!synchronized(targets) { target in targets }) return@receive
                        val data = byteArrayOf(0, 0, 0) + encodeAddress(target) +
                            packet.data.copyOf(packet.length)
                        if (data.size > MAX_DATAGRAM) return@receive
                        local.send(DatagramPacket(data, data.size, destinationPeer))
                        ProxyState.recordDown(packet.length)
                    }
                }
                // The control TCP connection owns both UDP sockets.
                while (input.read() != -1) { /* discard unexpected control data */ }
            }
        }
    }

    private fun receive(socket: DatagramSocket, handle: (DatagramPacket) -> Unit) {
        val packet = DatagramPacket(ByteArray(65_535), 65_535)
        while (!socket.isClosed) {
            packet.length = packet.data.size
            try {
                socket.receive(packet)
            } catch (_: IOException) {
                return
            }
            try {
                handle(packet)
            } catch (_: IOException) {
                // A malformed datagram or unreachable target does not end the association.
            }
        }
    }

    private fun parseDatagram(packet: DatagramPacket): Pair<Address, ByteArray>? {
        val data = DataInputStream(ByteArrayInputStream(packet.data, 0, packet.length))
        // RSV and FRAG must all be zero; SOCKS fragmentation is optional.
        if (data.readUnsignedShort() != 0 || data.readUnsignedByte() != 0) return null
        val destination = readAddress(data) ?: return null
        if (destination.port == 0) return null
        return destination to ByteArray(data.available()).also(data::readFully)
    }

    private fun reply(code: Int, bound: InetSocketAddress? = null) {
        val address = bound?.let(::encodeAddress) ?: byteArrayOf(1, 0, 0, 0, 0, 0, 0)
        output.write(byteArrayOf(5, code.toByte(), 0) + address)
        output.flush()
    }

    private data class Address(val host: String, val ip: InetAddress?, val port: Int) {
        fun resolve(network: Network?): InetSocketAddress =
            ip?.let { InetSocketAddress(it, port) } ?: OutboundNetwork.resolve(host, port, network)
    }

    private fun readAddress(data: DataInputStream): Address? {
        val type = data.readUnsignedByte()
        val length = when (type) {
            1 -> 4
            3 -> data.readUnsignedByte()
            4 -> 16
            else -> return null
        }
        val bytes = ByteArray(length).also(data::readFully)
        val port = data.readUnsignedShort()
        if (type == 3) {
            if (bytes.isEmpty() || bytes.any { it.toInt() !in 33..126 }) return null
            return Address(String(bytes, Charsets.US_ASCII), null, port)
        }
        val ip = InetAddress.getByAddress(bytes)
        return Address(ip.hostAddress.orEmpty(), ip, port)
    }

    private fun encodeAddress(endpoint: InetSocketAddress): ByteArray {
        val ip = endpoint.address.address
        return byteArrayOf(if (ip.size == 4) 1 else 4) + ip +
            byteArrayOf((endpoint.port shr 8).toByte(), endpoint.port.toByte())
    }

    private companion object {
        const val TIMEOUT_MS = 15_000
        const val MAX_TARGETS = 256
        const val MAX_DATAGRAM = 65_507
    }
}
