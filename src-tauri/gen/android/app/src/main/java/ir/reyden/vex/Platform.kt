package ir.reyden.vex

import android.content.Context
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.os.CancellationSignal
import android.os.Handler
import android.os.HandlerThread
import android.os.Process
import android.system.ErrnoException
import android.system.OsConstants
import io.nekohasekai.libbox.BridgeOptions
import io.nekohasekai.libbox.BridgeSession
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.ExchangeContext
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.NetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.InterfaceAddress
import java.net.SocketException
import java.util.concurrent.CompletableFuture

/** What sing-box asks Android for. The VPN itself is the service's. */
class Platform(
    private val context: Context,
    private val open: (TunOptions) -> Int,
    private val protect: (Int) -> Boolean,
) : PlatformInterface, LocalDNSTransport {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)

    @Volatile
    private var tunnel = ""

    override fun openTun(options: TunOptions): Int = open(options)

    override fun registerMyInterface(name: String) {
        tunnel = name
    }

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        check(protect(fd)) { "a connection could not be kept out of the VPN" }
    }

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int,
    ): ConnectionOwner {
        val uid = connectivity.getConnectionOwnerUid(
            ipProtocol,
            InetSocketAddress(sourceAddress, sourcePort),
            InetSocketAddress(destinationAddress, destinationPort),
        )
        check(uid != Process.INVALID_UID) { "no app owns the connection" }
        val packages = context.packageManager.getPackagesForUid(uid).orEmpty().toList()
        return ConnectionOwner().apply {
            userId = uid
            setAndroidPackageNames(Strings(packages))
        }
    }

    // The default network, which is the one under the VPN since Vex is outside it.

    private val watcher = Handler(HandlerThread("network").apply { start() }.looper)
    private var watching: Watching? = null

    /** Runs on the watcher thread only, so the newest result wins. */
    private inner class Watching(val listener: InterfaceUpdateListener) : ConnectivityManager.NetworkCallback() {
        var network: Network? = null

        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = tell(network)

        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = tell(network)

        override fun onLost(network: Network) = tell(null)

        fun tell(network: Network?) {
            this.network = network
            val capabilities = network?.let(connectivity::getNetworkCapabilities)
            val name = network?.let(connectivity::getLinkProperties)?.interfaceName
            val index = try {
                name?.let(java.net.NetworkInterface::getByName)?.index
            } catch (_: SocketException) {
                null
            }
            if (index == null || capabilities == null || capabilities.isVpn) {
                listener.updateDefaultInterface("", -1, false, false)
            } else {
                listener.updateDefaultInterface(name, index, capabilities.isMetered, false)
            }
        }
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        val told = CompletableFuture<Unit>()
        watcher.post {
            watching?.let(connectivity::unregisterNetworkCallback)
            val new = Watching(listener)
            watching = new
            // sing-box must know the network before its first connection.
            new.tell(connectivity.activeNetwork)
            connectivity.registerDefaultNetworkCallback(new, watcher)
            told.complete(Unit)
        }
        told.get()
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener?) {
        watcher.post {
            watching?.let(connectivity::unregisterNetworkCallback)
            watching = null
        }
    }

    fun close() {
        closeDefaultInterfaceMonitor(null)
        watcher.looper.quitSafely()
    }

    @Suppress("DEPRECATION") // The new way only watches, and this is one look.
    override fun getInterfaces(): NetworkInterfaceIterator {
        val devices = java.net.NetworkInterface.getNetworkInterfaces()?.toList().orEmpty().associateBy { it.name }
        val found = connectivity.allNetworks.mapNotNull { network ->
            val properties = connectivity.getLinkProperties(network) ?: return@mapNotNull null
            val capabilities = connectivity.getNetworkCapabilities(network) ?: return@mapNotNull null
            val device = devices[properties.interfaceName] ?: return@mapNotNull null
            if (capabilities.isVpn || device.name == tunnel) return@mapNotNull null
            NetworkInterface().apply {
                name = device.name
                index = device.index
                try {
                    mtu = device.mtu
                } catch (_: SocketException) {
                    // Gone in the meantime; it stays 0, for unknown.
                }
                type = when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                flags = device.linkFlags(capabilities)
                metered = capabilities.isMetered
                addresses = Strings(device.interfaceAddresses.map { it.prefix() })
                dnsServer = Strings(properties.dnsServers.mapNotNull { it.hostAddress })
                gateway = Strings(properties.routes.filter { it.isDefaultRoute }.mapNotNull { it.gateway?.hostAddress })
            }
        }
        return Interfaces(found)
    }

    // DNS of the network under the VPN, for the servers' own names.

    override fun localDNSTransport(): LocalDNSTransport = this

    override fun raw(): Boolean = true

    override fun exchange(ctx: ExchangeContext, message: ByteArray) {
        val network = connectivity.activeNetwork
        val done = CompletableFuture<Unit>()
        val cancel = CancellationSignal()
        ctx.onCancel {
            cancel.cancel()
            done.complete(Unit)
        }
        DnsResolver.getInstance().rawQuery(
            network,
            message,
            DnsResolver.FLAG_EMPTY,
            Runnable::run,
            cancel,
            object : DnsResolver.Callback<ByteArray> {
                override fun onAnswer(answer: ByteArray, rcode: Int) {
                    if (rcode == 0) ctx.rawSuccess(answer) else ctx.errorCode(rcode)
                    done.complete(Unit)
                }

                override fun onError(error: DnsResolver.DnsException) {
                    val cause = error.cause
                    if (cause is ErrnoException) {
                        ctx.errnoCode(cause.errno)
                        done.complete(Unit)
                    } else {
                        done.completeExceptionally(error)
                    }
                }
            },
        )
        done.get()
    }

    override fun lookup(ctx: ExchangeContext, network: String, domain: String) = unused()

    override fun clearDNSCache() {}

    override fun sendNotification(notification: Notification) {}

    override fun cancelNotification(identifier: String, typeID: Int) {}

    override fun underNetworkExtension(): Boolean = false

    override fun underAppStore(): Boolean = false

    override fun includeAllNetworks(): Boolean = false

    override fun readWIFIState(): WIFIState? = null

    override fun startNeighborMonitor(listener: NeighborUpdateListener?) {}

    override fun closeNeighborMonitor(listener: NeighborUpdateListener?) {}

    override fun usePlatformShell(): Boolean = false

    override fun checkPlatformShell() = unused()

    override fun openShellSession(
        user: PlatformUser?,
        command: String?,
        environ: StringIterator?,
        term: String?,
        rows: Int,
        cols: Int,
    ): ShellSession = unused()

    override fun lookupUser(username: String?): PlatformUser = unused()

    override fun lookupSFTPServer(): String = unused()

    override fun readSystemSSHHostKey(): String = unused()

    override fun tailscaleHostname(): String = ""

    override fun usePlatformBridge(): Boolean = false

    override fun createBridge(options: BridgeOptions?): BridgeSession = unused()

    private fun unused(): Nothing = throw UnsupportedOperationException("not part of Vex")
}

private val NetworkCapabilities.isVpn get() = hasTransport(NetworkCapabilities.TRANSPORT_VPN)

private val NetworkCapabilities.isMetered get() = !hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)

/** As Linux writes them. */
private fun java.net.NetworkInterface.linkFlags(capabilities: NetworkCapabilities): Int {
    var flags = 0
    if (capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
        flags = flags or OsConstants.IFF_UP or OsConstants.IFF_RUNNING
    }
    if (isLoopback) flags = flags or OsConstants.IFF_LOOPBACK
    if (isPointToPoint) flags = flags or OsConstants.IFF_POINTOPOINT
    if (supportsMulticast()) flags = flags or OsConstants.IFF_MULTICAST
    return flags
}

/** Without the `%wlan0` of a link-local address, which would end the process in libbox. */
private fun InterfaceAddress.prefix(): String {
    val address = address.let { if (it is Inet6Address) Inet6Address.getByAddress(it.address) else it }
    return "${address.hostAddress}/$networkPrefixLength"
}

class Strings(private val list: List<String>) : StringIterator {
    private var next = 0

    override fun hasNext(): Boolean = next < list.size

    override fun len(): Int = list.size

    override fun next(): String = list[next++]
}

private class Interfaces(list: List<NetworkInterface>) : NetworkInterfaceIterator {
    private val list = list.iterator()

    override fun hasNext(): Boolean = list.hasNext()

    override fun next(): NetworkInterface = list.next()
}

fun StringIterator?.toList(): List<String> = buildList {
    while (this@toList?.hasNext() == true) add(this@toList.next())
}
