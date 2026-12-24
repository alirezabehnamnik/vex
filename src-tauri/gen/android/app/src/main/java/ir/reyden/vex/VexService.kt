package ir.reyden.vex

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import go.Seq
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.RoutePrefixIterator
import io.nekohasekai.libbox.SetupOptions
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import java.io.File
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** What the notification says. The texts are in the user's language. */
class Shown(val status: String, val title: String, val server: String, val action: String)

/** Android keeps the process while the service is in the foreground, so Xray lives with it. */
class VexService : VpnService(), CommandServerHandler {
    private var lastStart = 0

    // Guarded by `this`, except that sing-box calls back while `open` waits for it.
    @Volatile
    private var session = 0L
    private var platform: Platform? = null
    private var server: CommandServer? = null
    private var reader: Reader? = null

    @Volatile
    private var tunnel: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStart = startId
        // Android ends the app if this comes late.
        ServiceCompat.startForeground(this, NOTIFICATION, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        synchronized(lock) {
            instance = this
            waiting?.complete(this)
            waiting = null
        }
        val action = intent?.action
        thread(name = "start") {
            when (action) {
                OPEN -> {}
                DISCONNECT -> Bridge.disconnect()
                // The tile, or Android's always-on setting. There may be no screen, and nobody to ask.
                else -> {
                    val failure = Bridge.start(applicationContext)
                    if (failure == null) Bridge.connectLast() else Log.e(TAG, "could not load the data: $failure")
                }
            }
            main.post(::finishIfIdle)
        }
        return START_NOT_STICKY
    }

    /** Another VPN app took over, or the user turned Vex off in Android's settings. */
    override fun onRevoke() {
        thread(name = "revoked") { Bridge.onStopped(synchronized(this) { session }, null) }
    }

    override fun onDestroy() {
        synchronized(lock) { if (instance === this) instance = null }
        thread(name = "destroyed") {
            val ended = synchronized(this) { session.also { end() } }
            if (ended != 0L) Bridge.onStopped(ended, null)
        }
        super.onDestroy()
    }

    /** Starts sing-box in the place of what runs. Returns once the VPN is open. */
    @Synchronized
    fun open(session: Long, config: String) {
        this.session = session
        reader?.close()
        reader = null
        try {
            setUp(applicationContext)
            val server = server ?: start()
            try {
                server.startOrReloadService(config, OverrideOptions())
            } finally {
                config(this).delete()
            }
            reader = Reader(session).apply { open() }
        } catch (failure: Exception) {
            end()
            throw failure
        }
    }

    private fun start(): CommandServer {
        val platform = Platform(applicationContext, ::openTunnel, ::protect).also { platform = it }
        return CommandServer(this, platform).also {
            server = it
            it.start()
        }
    }

    /** Does nothing if a newer session has taken over. */
    @Synchronized
    private fun close(session: Long) {
        if (this.session == session) end()
    }

    private fun end() {
        session = 0
        reader?.close()
        reader = null
        server?.let {
            try {
                it.closeService()
            } catch (failure: Exception) {
                Log.w(TAG, "closing the engine", failure)
            }
        }
        tunnel?.close()
        tunnel = null
        server?.close()
        server = null
        platform?.close()
        platform = null
    }

    private fun openTunnel(options: TunOptions): Int {
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(options.mtu)
            // Android asks the network under it whether it costs money.
            .setMetered(false)
            .setConfigureIntent(screen())
        options.inet4Address.each(builder::addAddress)
        options.inet6Address.each(builder::addAddress)
        if (options.autoRoute) {
            if (options.dnsMode.value != Libbox.DNSModeDisabled) {
                options.dnsServerAddress.toList().forEach(builder::addDnsServer)
            }
            options.inet4RouteRange.each(builder::addRoute)
            options.inet6RouteRange.each(builder::addRoute)
        }
        // Android takes one of the two lists, and refuses apps that are not installed.
        val only = options.includePackage.toList().filter { installed(it) { builder.addAllowedApplication(it) } }
        if (only.isEmpty()) {
            (options.excludePackage.toList() + packageName).distinct()
                .forEach { installed(it) { builder.addDisallowedApplication(it) } }
        }
        val opened = builder.establish() ?: error("Android did not allow the VPN")
        // The old one goes after the new one is there, so nothing passes between them.
        tunnel.also { tunnel = opened }?.close()
        return opened.fd
    }

    private fun installed(name: String, use: () -> Unit): Boolean = try {
        use()
        true
    } catch (_: PackageManager.NameNotFoundException) {
        Log.i(TAG, "a rule names an app that is not installed")
        false
    }

    private fun RoutePrefixIterator.each(use: (String, Int) -> Any) {
        while (hasNext()) next().let { use(it.address(), it.prefix()) }
    }

    override fun serviceStop() {
        val ended = session
        thread(name = "stopped") { Bridge.onStopped(ended, "sing-box stopped") }
    }

    override fun serviceReload() = throw UnsupportedOperationException("not part of Vex")

    override fun getSystemProxyStatus() = SystemProxyStatus()

    override fun setSystemProxyEnabled(enabled: Boolean) {}

    override fun writeDebugMessage(message: String?) {}

    override fun triggerNativeCrash() {}

    override fun connectSSHAgent(): Int = throw UnsupportedOperationException("not part of Vex")

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        // Some phones hide icons of quiet channels, and an app cannot raise a channel's importance later, hence a new channel.
        manager.deleteNotificationChannel(QUIET_CHANNEL)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.channel), NotificationManager.IMPORTANCE_DEFAULT).apply {
                setSound(null, null)
                enableVibration(false)
                enableLights(false)
                setShowBadge(false)
            },
        )
        val builder = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setColor(getColor(R.color.icon_background))
            .setContentTitle(shown?.title ?: getString(R.string.app_name))
            .setContentText(shown?.server)
            .setContentIntent(screen())
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
        shown?.let {
            val disconnect = Intent(this, VexService::class.java).setAction(DISCONNECT)
            builder.addAction(0, it.action, PendingIntent.getService(this, 0, disconnect, PendingIntent.FLAG_IMMUTABLE))
        }
        return builder.build()
    }

    private fun screen(): PendingIntent =
        PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    private fun finishIfIdle() {
        synchronized(lock) {
            if (busy()) return
            if (instance === this) instance = null
        }
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        // Not if a newer start is on its way.
        stopSelf(lastStart)
    }

    companion object {
        private const val TAG = "Vex"
        private const val CHANNEL = "connection"
        private const val QUIET_CHANNEL = "vpn"
        private const val NOTIFICATION = 1
        private const val OPEN = "ir.reyden.vex.OPEN"
        private const val DISCONNECT = "ir.reyden.vex.DISCONNECT"

        private val main = Handler(Looper.getMainLooper())

        private val lock = Any()
        private var instance: VexService? = null
        private var waiting: CompletableFuture<VexService>? = null

        @Volatile
        var shown: Shown? = null
            private set

        private var isSetUp = false

        fun busy() = shown?.status == "connected" || shown?.status == "connecting"

        /** The service, started if need be. Not for the main thread, which starts it. */
        fun running(context: Context): VexService {
            val started = synchronized(lock) {
                instance?.let { return it }
                CompletableFuture<VexService>().also { waiting = it }
            }
            context.startForegroundService(Intent(context, VexService::class.java).setAction(OPEN))
            return started.get(10, TimeUnit.SECONDS)
        }

        /** Connects to the server used last, also when nothing of Vex runs yet. */
        fun connectLast(context: Context) {
            context.startForegroundService(Intent(context, VexService::class.java))
        }

        /** Keeps a test connection out of the VPN; only matters where Android blocks traffic no VPN carries. */
        fun protectIfOpen(socket: Int) {
            synchronized(lock) { instance }?.protect(socket)
        }

        fun close(session: Long) {
            synchronized(lock) { instance }?.close(session)
        }

        fun show(new: Shown) {
            synchronized(lock) { shown = new }
            main.post {
                VexTile.refresh()
                val service = synchronized(lock) { instance } ?: return@post
                if (busy()) {
                    service.getSystemService(NotificationManager::class.java)
                        .notify(NOTIFICATION, service.notification())
                } else {
                    service.finishIfIdle()
                }
            }
        }

        /** libbox writes what it runs here, with the servers' passwords, and only reads it for a crash report. */
        fun config(context: Context) = File(context.noBackupFilesDir, "configuration.json")

        /** Once per process, before anything else of libbox. */
        @Synchronized
        fun setUp(app: Context) {
            if (isSetUp) return
            // Left by a process that ended in the middle of a start.
            config(app).delete()
            Seq.setContext(app)
            Libbox.setup(
                SetupOptions().apply {
                    basePath = app.noBackupFilesDir.path
                    workingPath = File(app.noBackupFilesDir, "work").path
                    tempPath = app.cacheDir.path
                    fixAndroidStack = true
                    logMaxLines = 3000
                },
            )
            isSetUp = true
        }
    }
}
