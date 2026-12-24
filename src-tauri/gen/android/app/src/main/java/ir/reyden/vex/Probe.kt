package ir.reyden.vex

import android.content.Context
import android.os.SystemClock
import android.util.Log
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SystemProxyStatus
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.concurrent.thread

/** Tests a server with its own sing-box: no adapter, and the request stays in process. Needs neither the service nor VPN consent. Error texts match probe.rs. */
object Probe : CommandServerHandler {
    private const val TAG = "Vex"

    /** Milliseconds until `url` answers through the server. Blocks. */
    fun latency(context: Context, config: String, url: String, limit: Long): Long {
        VexService.setUp(context)
        val platform = Platform(
            context,
            { error("a test opens no VPN") },
            { socket ->
                VexService.protectIfOpen(socket)
                true
            },
        )
        try {
            // Not started: that would only open its command socket, which is the VPN's.
            val server = CommandServer(this, platform)
            try {
                try {
                    server.startOrReloadService(config, OverrideOptions())
                } finally {
                    // The VPN and other tests write the same file. Each deletes it after its
                    // own start, so the last one leaves nothing.
                    VexService.config(context).delete()
                }
                return request(server, url, limit)
            } finally {
                try {
                    server.closeService()
                } catch (failure: Exception) {
                    Log.w(TAG, "closing a test", failure)
                }
                server.close()
            }
        } finally {
            platform.close()
        }
    }

    private fun request(server: CommandServer, url: String, limit: Long): Long {
        val client = server.newHTTPClient()
        try {
            val request = client.newRequest()
            request.setMethod("GET")
            request.setURL(url)
            val answer = CompletableFuture<Pair<Long, String>>()
            val begun = SystemClock.elapsedRealtime()
            // libbox has no limit for the whole request. Closing the engine ends a late one.
            thread(name = "test") {
                val status = try {
                    request.execute()
                    "HTTP 200"
                } catch (failure: Exception) {
                    // Also how libbox reports every answer but 200.
                    failure.message.orEmpty()
                }
                answer.complete(SystemClock.elapsedRealtime() - begun to status)
            }
            val (taken, status) = try {
                answer.get(limit, TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                error("no answer within ${limit / 1000} s")
            }
            when {
                status.startsWith("HTTP 2") -> return taken
                status.startsWith("HTTP ") ->
                    error("the test address answered ${status.removePrefix("HTTP ").substringBefore(':')}")
                else -> error("could not connect through the server")
            }
        } finally {
            client.close()
        }
    }

    override fun serviceStop() {}

    override fun serviceReload() = throw UnsupportedOperationException("not part of Vex")

    override fun getSystemProxyStatus() = SystemProxyStatus()

    override fun setSystemProxyEnabled(enabled: Boolean) {}

    override fun writeDebugMessage(message: String?) {}

    override fun triggerNativeCrash() {}

    override fun connectSSHAgent(): Int = throw UnsupportedOperationException("not part of Vex")
}
