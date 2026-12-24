package ir.reyden.vex

import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandClientHandler
import io.nekohasekai.libbox.CommandClientOptions
import io.nekohasekai.libbox.Connection
import io.nekohasekai.libbox.ConnectionEvents
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LogIterator
import io.nekohasekai.libbox.OutboundGroupItemIterator
import io.nekohasekai.libbox.OutboundGroupIterator
import io.nekohasekai.libbox.StatusMessage
import io.nekohasekai.libbox.StringIterator
import org.json.JSONArray
import org.json.JSONObject

/** Hands one session's traffic, connections and log to Rust. It opens no port. */
class Reader(private val session: Long) : CommandClientHandler {
    private val connections = Libbox.newConnections()

    /** Closed connections already handed on. libbox lists them for five more minutes. */
    private var closed = setOf<String>()

    private val client = CommandClient(
        this,
        CommandClientOptions().apply {
            addCommand(Libbox.CommandStatus)
            addCommand(Libbox.CommandConnections)
            addCommand(Libbox.CommandLog)
            statusInterval = 1_000_000_000 // A second, in nanoseconds.
        },
    )

    fun open() = client.connect()

    fun close() {
        try {
            client.disconnect()
        } catch (_: Exception) {
            // It was not connected any more.
        }
    }

    override fun writeStatus(status: StatusMessage) {
        if (status.trafficAvailable) Bridge.onTraffic(session, status.uplink, status.downlink)
    }

    /** Each closed connection goes to Rust once more, with its last bytes. */
    override fun writeConnectionEvents(events: ConnectionEvents) {
        connections.applyEvents(events)
        connections.filterState(Libbox.ConnectionStateAll.toInt())
        val list = JSONArray()
        val listed = mutableSetOf<String>()
        val all = connections.iterator()
        while (all.hasNext()) {
            val connection = all.next()
            if (connection.closedAt != 0L) {
                listed += connection.id
                if (connection.id in closed) continue
            }
            list.put(connection.toJson())
        }
        closed = listed
        Bridge.onConnections(session, JSONObject().put("connections", list).toString())
    }

    private fun Connection.toJson() = JSONObject()
        .put("id", id)
        .put("upload", uplinkTotal)
        .put("download", downlinkTotal)
        .put("chains", JSONArray(chain().toList()))
        .put(
            "metadata",
            JSONObject()
                .put("processPath", processInfo?.packageNames().toList().firstOrNull().orEmpty())
                .put("type", "$inboundType/$inbound"),
        )

    override fun writeLogs(messages: LogIterator) {
        while (messages.hasNext()) Bridge.onLog(session, messages.next().message.replace(COLOURS, ""))
    }

    override fun connected() {}

    override fun disconnected(message: String?) {}

    override fun clearLogs() {}

    override fun setDefaultLogLevel(level: Int) {}

    override fun writeGroups(groups: OutboundGroupIterator?) {}

    override fun writeOutbounds(outbounds: OutboundGroupItemIterator?) {}

    override fun initializeClashMode(modes: StringIterator?, current: String?) {}

    override fun updateClashMode(mode: String?) {}

    private companion object {
        val COLOURS = Regex("\u001b\\[[0-9;]*m")
    }
}
