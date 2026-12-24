package ir.reyden.vex

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import kotlin.concurrent.thread

/** Android asks for the state each time the panel opens, so it stays right after the process ends. */
class VexTile : TileService() {
    override fun onStartListening() {
        listening = this
        draw()
        if (!Bridge.started) {
            thread(name = "tile") { if (load()) main.post(::refresh) }
        }
    }

    override fun onStopListening() {
        if (listening === this) listening = null
    }

    override fun onDestroy() {
        if (listening === this) listening = null
        super.onDestroy()
    }

    /** Whoever holds a locked phone can neither open nor close the VPN. */
    override fun onClick() {
        if (isLocked) unlockAndRun(::toggle) else toggle()
    }

    private fun toggle() {
        thread(name = "tile") {
            if (VexService.busy()) {
                Bridge.disconnect()
                return@thread
            }
            val ready = load() && Bridge.hasLast() && VpnService.prepare(this) == null
            main.post { if (ready) connect() else openApp() }
        }
    }

    private fun connect() {
        try {
            VexService.connectLast(this)
        } catch (failure: IllegalStateException) {
            // Android did not let it start from here.
            Log.w(TAG, "the tile could not start the VPN", failure)
            openApp()
        }
    }

    private fun load(): Boolean {
        val failure = Bridge.start(applicationContext) ?: return true
        Log.e(TAG, "could not load the data: $failure")
        return false
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    @Suppress("DEPRECATION")
    private fun openApp() {
        val app = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, app, PendingIntent.FLAG_IMMUTABLE))
        } else {
            startActivityAndCollapse(app)
        }
    }

    private fun draw() {
        val tile = qsTile ?: return
        val now = VexService.shown
        tile.state = if (VexService.busy()) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.app_name)
        tile.subtitle = when {
            // Android writes its own word for "off" until the user's language is known.
            !Bridge.started -> null
            now?.status == "connected" -> now.server
            now?.status == "connecting" -> Bridge.tileText("connecting")
            else -> Bridge.tileText("off")
        }
        tile.updateTile()
    }

    companion object {
        private const val TAG = "Vex"

        private val main = Handler(Looper.getMainLooper())

        @SuppressLint("StaticFieldLeak")
        private var listening: VexTile? = null

        fun refresh() {
            listening?.draw()
        }
    }
}
