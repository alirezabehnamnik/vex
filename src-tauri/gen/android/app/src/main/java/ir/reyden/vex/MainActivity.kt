package ir.reyden.vex

import android.Manifest
import android.app.StatusBarManager
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.pm.PackageManager
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.View
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import java.util.concurrent.CompletableFuture

class MainActivity : TauriActivity() {
    /** Whoever waits for the user's answer. Used on the main thread only. */
    private var asking: CompletableFuture<Boolean>? = null

    private val vpn = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        answer(VpnService.prepare(this) == null)
    }

    // Vex works without notifications, so either answer goes on to the VPN.
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        askForVpn()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        // Before the window, whose first page asks for the data.
        Bridge.start(applicationContext)?.let { error("Vex could not load its data: $it") }
        Bridge.screen = this
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        // The page itself is not told about the bars, the camera hole and the keyboard.
        ViewCompat.setOnApplyWindowInsetsListener(findViewById<View>(android.R.id.content)) { view, insets ->
            val taken = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime(),
            )
            view.setPadding(taken.left, taken.top, taken.right, taken.bottom)
            WindowInsetsCompat.CONSUMED
        }
    }

    override fun onWebViewCreate(webView: WebView) {
        webView.isVerticalScrollBarEnabled = false
        webView.isHorizontalScrollBarEnabled = false
    }

    override fun onDestroy() {
        answer(false)
        if (Bridge.screen === this) Bridge.screen = null
        super.onDestroy()
    }

    /** Asks for the notification and the VPN. Blocks until the user has answered. */
    fun consent(): Boolean {
        val asked = CompletableFuture<Boolean>()
        runOnUiThread {
            answer(false)
            if (isDestroyed) {
                asked.complete(false)
                return@runOnUiThread
            }
            asking = asked
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) {
                notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
            } else {
                askForVpn()
            }
        }
        return asked.get()
    }

    /** False also where Android cannot ask, before version 13. */
    fun addTile(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        val added = CompletableFuture<Boolean>()
        runOnUiThread {
            getSystemService(StatusBarManager::class.java).requestAddTileService(
                ComponentName(this, VexTile::class.java),
                getString(R.string.app_name),
                Icon.createWithResource(this, R.drawable.ic_notification),
                Runnable::run,
            ) { result ->
                added.complete(
                    result == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED ||
                        result == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED,
                )
            }
        }
        return added.get()
    }

    private fun askForVpn() {
        val question = VpnService.prepare(this) ?: return answer(true)
        try {
            vpn.launch(question)
        } catch (_: ActivityNotFoundException) {
            answer(false)
        }
    }

    private fun answer(yes: Boolean) {
        asking?.complete(yes)
        asking = null
    }
}
