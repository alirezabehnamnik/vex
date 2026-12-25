package ir.reyden.vex

import android.Manifest
import android.app.StatusBarManager
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Icon
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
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

    private val installs = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        answer(packageManager.canRequestPackageInstalls())
    }

    private var inFront = false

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

    override fun onResume() {
        super.onResume()
        inFront = true
        openInstaller()
    }

    override fun onPause() {
        inFront = false
        super.onPause()
    }

    override fun onDestroy() {
        answer(false)
        if (Bridge.screen === this) Bridge.screen = null
        super.onDestroy()
    }

    /** Asks for the notification and the VPN. Blocks until the user has answered. */
    fun consent(): Boolean = ask {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            askForVpn()
        }
    }

    /** Whether Vex may open the installer. Opens the setting if not, and blocks until the user is back. */
    fun mayInstall(): Boolean = packageManager.canRequestPackageInstalls() || ask {
        try {
            installs.launch(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName")))
        } catch (_: ActivityNotFoundException) {
            answer(false)
        }
    }

    /** Opens the installer that waits, if any. Android ignores it from the background, so that waits for `onResume`. */
    fun openInstaller() = runOnUiThread {
        if (inFront) {
            Bridge.installer?.let(::startActivity)
            Bridge.installer = null
        }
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

    /** Runs `question` on the main thread, and blocks until something calls `answer`. */
    private fun ask(question: () -> Unit): Boolean {
        val asked = CompletableFuture<Boolean>()
        runOnUiThread {
            answer(false)
            if (isDestroyed) {
                asked.complete(false)
            } else {
                asking = asked
                question()
            }
        }
        return asked.get()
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
