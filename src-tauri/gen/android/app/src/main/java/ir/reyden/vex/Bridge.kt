package ir.reyden.vex

import android.Manifest
import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.net.Uri
import android.net.VpnService
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.core.content.FileProvider
import androidx.core.graphics.drawable.toBitmap
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyStore
import java.text.Collator
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

/** Calls between Rust and Kotlin; names match src-tauri/src/android/bridge.rs. Works without a screen, as Android can start the VPN alone. */
// The context is the application's, which lives as long as the process.
@SuppressLint("StaticFieldLeak")
object Bridge {
    private const val KEY = "vex-store"
    private const val NONCE = 12
    private const val TAG_BITS = 128
    private const val ICON = 96

    private lateinit var context: Context

    @Volatile
    var started = false
        private set
    private val icons = ConcurrentHashMap<String, String>()

    @Volatile
    var screen: MainActivity? = null

    /** Android's installer with a new version, until the screen has opened it. */
    @Volatile
    var installer: Intent? = null

    init {
        System.loadLibrary("vex_lib")
    }

    /** Loads the data once per process. Returns why it could not, or null. */
    @Synchronized
    fun start(app: Context): String? {
        if (started) return null
        context = app
        val rules = File(app.noBackupFilesDir, "rules").apply { mkdirs() }
        for (name in app.assets.list("rules").orEmpty()) {
            app.assets.open("rules/$name").use { from -> File(rules, name).outputStream().use(from::copyTo) }
        }
        val failure = init(app.filesDir.path, app.applicationInfo.nativeLibraryDir, rules.path)
        started = failure == null
        return failure
    }

    private external fun init(files: String, engines: String, rules: String): String?

    external fun connectLast()

    external fun disconnect()

    external fun hasLast(): Boolean

    external fun tileText(key: String): String

    external fun onTraffic(session: Long, up: Long, down: Long)

    external fun onConnections(session: Long, list: String)

    external fun onLog(session: Long, line: String)

    /** The VPN ended by itself. No reason if Android or the user took it. */
    external fun onStopped(session: Long, reason: String?)

    @JvmStatic
    fun consent(): Boolean = VpnService.prepare(context) == null || screen?.consent() == true

    /** Returns why it failed, or null once the VPN is open. */
    @JvmStatic
    fun startVpn(session: Long, config: String): String? = try {
        VexService.running(context).open(session, config)
        null
    } catch (failure: Exception) {
        failure.message ?: failure.toString()
    }

    @JvmStatic
    fun latency(config: String, url: String, limit: Long): String = try {
        JSONObject().put("ms", Probe.latency(context, config, url, limit))
    } catch (failure: Exception) {
        JSONObject().put("error", failure.message ?: failure.toString())
    }.toString()

    /** Asks the user to add the tile, and blocks until they have answered. True once it is there. */
    @JvmStatic
    fun addTile(): Boolean = screen?.addTile() == true

    @JvmStatic
    fun mayInstall(): Boolean = screen?.mayInstall() == true

    /** Opens Android's installer with the file. False if the phone has none. */
    @JvmStatic
    fun install(path: String): Boolean {
        val file = FileProvider.getUriForFile(context, "${context.packageName}.update", File(path))
        val open = Intent(Intent.ACTION_VIEW)
            .setDataAndType(file, "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        if (open.resolveActivity(context.packageManager) == null) return false
        installer = open
        screen?.openInstaller()
        return true
    }

    @JvmStatic
    fun stopVpn(session: Long) {
        VexService.close(session)
    }

    @JvmStatic
    fun stateChanged(status: String, title: String, server: String, action: String) {
        VexService.show(Shown(status, title, server, action))
    }

    @JvmStatic
    fun installedApps(): String {
        val packages = context.packageManager
        val names = packages.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            .filter { it.packageName != context.packageName }
            .filter { it.requestedPermissions?.contains(Manifest.permission.INTERNET) == true }
            .mapNotNull { app -> app.applicationInfo?.let { it.loadLabel(packages).toString() to app.packageName } }
            .sortedWith(compareBy(Collator.getInstance()) { it.first })
        val list = JSONArray()
        for ((name, path) in names) list.put(app(name, path, null))
        return list.toString()
    }

    /** Null if no such app is installed. */
    @JvmStatic
    fun appInfo(path: String): String? = try {
        val packages = context.packageManager
        val info = packages.getApplicationInfo(path, 0)
        val icon = icons.getOrPut(path) { picture(info.loadIcon(packages).toBitmap(ICON, ICON)) }
        app(info.loadLabel(packages).toString(), path, icon).toString()
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }

    private fun app(name: String, path: String, icon: String?): JSONObject =
        JSONObject().put("name", name).put("path", path).put("icon", icon ?: JSONObject.NULL)

    private fun picture(icon: Bitmap): String {
        val png = ByteArrayOutputStream()
        icon.compress(Bitmap.CompressFormat.PNG, 100, png)
        return "data:image/png;base64," + Base64.encodeToString(png.toByteArray(), Base64.NO_WRAP)
    }

    @JvmStatic
    fun openPage(url: String): Boolean = try {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        true
    } catch (_: ActivityNotFoundException) {
        false
    }

    /** Plain text only: a link to another app's content is not followed. */
    @JvmStatic
    fun clipboard(): String? {
        val clip = context.getSystemService(ClipboardManager::class.java).primaryClip ?: return null
        return if (clip.itemCount == 0) null else clip.getItemAt(0).text?.toString()
    }

    /** The nonce, then the encrypted data with its tag. */
    @JvmStatic
    fun seal(data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        return cipher.iv + cipher.doFinal(data)
    }

    /**
     * Null if the data is damaged. An exception means that the key cannot be used now, and
     * the data may be fine.
     */
    @JvmStatic
    fun open(data: ByteArray): ByteArray? {
        if (data.size < NONCE + TAG_BITS / 8) return null
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(TAG_BITS, data, 0, NONCE))
        return try {
            cipher.doFinal(data, NONCE, data.size - NONCE)
        } catch (_: AEADBadTagException) {
            null
        }
    }

    @Synchronized
    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(KEY, null) as SecretKey?)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(KEY, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return generator.generateKey()
    }
}
