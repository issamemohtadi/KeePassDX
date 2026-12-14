/* SPDX-License-Identifier: GPL-3.0-or-later */
package com.kunzisoft.keepass.settings

import android.content.Context
import android.os.Build
import android.net.Uri
import com.kunzisoft.keepass.activities.MainCredentialActivity
import java.io.IOException
import java.util.UUID
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.text.InputType
import android.util.AtomicFile
import android.util.Base64
import android.widget.EditText
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import androidx.preference.Preference
import androidx.preference.PreferenceCategory
import androidx.preference.PreferenceFragmentCompat
import com.kunzisoft.keepass.R
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.net.URL
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.net.ssl.HttpsURLConnection

/** Read-only remote access. Downloads only new, private local copies; never uploads. */
internal object WebDavPreferences {
    private const val ALIAS = "keepassdx.webdav.preview.v1"

    // KeePassDX clears noBackupFilesDir recursively when closing/loading a database.
    // Keep encrypted WebDAV credentials and KDBX copies in a separate private directory.
    // Existing backup rules allow only shared preferences and databases, not filesDir.
    private fun storageDir(context: Context): File = File(context.applicationContext.filesDir, "webdav").also {
        check(it.isDirectory || it.mkdirs())
    }
    private data class Config(val url: String = "", val user: String = "", val password: String = "")
    private class Store(context: Context) {
        private val file = AtomicFile(File(storageDir(context), "webdav-preview.enc"))
        private fun key(create: Boolean): SecretKey {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
            check(create)
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256).build())
            }.generateKey()
        }
        fun read(): Config {
            if (!file.baseFile.exists() && !File(file.baseFile.path + ".bak").exists()) return Config()
            val blob = JSONObject(String(file.readFully(), Charsets.UTF_8))
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, Base64.decode(blob.getString("iv"), Base64.NO_WRAP)))
            val bytes = cipher.doFinal(Base64.decode(blob.getString("data"), Base64.NO_WRAP))
            return try {
                val json = JSONObject(String(bytes, Charsets.UTF_8))
                Config(json.getString("url"), json.getString("user"), json.getString("password"))
            } finally { bytes.fill(0) }
        }
        fun write(config: Config) {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key(true))
            val bytes = JSONObject().put("url", config.url).put("user", config.user).put("password", config.password).toString().toByteArray(Charsets.UTF_8)
            val encrypted = try { cipher.doFinal(bytes) } finally { bytes.fill(0) }
            val blob = JSONObject().put("iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
                .put("data", Base64.encodeToString(encrypted, Base64.NO_WRAP)).toString().toByteArray(Charsets.UTF_8)
            val output = file.startWrite()
            try { output.write(blob); file.finishWrite(output) }
            catch (e: Exception) { file.failWrite(output); throw e }
        }
        fun clear() { file.delete(); KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry(ALIAS) } }
    }

    fun attach(fragment: PreferenceFragmentCompat, databaseLoaded: () -> Boolean) {
        val context = fragment.requireContext()
        val category = PreferenceCategory(context).apply { title = context.getString(R.string.webdav_preview_title) }
        fragment.preferenceScreen.addPreference(category)
        fun str(id: Int) = context.getString(id)
        fun row(titleId: Int, summaryId: Int? = null, enabled: Boolean = true, click: (() -> Unit)? = null): Preference {
            return Preference(context).apply {
                title = str(titleId); summary = summaryId?.let { str(it) }; isPersistent = false; isEnabled = enabled
                if (click != null) setOnPreferenceClickListener { click(); true }
                category.addPreference(this)
            }
        }
        if (Build.VERSION.SDK_INT < 23) {
            row(R.string.webdav_preview_unsupported, enabled = false); return
        }
        val store = Store(context)
        fun message(text: String) { if (fragment.isAdded) AlertDialog.Builder(fragment.requireContext()).setMessage(text).setPositiveButton(android.R.string.ok, null).show() }
        fun config(): Config? = try { store.read() } catch (_: Exception) { message(str(R.string.webdav_preview_error)); null }
        fun edit(titleId: Int, type: Int, current: (Config) -> String, update: (Config, String) -> Config) {
            val c = config() ?: return
            val field = EditText(context).apply { inputType = type; setSingleLine(true); setText(current(c)); setSelection(text.length) }
            val dialog = AlertDialog.Builder(context).setTitle(titleId).setView(field)
                .setNegativeButton(android.R.string.cancel, null).setPositiveButton(android.R.string.ok) { _, _ ->
                    try { store.write(update(c, field.text.toString())) } catch (_: Exception) { message(str(R.string.webdav_preview_error)) }
                    finally { field.text.clear() }
                }.create()
            dialog.setOnDismissListener { field.text.clear() }
            dialog.show()
            dialog.window?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        }
        row(R.string.webdav_preview_url, R.string.webdav_preview_url_hint) {
            edit(R.string.webdav_preview_url, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI, { it.url }) { c, s -> c.copy(url = s.trim()) }
        }
        row(R.string.webdav_preview_user) {
            edit(R.string.webdav_preview_user, InputType.TYPE_CLASS_TEXT, { it.user }) { c, s -> c.copy(user = s) }
        }
        row(R.string.webdav_preview_password, R.string.webdav_preview_secure) {
            edit(R.string.webdav_preview_password, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD, { "" }) { c, s -> c.copy(password = s) }
        }
        val test = row(R.string.webdav_preview_test)
        test.setOnPreferenceClickListener {
            val c = config()
            if (c != null) {
                test.isEnabled = false
                fragment.lifecycleScope.launch {
                    try {
                        val result = withContext(Dispatchers.IO) { verify(c) }
                        message(str(if (result) R.string.webdav_preview_ok else R.string.webdav_preview_failed))
                    } finally { test.isEnabled = true }
                }
            }
            true
        }
        val download = row(R.string.webdav_preview_download, R.string.webdav_preview_download_hint)
        download.setOnPreferenceClickListener {
            if (databaseLoaded()) {
                message(str(R.string.webdav_preview_close_first))
            } else {
                val c = config()
                if (c != null) {
                    AlertDialog.Builder(context).setMessage(R.string.webdav_preview_download_confirm)
                        .setNegativeButton(android.R.string.cancel, null)
                        .setPositiveButton(android.R.string.ok) { _, _ ->
                            download.isEnabled = false
                            fragment.lifecycleScope.launch {
                                try {
                                    val local = withContext(Dispatchers.IO) { downloadCopy(context.applicationContext, c) }
                                    if (fragment.isAdded && !databaseLoaded()) {
                                        MainCredentialActivity.launch(fragment.requireActivity(), Uri.fromFile(local), null, null)
                                    }
                                } catch (e: kotlinx.coroutines.CancellationException) {
                                    throw e
                                } catch (_: Exception) {
                                    message(str(R.string.webdav_preview_download_failed))
                                } finally { download.isEnabled = true }
                            }
                        }.show()
                }
            }
            true
        }
        row(R.string.webdav_preview_clear) {
            AlertDialog.Builder(context).setMessage(R.string.webdav_preview_clear_confirm)
                .setNegativeButton(android.R.string.cancel, null).setPositiveButton(android.R.string.ok) { _, _ ->
                    try { store.clear() } catch (_: Exception) { message(str(R.string.webdav_preview_error)) }
                }.show()
        }
        listOf(R.string.webdav_preview_browse, R.string.webdav_preview_sync, R.string.webdav_preview_open,
            R.string.webdav_preview_save, R.string.webdav_preview_offline, R.string.webdav_preview_backup,
            R.string.webdav_preview_conflicts).forEach { row(it, R.string.webdav_preview_unavailable, false) }
    }

    private fun downloadCopy(context: Context, config: Config): File {
        val url = URL(config.url)
        require(url.protocol == "https" && url.host.isNotBlank() && url.userInfo == null && url.ref == null && url.query == null)
        require(url.path.endsWith(".kdbx", ignoreCase = true) && ':' !in config.user)
        val directory = File(storageDir(context), "webdav-copies")
        check(directory.isDirectory || directory.mkdirs())
        val limit = 128L * 1024 * 1024
        val temp = File.createTempFile("download-", ".part", directory)
        val result = File(directory, "WebDAV-" + UUID.randomUUID().toString() + ".kdbx")
        val conn = url.openConnection() as HttpsURLConnection
        try {
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 15000
            conn.readTimeout = 30000
            conn.useCaches = false
            conn.requestMethod = "GET"
            conn.setRequestProperty("Accept-Encoding", "identity")
            conn.setRequestProperty("Cache-Control", "no-store")
            if (config.user.isNotEmpty()) {
                val raw = (config.user + ":" + config.password).toByteArray(Charsets.UTF_8)
                try { conn.setRequestProperty("Authorization", "Basic " + Base64.encodeToString(raw, Base64.NO_WRAP)) }
                finally { raw.fill(0) }
            }
            check(conn.responseCode == 200)
            val expected = conn.getHeaderField("Content-Length")?.toLongOrNull()
            if (expected != null) check(expected in 8L..limit)
            val encoding = conn.getHeaderField("Content-Encoding")
            check(encoding == null || encoding.equals("identity", ignoreCase = true))
            var total = 0L
            conn.inputStream.use { input ->
                temp.outputStream().use { output ->
                    val buffer = ByteArray(65536)
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        total += n
                        if (total > limit) throw IOException("Download size limit")
                        output.write(buffer, 0, n)
                    }
                    output.fd.sync()
                }
            }
            check(total >= 8L && (expected == null || total == expected))
            val header = ByteArray(8)
            java.io.DataInputStream(temp.inputStream()).use { it.readFully(header) }
            check(header.joinToString("") { "%02x".format(it.toInt() and 255) } == "03d9a29a67fb4bb5")
            check(!result.exists() && temp.renameTo(result))
            return result
        } finally {
            conn.disconnect()
            temp.delete()
        }
    }

    private fun verify(config: Config): Boolean = try {
        val url = URL(config.url)
        require(url.protocol == "https" && url.host.isNotBlank() && url.userInfo == null && url.ref == null && url.query == null)
        require(url.path.endsWith(".kdbx", ignoreCase = true) && ':' !in config.user)
        val conn = url.openConnection() as HttpsURLConnection
        try {
            conn.instanceFollowRedirects = false
            conn.connectTimeout = 15000; conn.readTimeout = 15000
            conn.useCaches = false
            conn.requestMethod = "GET"
            conn.setRequestProperty("Range", "bytes=0-7")
            conn.setRequestProperty("Accept-Encoding", "identity")
            conn.setRequestProperty("Cache-Control", "no-store")
            if (config.user.isNotEmpty()) {
                val raw = (config.user + ":" + config.password).toByteArray(Charsets.UTF_8)
                try { conn.setRequestProperty("Authorization", "Basic " + Base64.encodeToString(raw, Base64.NO_WRAP)) }
                finally { raw.fill(0) }
            }
            if (conn.responseCode !in listOf(200, 206)) false else conn.inputStream.use { input ->
                val head = ByteArray(8)
                var n = 0
                while (n < head.size) {
                    val k = input.read(head, n, head.size - n)
                    if (k <= 0) break
                    n += k
                }
                n == 8 && head.joinToString("") { "%02x".format(it.toInt() and 255) } == "03d9a29a67fb4bb5"
            }
        } finally { conn.disconnect() }
    } catch (_: Exception) { false }
}
