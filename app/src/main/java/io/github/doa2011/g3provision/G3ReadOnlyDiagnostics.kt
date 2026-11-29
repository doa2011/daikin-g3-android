package io.github.doa2011.g3provision

import android.content.Context
import org.json.JSONObject
import org.msgpack.core.MessagePack
import org.msgpack.value.Value
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Read-only G3 diagnostic collector. It uses the phone's Wi-Fi/LAN connection;
 * no USB/serial connection and no state-changing command is required.
 */
internal object G3ReadOnlyDiagnostics {
    private val actions = listOf(
        "status.get",
        "diagnostics.get",
        "screen.update.get",
        "screen.recovery.get",
        "screen.link.get",
        "screen.log.get",
        "screen.diagnostics.get"
    )

    fun collect(context: Context, address: String, progress: (String) -> Unit): String {
        val host = address.trim()
        require(privateIpv4(host)) { "请输入 G3 当前局域网 IPv4 地址，例如 192.168.99.155" }
        val baseUrl = "http://$host"
        val file = File(context.filesDir, "g3-device-diagnostics.jsonl")
        file.parentFile?.mkdirs()
        file.writeText("")
        actions.forEach { action ->
            progress("只读查询 $action")
            val record = query(baseUrl, action)
            synchronized(file) {
                file.appendText(record.toString() + "\n")
            }
            val http = record.optInt("http", -1)
            val result = record.optString("result", "unknown")
            progress("$action：HTTP $http / $result")
        }
        val summary = JSONObject()
            .put("time", System.currentTimeMillis())
            .put("target", host)
            .put("queries", actions.size)
            .put("file", file.name)
        MigrationDiagnostics.append(context, "G3 read-only diagnostics completed target=$host queries=${actions.size}")
        return summary.toString(2)
    }

    private fun query(baseUrl: String, action: String): JSONObject {
        val record = JSONObject()
            .put("time", System.currentTimeMillis())
            .put("action", action)
            .put("read_only", true)
        var lastError: String? = null
        for (attempt in 0..2) {
            var connection: HttpURLConnection? = null
            try {
                val body = packCommand(action)
                connection = URL(baseUrl.trimEnd('/') + "/api/v1/command").openConnection() as HttpURLConnection
                connection.requestMethod = "POST"
                connection.connectTimeout = 4000
                connection.readTimeout = 6000
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/msgpack")
                connection.setRequestProperty("Accept", "application/msgpack")
                connection.setFixedLengthStreamingMode(body.size)
                connection.outputStream.use { it.write(body) }
                val status = connection.responseCode
                val stream = if (status in 200..299) connection.inputStream else connection.errorStream
                val bytes = stream?.use { it.readBytes() } ?: byteArrayOf()
                record.put("http", status)
                if (status in 200..299 && bytes.isNotEmpty()) {
                    try {
                        val value = MessagePack.newDefaultUnpacker(bytes).use { it.unpackValue() }
                        val code = value.field("code")
                        record.put("result", code)
                        record.put("response", value.toString())
                        record.put("data", value.field("data") ?: JSONObject.NULL)
                    } catch (e: Exception) {
                        record.put("result", "decode_error")
                        record.put("decode_error", e.message ?: e.javaClass.simpleName)
                        record.put("body_base64", android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP))
                    }
                } else {
                    val bodyText = bytes.toString(Charsets.UTF_8).take(12000)
                    record.put("result", if (status == 404) "http_not_found" else if (status == 503) "busy" else "http_error")
                    record.put("body_text", bodyText)
                    if (bytes.isNotEmpty()) record.put("body_base64", android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP))
                    if (status == 503 && attempt < 2) {
                        Thread.sleep(250L * (attempt + 1))
                        continue
                    }
                }
                return record
            } catch (e: Exception) {
                lastError = e.javaClass.simpleName + ": " + (e.message ?: "")
                if (attempt < 2) Thread.sleep(200L * (attempt + 1))
            } finally {
                connection?.disconnect()
            }
        }
        return record.put("result", "connection_error").put("error", lastError ?: "unknown")
    }

    private fun packCommand(action: String): ByteArray {
        val packer = MessagePack.newDefaultBufferPacker()
        packer.packMapHeader(3)
        packer.packString("request_id").packString(UUID.randomUUID().toString().replace("-", ""))
        packer.packString("action").packString(action)
        packer.packString("params").packMapHeader(0)
        return try { packer.toByteArray() } finally { packer.close() }
    }

    private fun Value.field(key: String): String? {
        return try {
            val value = asMapValue().map().entries.firstOrNull {
                it.key.isStringValue && it.key.asStringValue().asString() == key
            }?.value ?: return null
            if (value.isStringValue) value.asStringValue().asString() else value.toString()
        } catch (_: Exception) { null }
    }

    private fun privateIpv4(value: String): Boolean {
        val p = value.split(".").mapNotNull { it.toIntOrNull() }
        if (p.size != 4 || p.any { it !in 0..255 }) return false
        return p[0] == 10 || (p[0] == 192 && p[1] == 168) || (p[0] == 172 && p[1] in 16..31)
    }

    fun createArchive(context: Context): ByteArray {
        val output = ByteArrayOutputStream()
        ZipOutputStream(output).use { zip ->
            fun add(name: String, bytes: ByteArray) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
            fun addFile(name: String, file: File) {
                if (file.isFile) add(name, file.readBytes())
                else add(name, ("File not present in app private storage: ${file.name}\n").toByteArray())
            }
            addFile("mcu-install.jsonl", File(context.filesDir, "mcu-install.jsonl"))
            addFile("g3-device-diagnostics.jsonl", File(context.filesDir, "g3-device-diagnostics.jsonl"))
            val prefs = context.getSharedPreferences("g3", Context.MODE_PRIVATE)
            add("app-network-diagnostics.txt", prefs.getString("mqtt_diag", "").orEmpty().toByteArray())
            add("collection-info.txt", buildString {
                appendLine("G3 diagnostic archive")
                appendLine("Collected at: ${java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSXXX", java.util.Locale.US).format(java.util.Date())}")
                appendLine("Package: ${context.packageName}")
                appendLine("App version: ${try { context.packageManager.getPackageInfo(context.packageName, 0).versionName } catch (_: Exception) { "unknown" }}")
                appendLine("Device diagnostics are read-only HTTP/MessagePack queries over Wi-Fi/LAN.")
                appendLine("No USB/serial access was used.")
                appendLine("This is the side-by-side .debug package; the previous migration app remains installed with its private files.")
                appendLine("To export legacy app MQTT/network logs: open the old migration app > 诊断 > 打开 MQTT 链路诊断 > 导出. Do not uninstall the old app.")
                appendLine("Unavailable/unsupported actions are preserved as individual result records.")
            }.toByteArray())
        }
        return output.toByteArray()
    }

    fun sha256(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
