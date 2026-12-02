package io.github.doa2011.g3provision

import org.json.JSONObject
import org.msgpack.core.MessagePack
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.UUID

/** Local community firmware maintenance; no automatic retries of writes. */
internal object G3OtaImage {
    const val MAX_BYTES = 1966080 + 192
    enum class Kind { ESP_SIGNED, ESP_RAW, MCU }
    fun digest(bytes: ByteArray, algorithm: String = "SHA-256") =
        MessageDigest.getInstance(algorithm).digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }
    private fun le32(b: ByteArray, i: Int): Long =
        (b[i].toLong() and 255) or ((b[i+1].toLong() and 255) shl 8) or
        ((b[i+2].toLong() and 255) shl 16) or ((b[i+3].toLong() and 255) shl 24)
    private fun fixed(b: ByteArray, i: Int, s: String): Boolean {
        val expected = s.toByteArray(Charsets.US_ASCII).copyOf(32)
        return i+32 <= b.size && expected.indices.all { b[i+it] == expected[it] }
    }
    fun validate(b: ByteArray, kind: Kind, allowUnsigned: Boolean) {
        require(b.size in 352..MAX_BYTES) { "固件大小超出范围" }
        if (kind == Kind.MCU) {
            require(b.size == 421888 && le32(b,0) == 0x20010000L &&
                (le32(b,4) and 1L) == 1L && le32(b,4) in 0x14001L..0x7afffL) { "MCU 大小或向量错误" }
            val text = b.toString(Charsets.ISO_8859_1)
            require(text.contains("iotcloud-screen/BRY88BBA15G;application=0x14000;install=factory-uart;") &&
                !text.contains("install=factory-uart;mode=recovery;")) { "请选择 G3 MCU 应用固件，不能使用 recovery 镜像" }
            return
        }
        val offset = if (kind == Kind.ESP_SIGNED) 192 else 0
        if (kind == Kind.ESP_SIGNED) require(b.copyOfRange(0,8).toString(Charsets.US_ASCII) == "PHOTA001") { "签名封包错误" }
        else require(allowUnsigned) { "必须主动勾选允许未签名固件" }
        require(b.size >= offset+352 && b.size-offset <= 1966080 &&
            (b[offset].toInt() and 255) == 0xe9 && le32(b,offset+32) == 0xabcd5432L &&
            fixed(b,offset+288,"BRY88BBA15G") && fixed(b,offset+320,"PHICOMM-DAIKIN-1:full")) {
            "不是 BRY88BBA15G full OTA 应用镜像；不要使用 all.bin 或其他型号"
        }
    }
}

internal class G3LocalOta(private val base: String, private val authorization: String, private val log: (String)->Unit, private val progress: (Int)->Unit) {
    private class HttpFailure(val status: Int, message: String): IOException(message)
    private data class Response(val http: Int, val data: JSONObject)
    private fun request(path: String, bytes: ByteArray, type: String, image: Boolean = false, mcu: Boolean = false): Response {
        val c = URL(base+path).openConnection(java.net.Proxy.NO_PROXY) as HttpURLConnection
        try {
            c.instanceFollowRedirects=false
            c.requestMethod="POST"; c.connectTimeout=10000; c.readTimeout=if(image)180000 else 15000
            c.doOutput=true; c.setFixedLengthStreamingMode(bytes.size)
            c.setRequestProperty("Content-Type",type)
            if(authorization.isNotEmpty()) c.setRequestProperty("Authorization","Basic "+authorization)
            if(mcu) c.setRequestProperty("X-IotCloud-Target","BRY88BBA15G-screen")
            c.outputStream.use { out ->
                var at=0
                while(at<bytes.size) {
                    val n=minOf(4096,bytes.size-at);out.write(bytes,at,n);at+=n
                    if(image) progress(at*100/bytes.size)
                }
            }
            val http=c.responseCode
            val raw=(if(http in 200..299)c.inputStream else c.errorStream)?.use { input ->
                val out=ByteArrayOutputStream();val b=ByteArray(4096)
                while(out.size()<262144){val n=input.read(b,0,minOf(b.size,262144-out.size()));if(n<0)break;out.write(b,0,n)}
                out.toByteArray()
            } ?: byteArrayOf()
            val body=try { JSONObject(raw.toString(Charsets.UTF_8)) } catch(_:Exception) {
                try { MessagePack.newDefaultUnpacker(raw).use { JSONObject(it.unpackValue().toJson()) } }
                catch(_:Exception){ JSONObject().put("raw",raw.toString(Charsets.UTF_8).take(512)) }
            }
            if(http !in 200..299) throw HttpFailure(http,"HTTP $http · "+body.toString())
            return Response(http,body)
        } finally { c.disconnect() }
    }
    private fun command(action: String, params: Map<String,String> = emptyMap()): JSONObject {
        val body=MessagePack.newDefaultBufferPacker().use { p ->
            p.packMapHeader(3);p.packString("request_id").packString(UUID.randomUUID().toString().replace("-",""))
            p.packString("action").packString(action);p.packString("params").packMapHeader(params.size)
            params.forEach{(k,v)->p.packString(k).packString(v)};p.toByteArray()
        }
        val r=request("/api/v1/command",body,"application/msgpack")
        val code=r.data.optString("code")
        require(code in setOf("ok","accepted")) { "$action · "+r.data.toString() }
        return r.data.optJSONObject("data") ?: JSONObject()
    }
    private fun read(action:String):JSONObject? = try { command(action) } catch(e:IOException) {
        if(e is HttpFailure && e.status !in setOf(503,408)) throw e
        log("只读状态暂不可用："+e.message);null
    }
    fun install(bytes:ByteArray,kind:G3OtaImage.Kind,allowUnsigned:Boolean) {
        G3OtaImage.validate(bytes,kind,allowUnsigned)
        val sha=G3OtaImage.digest(bytes)
        val status=command("status.get")
        require(status.optString("hardware_model")=="BRY88BBA15G") { "目标设备不是 G3" }
        log("当前 ESP32="+status.optString("version",status.optString("firmware_version"))+"；SHA256="+sha)
        if(kind!=G3OtaImage.Kind.MCU) {
            val path=if(kind==G3OtaImage.Kind.ESP_SIGNED)"/api/v1/ota/upload" else "/api/v1/ota/upload-unsigned"
            val r=request(path,bytes,"application/octet-stream",image=true)
            require(r.http==202 && r.data.optString("code")=="accepted") { "未确认安装："+r.data }
            log("HTTP 202 · 设备已接受镜像并计划重启。等待设备恢复后使用 status.get 核对版本；此处不声称实机升级成功。")
            return
        }
        val initial=command("screen.recovery.get")
        require(initial.optBoolean("available") && initial.optBoolean("ota_activation")) {
            "社区 MCU 安装能力不可用；本工具不自动执行原厂首次迁移或恢复刷写"
        }
        val md5=G3OtaImage.digest(bytes,"MD5")
        val upload=request("/api/v1/screen/ota/upload",bytes,"application/octet-stream",image=true,mcu=true)
        val data=upload.data.optJSONObject("data")
        require(upload.http==200 && upload.data.optString("code")=="ok" &&
            data?.optString("sha256")?.equals(sha,true)==true && data.optString("md5").equals(md5,true)) { "MCU 暂存摘要不一致："+upload.data }
        log("ESP32 回读 SHA256 与 MD5 已确认；发送 stage 一次")
        command("screen.update.start",mapOf("mode" to "stage"))
        val failed=setOf("timeout","read_error","write_error","cancelled","upload_failed","mcu_rejected","invalid_response")
        val deadline=System.nanoTime()+600_000_000_000L
        var previousSession:String?=null;var last=""
        while(System.nanoTime()<deadline) {
            val s=read("status.get")?.optJSONObject("screen")
            val ota=s?.optJSONObject("ota");val recovery=s?.optJSONObject("recovery")
            if(ota!=null){
                val state=ota.optString("state");val line="MCU stage: $state sent="+ota.optString("sent")+" error="+ota.optString("error")
                if(last!=line){log(line);last=line}
                require(state !in failed) { line }
                if(state=="staged_verified" && recovery!=null && recovery.optString("session").isNotBlank()){
                    previousSession=recovery.optString("session");break
                }
            }
            Thread.sleep(500)
        }
        require(previousSession!=null) { "未确认 staged_verified；停止，不重发命令" }
        log("MCU 暂存校验通过；发送 install 一次")
        val install=command("screen.update.install",mapOf("sha256" to sha))
        val receipt=install.optString("request")
        val end=System.nanoTime()+210_000_000_000L
        last=""
        while(System.nanoTime()<end) {
            val r=read("screen.recovery.get")
            if(r!=null){
                val mode=r.optString("mode");val session=r.optString("session");val state=r.optString("state")
                val line="MCU recovery: $mode / $state session=$session MD5="+r.optString("image_md5")
                if(last!=line){log(line);last=line}
                if(r.optBoolean("available") && session.isNotBlank() && session!=previousSession && r.optString("image_md5").equals(md5,true)){
                    require(mode!="fault_recovery") { "新 MCU 进入故障恢复" }
                    if(mode=="normal"){log("MCU 已启动：新会话、内部镜像 MD5 与目标一致");return}
                }
                if(receipt.isNotBlank() && session==previousSession && r.optString("request")==receipt && state in failed) error(line)
            }
            Thread.sleep(500)
        }
        error("安装命令已发送，但未确认新会话和镜像 MD5；请检查诊断，不自动重复安装或断电")
    }
}
