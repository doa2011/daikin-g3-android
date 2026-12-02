package io.github.doa2011.g3provision

import android.app.Activity
import android.app.AlertDialog
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Typeface
import android.widget.*
import android.text.InputType
import org.json.*
import org.msgpack.core.MessagePack
import org.msgpack.core.MessagePacker
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val reads = listOf("status.get","diagnostics.get","screen.log.get","screen.recovery.get","config.get","screen.boot.result.get","screen.update.get","screen.diagnostics.get","screen.media.get","screen.push.get","screen.stream.get","screen.link.get","screen.display.get","screen.appearance.get","screen.startup.get","screen.resources.get","screen.module.get")
    private val sensitiveReads = setOf("config.get")
    private lateinit var target: EditText
    private lateinit var action: AutoCompleteTextView
    private lateinit var params: EditText
    private lateinit var user: EditText
    private lateinit var password: EditText
    private lateinit var rememberPassword: CheckBox
    private val credentialStore by lazy { RememberedCredentials(this) }
    private var rememberedScope: Pair<String,String>? = null
    private lateinit var output: TextView
    private lateinit var interval: Spinner
    private lateinit var poll: Button
    private val handler = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor()
    private var busy = false
    private var polling = false
    private var closed = false
    private val pollTask = Runnable { if(polling) submit(false) }
    private var selectedFirmware: android.net.Uri? = null
    private lateinit var otaFile: TextView
    private lateinit var otaTarget: Spinner
    private lateinit var allowUnsigned: CheckBox
    private lateinit var otaProgress: ProgressBar
    private lateinit var otaStart: Button
    private val log = StringBuilder()
    private data class Request(val url: String,val action: String,val params: JSONObject,val auth: String)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply { orientation=1; setPadding(24,24,24,24) }
        val scroll=ScrollView(this).apply { addView(root) }
        setContentView(scroll)
        fun label(s:String) { root.addView(TextView(this).apply { text=s; textSize=14f }) }
        fun field(s:String,v:String=""):EditText { label(s); return EditText(this).apply { setText(v); setSingleLine(true); root.addView(this) } }
        fun button(s:String,fn:()->Unit):Button = Button(this).apply { text=s; setOnClickListener { fn() }; root.addView(this) }
        root.addView(TextView(this).apply { text="G3 Debug"; textSize=26f; setTypeface(null,Typeface.BOLD) })
        target=field("调试目标",getPreferences(0).getString("target","http://192.168.99.155") ?: "")
        label("命令（可手动输入）")
        action=AutoCompleteTextView(this).apply { setAdapter(ArrayAdapter(this@MainActivity,android.R.layout.simple_dropdown_item_1line,reads)); threshold=0; setText("status.get"); setOnClickListener { showDropDown() }; root.addView(this) }
        params=field("JSON 参数","{}").apply { setSingleLine(false); minLines=2 }
        user=field("用户名（可选）","admin")
        password=field("G3 管理密码").apply {
            inputType=InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            isSaveEnabled=false
            importantForAutofill=android.view.View.IMPORTANT_FOR_AUTOFILL_NO
        }
        rememberPassword=CheckBox(this).apply { text="记住密码（仅本机加密保存）";root.addView(this) }
        credentialStore.load()?.let { saved ->
            if(credentialOrigin()==saved.origin) {
                user.setText(saved.user);password.setText(saved.password)
                rememberedScope=saved.origin to saved.user
                rememberPassword.isChecked=true
            } else credentialStore.clear()
        }
        rememberPassword.setOnCheckedChangeListener { _,checked ->
            if(checked) {
                rememberedScope=credentialOrigin()?.let { it to user.text.toString() }
                saveRemembered()
            } else { rememberedScope=null;credentialStore.clear() }
        }
        val scopeWatcher=object:android.text.TextWatcher {
            override fun beforeTextChanged(s:CharSequence?,start:Int,count:Int,after:Int){}
            override fun onTextChanged(s:CharSequence?,start:Int,before:Int,count:Int){}
            override fun afterTextChanged(s:android.text.Editable?) {
                if(rememberPassword.isChecked && rememberedScope != (credentialOrigin()?.let { it to user.text.toString() })) {
                    rememberPassword.isChecked=false
                    password.text.clear()
                    toast("设备地址或用户名已变更，请重新输入密码")
                }
            }
        }
        target.addTextChangedListener(scopeWatcher);user.addTextChangedListener(scopeWatcher)
        label("本地固件升级（社区 G3，保持外部供电）")
        otaTarget=Spinner(this).apply {
            adapter=ArrayAdapter(this@MainActivity,android.R.layout.simple_spinner_dropdown_item,listOf("ESP32 签名固件","ESP32 未签名 OTA RAW","屏幕 MCU 应用固件"))
            root.addView(this)
        }
        allowUnsigned=CheckBox(this).apply { text="允许未签名 ESP32 固件（仅 RAW 模式）";root.addView(this) }
        otaFile=TextView(this).apply { text="尚未选择文件（请先解压 ZIP）";root.addView(this) }
        button("选择本地固件") {
            if(busy) toast("当前有操作正在执行") else startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE);type="*/*"
            },740)
        }
        otaProgress=ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal).apply { max=100;root.addView(this) }
        otaStart=button("开始本地升级") { prepareOta() }
        label("上传进度只代表已发送字节，最终结果以设备应答及启动校验为准")
        button("发送命令") { submit(false) }
        button("全部诊断（不含敏感配置）") { submit(true) }
        interval=Spinner(this).apply { adapter=ArrayAdapter(this@MainActivity,android.R.layout.simple_spinner_dropdown_item,listOf("1 秒","2 秒","5 秒","10 秒","30 秒")); setSelection(1); root.addView(this) }
        poll=button("开始只读轮询") { if(polling) stopPoll() else if(action.text.toString() in reads) { polling=true; poll.text="停止轮询"; submit(false) } else toast("仅允许只读命令轮询") }
        button("复制结果") { (getSystemService(CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("G3 Debug",log.toString())); toast("已复制") }
        button("分享结果") { startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply { type="text/plain"; putExtra(Intent.EXTRA_TEXT,log.toString()) },"分享诊断")) }
        button("清空结果") { log.clear(); output.text="" }
        label("返回结果")
        output=TextView(this).apply { typeface=Typeface.MONOSPACE; textSize=13f; setTextIsSelectable(true); root.addView(this) }
    }
    @Deprecated("Android Activity result API")
    override fun onActivityResult(requestCode:Int,resultCode:Int,data:Intent?) {
        super.onActivityResult(requestCode,resultCode,data)
        if(requestCode==740 && resultCode==RESULT_OK){
            selectedFirmware=data?.data
            otaFile.text=selectedFirmware?.let { uri ->
                contentResolver.query(uri,arrayOf(android.provider.OpenableColumns.DISPLAY_NAME),null,null,null)?.use { c ->
                    if(c.moveToFirst()) c.getString(0) else null
                } ?: uri.lastPathSegment
            } ?: "尚未选择文件"
            otaProgress.progress=0
        }
    }
    private fun credentialOrigin():String? = try {
        var s=target.text.toString().trim().trimEnd('/')
        if(!s.contains("://"))s="http://"+s
        val u=URL(s)
        require(u.protocol in listOf("http","https") && u.host.isNotBlank() && u.userInfo==null && u.query==null && u.ref==null && u.path.isEmpty())
        u.protocol+"://"+u.host.lowercase(java.util.Locale.ROOT)+":"+if(u.port==-1)u.defaultPort else u.port
    } catch(_:Exception){null}
    private fun saveRemembered() {
        if(!rememberPassword.isChecked)return
        val origin=credentialOrigin()
        val username=user.text.toString()
        if(origin==null || username.isBlank() || rememberedScope != (origin to username)) {
            rememberPassword.isChecked=false
            toast("请先填写有效的设备地址和用户名")
            return
        }
        if(password.text.isEmpty()){credentialStore.clear();return}
        try {
            credentialStore.save(RememberedCredentials.Entry(origin,username,password.text.toString()))
            getPreferences(0).edit().putString("target",target.text.toString().trim().trimEnd('/')).apply()
        } catch(_:Exception){
            rememberPassword.isChecked=false
            toast("密码未保存：本机加密存储不可用")
        }
    }
    private fun prepareOta() {
        if(busy||closed) return toast("当前有操作正在执行")
        val uri=selectedFirmware ?: return toast("请先选择解压后的固件文件")
        val kind=G3OtaImage.Kind.values()[otaTarget.selectedItemPosition]
        val allow=allowUnsigned.isChecked
        if(kind==G3OtaImage.Kind.ESP_RAW && !allow) return toast("请主动勾选允许未签名固件")
        val base:String
        val auth:String
        try {
            var address=target.text.toString().trim().trimEnd('/')
            if(!address.contains("://")) address="http://"+address
            val u=URL(address);val p=u.host.split(".").map { it.toInt() }
            require(u.protocol=="http" && u.userInfo==null && u.query==null && u.ref==null && u.path.isEmpty() && u.port in listOf(-1,80))
            require(p.size==4 && p.all{it in 0..255} && (p[0]==10 || p[0]==192&&p[1]==168 || p[0]==172&&p[1] in 16..31))
            base=address
            auth=if(user.text.isNotEmpty()) android.util.Base64.encodeToString((user.text.toString()+":"+password.text.toString()).toByteArray(Charsets.UTF_8),android.util.Base64.NO_WRAP) else ""
        } catch(e:Exception){return toast("请输入 G3 的局域网 IPv4 地址")}
        saveRemembered()
        stopPoll()
        busy=true;otaStart.isEnabled=false;otaProgress.progress=0
        val oldOrientation=requestedOrientation
        requestedOrientation=android.content.pm.ActivityInfo.SCREEN_ORIENTATION_LOCKED
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        fun finish(){busy=false;otaStart.isEnabled=true;requestedOrientation=oldOrientation;window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)}
        worker.execute {
            try {
                val bytes=contentResolver.openInputStream(uri)?.use { input ->
                    val out=java.io.ByteArrayOutputStream();val buffer=ByteArray(8192)
                    while(true){val n=input.read(buffer);if(n<0)break;require(out.size()+n<=G3OtaImage.MAX_BYTES){"文件太大，请选择 OTA 应用镜像而不是全量或 ZIP"};out.write(buffer,0,n)}
                    out.toByteArray()
                } ?: error("不能打开固件文件")
                G3OtaImage.validate(bytes,kind,allow)
                val sha=G3OtaImage.digest(bytes)
                handler.post {
                    if(closed)return@post
                    val dialog=AlertDialog.Builder(this).setTitle("确认本地固件升级")
                        .setMessage("目标："+base+"\n类型："+kind+"\n大小："+bytes.size+" 字节\nSHA256："+sha+"\n保持外部供电。升级期间不要断电或关闭 App。")
                        .setNegativeButton("取消"){_,_->finish()}
                        .setPositiveButton("确认升级"){_,_->
                            append("========== 本地固件升级 · "+kind+" ==========")
                            worker.execute {
                                try {
                                    G3LocalOta(base,auth,{s->handler.post{if(!closed)append(s)}},{p->handler.post{if(!closed)otaProgress.progress=p}}).install(bytes,kind,allow)
                                } catch(e:Exception){handler.post{if(!closed)append("未确认完成："+e.message+"；不要盲目重试，先查询状态")}}
                                finally{handler.post{if(!closed)finish()}}
                            }
                        }.create()
                    dialog.setOnCancelListener{finish()}
                    dialog.show()
                }
            } catch(e:Exception){handler.post{if(!closed){append("固件检查失败："+e.message);finish()}}}
        }
    }
    private fun toast(s:String) { Toast.makeText(this,s,Toast.LENGTH_SHORT).show() }
    private fun stopPoll() { polling=false; handler.removeCallbacks(pollTask); poll.text="开始只读轮询" }
    override fun onStop() { saveRemembered(); stopPoll(); super.onStop() }
    override fun onDestroy() { closed=true; worker.shutdownNow(); super.onDestroy() }
    private fun append(s:String) { log.append(s).append("\n"); if(log.length>1000000) log.delete(0,log.length-1000000); output.text=log.toString() }
    private fun submit(all:Boolean) {
        if(busy) { if(polling) handler.postDelayed(pollTask,500); return }
        val reqs=try {
            var base=target.text.toString().trim().trimEnd('/')
            if(!base.contains("://")) base="http://"+base
            val url=URL(base)
            require(url.protocol in listOf("http","https") && url.host.isNotBlank() && url.userInfo==null && url.query==null && url.ref==null && url.path.isEmpty())
            val cmd=action.text.toString().trim(); require(cmd.isNotEmpty())
            val auth=if(user.text.isNotEmpty()) android.util.Base64.encodeToString((user.text.toString()+":"+password.text.toString()).toByteArray(),android.util.Base64.NO_WRAP) else ""
            getPreferences(0).edit().putString("target",base).apply()
            if(all) reads.filterNot { it in sensitiveReads }.map { Request(base,it,JSONObject(),auth) } else listOf(Request(base,cmd,JSONObject(params.text.toString().ifBlank{"{}"}),auth))
        } catch(e:Exception) { stopPoll(); toast("地址或 JSON 参数无效"); return }
        saveRemembered()
        if(polling && reqs.any { it.action !in reads }) { stopPoll(); return }
        if(reqs.any { it.action !in reads }) {
            AlertDialog.Builder(this).setTitle("确认执行非只读命令").setMessage(reqs.first().action).setNegativeButton("取消",null).setPositiveButton("执行"){_,_-> execute(reqs)}.show()
        } else execute(reqs)
    }
    private fun execute(reqs:List<Request>) {
        if(busy || closed) return
        busy=true
        worker.execute {
            for(r in reqs) {
                val result=try { call(r) } catch(e:Exception) { "ERROR: "+e.toString() }
                handler.post { if(!closed) append("========== "+r.action+" · "+java.text.SimpleDateFormat("HH:mm:ss.SSS",java.util.Locale.US).format(java.util.Date())+" ==========\n"+result) }
            }
            handler.post { busy=false; if(!closed && polling) handler.postDelayed(pollTask,listOf(1000L,2000L,5000L,10000L,30000L)[interval.selectedItemPosition]) }
        }
    }
    private fun pack(p:MessagePacker,v:Any?) {
        when(v) {
            null,JSONObject.NULL -> p.packNil()
            is JSONObject -> { p.packMapHeader(v.length()); val keys=v.keys(); while(keys.hasNext()){val k=keys.next();p.packString(k);pack(p,v.get(k))} }
            is JSONArray -> { p.packArrayHeader(v.length()); for(i in 0 until v.length()) pack(p,v.get(i)) }
            is Boolean -> p.packBoolean(v)
            is Int -> p.packInt(v)
            is Long -> p.packLong(v)
            is Number -> p.packDouble(v.toDouble())
            else -> p.packString(v.toString())
        }
    }
    private fun call(r:Request):String {
        val p=MessagePack.newDefaultBufferPacker()
        val body=p.use { pack(it,JSONObject().put("request_id",UUID.randomUUID().toString().replace("-","")).put("action",r.action).put("params",r.params)); it.toByteArray() }
        val c=URL(r.url+"/api/v1/command").openConnection() as HttpURLConnection
        val start=System.currentTimeMillis()
        try {
            c.requestMethod="POST"; c.instanceFollowRedirects=false; c.connectTimeout=8000; c.readTimeout=8000; c.doOutput=true
            c.setRequestProperty("Content-Type","application/msgpack")
            if(r.auth.isNotEmpty()) c.setRequestProperty("Authorization","Basic "+r.auth)
            c.outputStream.use { it.write(body) }
            val code=c.responseCode
            val bytes=(if(code>=400)c.errorStream else c.inputStream)?.use { input -> val out=java.io.ByteArrayOutputStream(); val b=ByteArray(4096); while(out.size()<262144){val n=input.read(b,0,minOf(b.size,262144-out.size()));if(n<0)break;out.write(b,0,n)};out.toByteArray() } ?: byteArrayOf()
            val raw=try { MessagePack.newDefaultUnpacker(bytes).use { val value=it.unpackValue(); require(!it.hasNext()); require(value.isMapValue || value.isArrayValue); value.toJson() } } catch(e:Exception){String(bytes,Charsets.UTF_8)}
            val pretty=try { JSONObject(raw).toString(2) } catch(e:Exception){raw}
            return "HTTP "+code+" · "+(System.currentTimeMillis()-start)+" ms\n"+pretty
        } finally { c.disconnect() }
    }
}
