package io.github.doa2011.g3provision

import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.UserInfo
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import java.net.InetSocketAddress
import java.net.Socket

/** OpenWrt session: three hosts overrides plus temporary LAN TCP 443/8883 DNAT, with exact cleanup. */
object RouterBootstrap {
    data class Result(val output: String, val sessionId: String = "", val hostFingerprint: String = "")

    /** Supplies the already-entered password to JSch's password and keyboard-interactive callbacks. */
    private class PasswordAuth(private val secret: String) : UserInfo, com.jcraft.jsch.UIKeyboardInteractive {
        override fun getPassword(): String = secret
        override fun getPassphrase(): String? = null
        override fun promptPassword(message: String): Boolean = true
        override fun promptPassphrase(message: String): Boolean = false
        override fun promptYesNo(message: String): Boolean = false
        override fun showMessage(message: String) {}
        override fun promptKeyboardInteractive(
            destination: String, name: String, instruction: String,
            prompt: Array<String>, echo: BooleanArray
        ): Array<String> = Array(prompt.size) { index ->
            if (index < echo.size && echo[index]) "" else secret
        }
    }

    private class AcceptHostKey : HostKeyRepository {
        var fingerprint: String = ""
        override fun check(host: String, key: ByteArray): Int {
            fingerprint = "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(key))
            return HostKeyRepository.OK
        }
        override fun getHostKey(): Array<HostKey> = emptyArray()
        override fun getHostKey(host: String?, type: String?): Array<HostKey> = emptyArray()
        override fun add(hostkey: HostKey, ui: UserInfo?) {}
        override fun remove(host: String?, type: String?) {}
        override fun remove(host: String?, type: String?, key: ByteArray?) {}
        override fun getKnownHostsRepositoryID(): String = "G3 automatic SSH host key acceptance"
    }

    fun prepare(routerIp: String, user: String, password: String, phoneIp: String): Result {
        require(validIp(routerIp) && validIp(phoneIp) && routerIp != phoneIp)
        require(user.isNotBlank() && password.isNotEmpty())
        val id = UUID.randomUUID().toString().replace("-", "")
        val script = prepareScript(id, routerIp, phoneIp)
        val r = run(routerIp,user,password,script)
        return Result(r.first,id,r.second)
    }

    fun cleanup(routerIp: String, user: String, password: String, sessionId: String): Result {
        require(validIp(routerIp) && sessionId.matches(Regex("[a-f0-9]{32}")))
        require(user.isNotBlank() && password.isNotEmpty())
        val script = cleanupScript(sessionId)
        val r = run(routerIp,user,password,script)
        return Result(r.first,sessionId,r.second)
    }

    internal fun prepareScript(id:String, routerIp:String, phoneIp:String):String {
        require(id.matches(Regex("[a-f0-9]{32}")) && validIp(routerIp) && validIp(phoneIp) && routerIp!=phoneIp)
        val domains=listOf(
            "newlifemulti.daikin-china.com.cn",
            "newlifemulti-cdh.daikin-china.com.cn",
            "newlifemulti-cdh-core.daikin-china.com.cn"
        )
        val https="g3mig_${id}_https"
        val mqtt="g3mig_${id}_mqtt"
        val domainList=domains.joinToString(" ")
        return """
set -eu
ID='$id'; PHONE='$phoneIp'; ROUTER='$routerIp'
HTTPS='$https'; MQTT='$mqtt'
SESSION="/root/g3-migration-${'$'}ID.session"
FWBACK="/root/g3-migration-${'$'}ID.firewall.bak"
HOSTBACK="/root/g3-migration-${'$'}ID.hosts.bak"
HOSTTMP="/etc/hosts.g3mig-${'$'}ID.tmp"
MARK_BEGIN="# BEGIN G3MIG-${'$'}ID"
MARK_END="# END G3MIG-${'$'}ID"
[ -z "$(uci changes firewall)" ] || { echo 'Firewall has pending UCI changes' >&2; exit 62; }
uci -q get dhcp.@dnsmasq[0] >/dev/null
[ "$(uci -q get dhcp.@dnsmasq[0].nohosts || echo 0)" != "1" ] || { echo 'dnsmasq nohosts is enabled' >&2; exit 64; }
[ -f /etc/hosts ] || { echo '/etc/hosts is missing' >&2; exit 65; }
[ ! -e "${'$'}SESSION" ] && [ ! -e "${'$'}FWBACK" ] && [ ! -e "${'$'}HOSTBACK" ] || { echo 'Migration session files already exist' >&2; exit 63; }
for s in "${'$'}HTTPS" "${'$'}MQTT"; do
  ! uci -q get "firewall.${'$'}s" >/dev/null 2>&1 || { echo "Firewall section already exists: ${'$'}s" >&2; exit 63; }
done
for d in $domainList; do
  if awk -v d="${'$'}d" '$1 !~ /^#/ { for(i=2;i<=NF;i++) if(${ ' } END { exit !found }' /etc/hosts; then
    echo "Conflicting /etc/hosts entry for ${'$'}d" >&2; exit 66
  fi
done
grep -Fq "BEGIN G3MIG-${'$'}ID" /etc/hosts && { echo 'Migration marker already exists' >&2; exit 67; } || true
umask 077
cp /etc/config/firewall "${'$'}FWBACK"
cp /etc/hosts "${'$'}HOSTBACK"
rollback() {
  rc=${'$'}?
  if [ "${'$'}rc" -ne 0 ]; then
    [ ! -f "${'$'}FWBACK" ] || cp "${'$'}FWBACK" /etc/config/firewall
    [ ! -f "${'$'}HOSTBACK" ] || cp "${'$'}HOSTBACK" /etc/hosts
    uci revert firewall || true
    /etc/init.d/firewall reload || true
    /etc/init.d/dnsmasq restart || true
    rm -f "${'$'}SESSION" "${'$'}FWBACK" "${'$'}HOSTBACK" "${'$'}HOSTTMP"
  fi
}
trap rollback EXIT HUP INT TERM
cat /etc/hosts > "${'$'}HOSTTMP"
printf '\n%s\n%s %s\n%s\n' "${'$'}MARK_BEGIN" "${'$'}ROUTER" "$domainList" "${'$'}MARK_END" >> "${'$'}HOSTTMP"
chmod 644 "${'$'}HOSTTMP"
mv "${'$'}HOSTTMP" /etc/hosts

uci set firewall.${'$'}HTTPS=redirect
uci set firewall.${'$'}HTTPS.name='G3 migration HTTPS'
uci set firewall.${'$'}HTTPS.g3mig_owner="${'$'}ID"
uci set firewall.${'$'}HTTPS.src=lan
uci set firewall.${'$'}HTTPS.src_dip="${'$'}ROUTER"
uci set firewall.${'$'}HTTPS.src_dport=443
uci set firewall.${'$'}HTTPS.dest=lan
uci set firewall.${'$'}HTTPS.dest_ip="${'$'}PHONE"
uci set firewall.${'$'}HTTPS.dest_port=8443
uci set firewall.${'$'}HTTPS.proto=tcp
uci set firewall.${'$'}HTTPS.target=DNAT

uci set firewall.${'$'}MQTT=redirect
uci set firewall.${'$'}MQTT.name='G3 migration MQTT TLS'
uci set firewall.${'$'}MQTT.g3mig_owner="${'$'}ID"
uci set firewall.${'$'}MQTT.src=lan
uci set firewall.${'$'}MQTT.src_dip="${'$'}ROUTER"
uci set firewall.${'$'}MQTT.src_dport=8883
uci set firewall.${'$'}MQTT.dest=lan
uci set firewall.${'$'}MQTT.dest_ip="${'$'}PHONE"
uci set firewall.${'$'}MQTT.dest_port=18883
uci set firewall.${'$'}MQTT.proto=tcp
uci set firewall.${'$'}MQTT.target=DNAT
uci commit firewall
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart

for d in $domainList; do
  nslookup "${'$'}d" 127.0.0.1 | grep -Fq "${'$'}ROUTER" || { echo "dnsmasq did not resolve ${'$'}d to ${'$'}ROUTER" >&2; exit 68; }
done
[ "$(uci -q get firewall.${'$'}HTTPS.g3mig_owner)" = "${'$'}ID" ]
[ "$(uci -q get firewall.${'$'}MQTT.g3mig_owner)" = "${'$'}ID" ]
[ "$(uci -q get firewall.${'$'}HTTPS.dest_ip)" = "${'$'}PHONE" ]
[ "$(uci -q get firewall.${'$'}MQTT.dest_ip)" = "${'$'}PHONE" ]

if command -v fw4 >/dev/null 2>&1; then
  RULES="/tmp/g3mig-${'$'}ID.nft"
  nft -a list ruleset > "${'$'}RULES"
  grep -F 'G3 migration HTTPS' "${'$'}RULES" | grep -F "${'$'}PHONE" | grep -F '8443' >/dev/null
  grep -F 'G3 migration MQTT TLS' "${'$'}RULES" | grep -F "${'$'}PHONE" | grep -F '18883' >/dev/null
  BACKEND=fw4
elif command -v fw3 >/dev/null 2>&1; then
  RULES="/tmp/g3mig-${'$'}ID.iptables"
  iptables-save -t nat > "${'$'}RULES"
  grep -F 'G3 migration HTTPS' "${'$'}RULES" | grep -F "${'$'}PHONE:8443" >/dev/null
  grep -F 'G3 migration MQTT TLS' "${'$'}RULES" | grep -F "${'$'}PHONE:18883" >/dev/null
  BACKEND=fw3
else
  echo 'Neither fw3 nor fw4 is available' >&2; exit 70
fi
printf 'id=%s\nrouter=%s\nphone=%s\nbackend=%s\n' "${'$'}ID" "${'$'}ROUTER" "${'$'}PHONE" "${'$'}BACKEND" > "${'$'}SESSION"
chmod 600 "${'$'}SESSION"
trap - EXIT HUP INT TERM
rm -f "${'$'}FWBACK" "${'$'}HOSTBACK" "${'$'}RULES"
echo "WARNING: TCP 443/8883 DNAT on the router LAN IP is global for LAN clients using these destinations; it is not restricted to the G3 device."
echo "ACTIVE ${'
""".trimIndent()+"\n"
    }

    internal fun cleanupScript(id:String):String {
        require(id.matches(Regex("[a-f0-9]{32}")))
        val https="g3mig_${id}_https"
        val mqtt="g3mig_${id}_mqtt"
        val domains=listOf(
            "newlifemulti.daikin-china.com.cn",
            "newlifemulti-cdh.daikin-china.com.cn",
            "newlifemulti-cdh-core.daikin-china.com.cn"
        )
        val domainList=domains.joinToString(" ")
        return """
set -eu
ID='$id'; HTTPS='$https'; MQTT='$mqtt'
SESSION="/root/g3-migration-${'$'}ID.session"
FWROLL="/tmp/g3-migration-${'$'}ID.firewall.cleanup"
HOSTROLL="/tmp/g3-migration-${'$'}ID.hosts.cleanup"
HOSTTMP="/etc/hosts.g3mig-${'$'}ID.cleanup.tmp"
MARK_BEGIN="# BEGIN G3MIG-${'$'}ID"
MARK_END="# END G3MIG-${'$'}ID"
[ -z "$(uci changes firewall)" ] || { echo 'Firewall has pending UCI changes' >&2; exit 62; }
[ -f "${'$'}SESSION" ] && grep -Fqx "id=${'$'}ID" "${'$'}SESSION" || { echo 'Session file missing or mismatched' >&2; exit 71; }
[ -f /etc/hosts ] || exit 65
[ -f /etc/config/firewall ] || exit 65
[ "$(uci -q get firewall.${'$'}HTTPS.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'HTTPS rule owner mismatch' >&2; exit 72; }
[ "$(uci -q get firewall.${'$'}MQTT.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'MQTT rule owner mismatch' >&2; exit 72; }
umask 077
cp /etc/config/firewall "${'$'}FWROLL"
cp /etc/hosts "${'$'}HOSTROLL"
rollback() {
  rc=${'$'}?
  if [ "${'$'}rc" -ne 0 ]; then
    cp "${'$'}FWROLL" /etc/config/firewall
    cp "${'$'}HOSTROLL" /etc/hosts
    uci revert firewall || true
    /etc/init.d/firewall reload || true
    /etc/init.d/dnsmasq restart || true
  fi
  rm -f "${'$'}FWROLL" "${'$'}HOSTROLL" "${'$'}HOSTTMP"
}
trap rollback EXIT HUP INT TERM
awk -v b="${'$'}MARK_BEGIN" -v e="${'$'}MARK_END" '
  ${'$'}0==b { if (inside || begin_seen) exit 2; inside=1; begin_seen=1; next }
  ${'$'}0==e { if (!inside || end_seen) exit 3; inside=0; end_seen=1; next }
  !inside { print }
  END { if (inside || !begin_seen || !end_seen) exit 4 }
' /etc/hosts > "${'$'}HOSTTMP"
chmod 644 "${'$'}HOSTTMP"
mv "${'$'}HOSTTMP" /etc/hosts
uci -q delete firewall.${'$'}HTTPS
uci -q delete firewall.${'$'}MQTT
uci commit firewall
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart
! uci -q get firewall.${'$'}HTTPS >/dev/null 2>&1
! uci -q get firewall.${'$'}MQTT >/dev/null 2>&1
! grep -Fq "BEGIN G3MIG-${'$'}ID" /etc/hosts
! grep -Fq "END G3MIG-${'$'}ID" /etc/hosts
rm -f "${'$'}SESSION" "/root/g3-migration-${'$'}ID.firewall.bak" "/root/g3-migration-${'$'}ID.hosts.bak" "/tmp/g3mig-${'$'}ID.nft" "/tmp/g3mig-${'$'}ID.iptables"
trap - EXIT HUP INT TERM
rm -f "${'$'}FWROLL" "${'$'}HOSTROLL"
echo "CLEANED ${'$'}ID hosts=3-domains dnat=443,8883"
""".trimIndent()+"\n"
    }

    private fun run(host: String, user: String, password: String, script: String): Pair<String,String> {
        // Distinguish LAN reachability/Dropbear port failures from SSH authentication and exec-channel failures.
        try {
            Socket().use { probe ->
                probe.connect(InetSocketAddress(host, 22), 4000)
            }
        } catch (e: Exception) {
            throw IllegalStateException("TCP 22 不可达：请确认手机与 OpenWrt 在同一 LAN、路由器 IP 正确且 Dropbear 正在监听。原始错误：${e.message}", e)
        }

        val keys = AcceptHostKey()
        val session = JSch().getSession(user,host,22)
        session.setPassword(password)
        session.setUserInfo(PasswordAuth(password))
        session.hostKeyRepository = keys
        session.setConfig("StrictHostKeyChecking","yes")
        session.setConfig("PreferredAuthentications","keyboard-interactive,password")
        try {
            try {
                session.connect(15000)
            } catch (e: Exception) {
                throw IllegalStateException("TCP 22 可达，但 SSH 握手/认证失败：请检查账号、密码、Dropbear 认证配置。原始错误：${e.message}", e)
            }
            val channel = try {
                session.openChannel("exec") as com.jcraft.jsch.ChannelExec
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已连接，但无法创建 exec 命令通道：${e.message}", e)
            }
            channel.setCommand("sh -s")
            val stdout = ByteArrayOutputStream()
            val stderr = ByteArrayOutputStream()
            channel.setOutputStream(stdout)
            channel.setErrStream(stderr)
            try {
                channel.connect(12000)
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已认证，但 exec 通道建立超时：${e.message}", e)
            }
            channel.outputStream.use { it.write(script.toByteArray(StandardCharsets.UTF_8)); it.flush() }
            val deadline = System.currentTimeMillis() + 25000
            while (!channel.isClosed && System.currentTimeMillis() < deadline) Thread.sleep(100)
            if (!channel.isClosed) { channel.disconnect(); error("OpenWrt SSH 命令执行超过 25 秒") }
            val output = stdout.toString("UTF-8") + stderr.toString("UTF-8")
            val code = channel.exitStatus
            channel.disconnect()
            check(code == 0) { "OpenWrt 命令失败（退出码 $code）：$output" }
            return output to keys.fingerprint
        } finally { session.disconnect() }
    }

    private fun validIp(ip: String): Boolean = ip.matches(Regex("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) &&
        ip.split(".").all { it.toInt() in 0..255 }
} }i==d) found=1 } END { exit !found }' /etc/hosts; then
    echo "Conflicting /etc/hosts entry for ${'$'}d" >&2; exit 66
  fi
done
grep -Fq "BEGIN G3MIG-${'$'}ID" /etc/hosts && { echo 'Migration marker already exists' >&2; exit 67; } || true
umask 077
cp /etc/config/firewall "${'$'}FWBACK"
cp /etc/hosts "${'$'}HOSTBACK"
rollback() {
  rc=${'$'}?
  if [ "${'$'}rc" -ne 0 ]; then
    [ ! -f "${'$'}FWBACK" ] || cp "${'$'}FWBACK" /etc/config/firewall
    [ ! -f "${'$'}HOSTBACK" ] || cp "${'$'}HOSTBACK" /etc/hosts
    uci revert firewall || true
    /etc/init.d/firewall reload || true
    /etc/init.d/dnsmasq restart || true
    rm -f "${'$'}SESSION" "${'$'}FWBACK" "${'$'}HOSTBACK" "${'$'}HOSTTMP"
  fi
}
trap rollback EXIT HUP INT TERM
cat /etc/hosts > "${'$'}HOSTTMP"
printf '\n%s\n%s %s\n%s\n' "${'$'}MARK_BEGIN" "${'$'}ROUTER" "$domainList" "${'$'}MARK_END" >> "${'$'}HOSTTMP"
chmod 644 "${'$'}HOSTTMP"
mv "${'$'}HOSTTMP" /etc/hosts

uci set firewall.${'$'}HTTPS=redirect
uci set firewall.${'$'}HTTPS.name='G3 migration HTTPS'
uci set firewall.${'$'}HTTPS.g3mig_owner="${'$'}ID"
uci set firewall.${'$'}HTTPS.src=lan
uci set firewall.${'$'}HTTPS.src_dip="${'$'}ROUTER"
uci set firewall.${'$'}HTTPS.src_dport=443
uci set firewall.${'$'}HTTPS.dest=lan
uci set firewall.${'$'}HTTPS.dest_ip="${'$'}PHONE"
uci set firewall.${'$'}HTTPS.dest_port=8443
uci set firewall.${'$'}HTTPS.proto=tcp
uci set firewall.${'$'}HTTPS.target=DNAT

uci set firewall.${'$'}MQTT=redirect
uci set firewall.${'$'}MQTT.name='G3 migration MQTT TLS'
uci set firewall.${'$'}MQTT.g3mig_owner="${'$'}ID"
uci set firewall.${'$'}MQTT.src=lan
uci set firewall.${'$'}MQTT.src_dip="${'$'}ROUTER"
uci set firewall.${'$'}MQTT.src_dport=8883
uci set firewall.${'$'}MQTT.dest=lan
uci set firewall.${'$'}MQTT.dest_ip="${'$'}PHONE"
uci set firewall.${'$'}MQTT.dest_port=18883
uci set firewall.${'$'}MQTT.proto=tcp
uci set firewall.${'$'}MQTT.target=DNAT
uci commit firewall
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart

for d in $domainList; do
  nslookup "${'$'}d" 127.0.0.1 | grep -Fq "${'$'}ROUTER" || { echo "dnsmasq did not resolve ${'$'}d to ${'$'}ROUTER" >&2; exit 68; }
done
[ "$(uci -q get firewall.${'$'}HTTPS.g3mig_owner)" = "${'$'}ID" ]
[ "$(uci -q get firewall.${'$'}MQTT.g3mig_owner)" = "${'$'}ID" ]
[ "$(uci -q get firewall.${'$'}HTTPS.dest_ip)" = "${'$'}PHONE" ]
[ "$(uci -q get firewall.${'$'}MQTT.dest_ip)" = "${'$'}PHONE" ]

if command -v fw4 >/dev/null 2>&1; then
  RULES="/tmp/g3mig-${'$'}ID.nft"
  nft -a list ruleset > "${'$'}RULES"
  grep -F 'G3 migration HTTPS' "${'$'}RULES" | grep -F "${'$'}PHONE" | grep -F '8443' >/dev/null
  grep -F 'G3 migration MQTT TLS' "${'$'}RULES" | grep -F "${'$'}PHONE" | grep -F '18883' >/dev/null
  BACKEND=fw4
elif command -v fw3 >/dev/null 2>&1; then
  RULES="/tmp/g3mig-${'$'}ID.iptables"
  iptables-save -t nat > "${'$'}RULES"
  grep -F 'G3 migration HTTPS' "${'$'}RULES" | grep -F "${'$'}PHONE:8443" >/dev/null
  grep -F 'G3 migration MQTT TLS' "${'$'}RULES" | grep -F "${'$'}PHONE:18883" >/dev/null
  BACKEND=fw3
else
  echo 'Neither fw3 nor fw4 is available' >&2; exit 70
fi
printf 'id=%s\nrouter=%s\nphone=%s\nbackend=%s\n' "${'$'}ID" "${'$'}ROUTER" "${'$'}PHONE" "${'$'}BACKEND" > "${'$'}SESSION"
chmod 600 "${'$'}SESSION"
trap - EXIT HUP INT TERM
rm -f "${'$'}FWBACK" "${'$'}HOSTBACK" "${'$'}RULES"
echo "ACTIVE ${'$'}ID backend=${'$'}BACKEND dns=hosts domains=3 global-lan-dnat=443,8883"
""".trimIndent()+"\n"
    }

    internal fun cleanupScript(id:String):String {
        require(id.matches(Regex("[a-f0-9]{32}")))
        val https="g3mig_${id}_https"
        val mqtt="g3mig_${id}_mqtt"
        val domains=listOf(
            "newlifemulti.daikin-china.com.cn",
            "newlifemulti-cdh.daikin-china.com.cn",
            "newlifemulti-cdh-core.daikin-china.com.cn"
        )
        val domainList=domains.joinToString(" ")
        return """
set -eu
ID='$id'; HTTPS='$https'; MQTT='$mqtt'
SESSION="/root/g3-migration-${'$'}ID.session"
FWROLL="/tmp/g3-migration-${'$'}ID.firewall.cleanup"
HOSTROLL="/tmp/g3-migration-${'$'}ID.hosts.cleanup"
HOSTTMP="/etc/hosts.g3mig-${'$'}ID.cleanup.tmp"
MARK_BEGIN="# BEGIN G3MIG-${'$'}ID"
MARK_END="# END G3MIG-${'$'}ID"
[ -z "$(uci changes firewall)" ] || { echo 'Firewall has pending UCI changes' >&2; exit 62; }
[ -f "${'$'}SESSION" ] && grep -Fqx "id=${'$'}ID" "${'$'}SESSION" || { echo 'Session file missing or mismatched' >&2; exit 71; }
[ -f /etc/hosts ] || exit 65
[ -f /etc/config/firewall ] || exit 65
[ "$(uci -q get firewall.${'$'}HTTPS.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'HTTPS rule owner mismatch' >&2; exit 72; }
[ "$(uci -q get firewall.${'$'}MQTT.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'MQTT rule owner mismatch' >&2; exit 72; }
umask 077
cp /etc/config/firewall "${'$'}FWROLL"
cp /etc/hosts "${'$'}HOSTROLL"
rollback() {
  rc=${'$'}?
  if [ "${'$'}rc" -ne 0 ]; then
    cp "${'$'}FWROLL" /etc/config/firewall
    cp "${'$'}HOSTROLL" /etc/hosts
    uci revert firewall || true
    /etc/init.d/firewall reload || true
    /etc/init.d/dnsmasq restart || true
  fi
  rm -f "${'$'}FWROLL" "${'$'}HOSTROLL" "${'$'}HOSTTMP"
}
trap rollback EXIT HUP INT TERM
awk -v b="${'$'}MARK_BEGIN" -v e="${'$'}MARK_END" '
  ${'$'}0==b { if (inside || begin_seen) exit 2; inside=1; begin_seen=1; next }
  ${'$'}0==e { if (!inside || end_seen) exit 3; inside=0; end_seen=1; next }
  !inside { print }
  END { if (inside || !begin_seen || !end_seen) exit 4 }
' /etc/hosts > "${'$'}HOSTTMP"
chmod 644 "${'$'}HOSTTMP"
mv "${'$'}HOSTTMP" /etc/hosts
uci -q delete firewall.${'$'}HTTPS
uci -q delete firewall.${'$'}MQTT
uci commit firewall
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart
! uci -q get firewall.${'$'}HTTPS >/dev/null 2>&1
! uci -q get firewall.${'$'}MQTT >/dev/null 2>&1
! grep -Fq "BEGIN G3MIG-${'$'}ID" /etc/hosts
! grep -Fq "END G3MIG-${'$'}ID" /etc/hosts
rm -f "${'$'}SESSION" "/root/g3-migration-${'$'}ID.firewall.bak" "/root/g3-migration-${'$'}ID.hosts.bak" "/tmp/g3mig-${'$'}ID.nft" "/tmp/g3mig-${'$'}ID.iptables"
trap - EXIT HUP INT TERM
rm -f "${'$'}FWROLL" "${'$'}HOSTROLL"
echo "CLEANED ${'$'}ID hosts=3-domains dnat=443,8883"
""".trimIndent()+"\n"
    }

    private fun run(host: String, user: String, password: String, script: String): Pair<String,String> {
        // Distinguish LAN reachability/Dropbear port failures from SSH authentication and exec-channel failures.
        try {
            Socket().use { probe ->
                probe.connect(InetSocketAddress(host, 22), 4000)
            }
        } catch (e: Exception) {
            throw IllegalStateException("TCP 22 不可达：请确认手机与 OpenWrt 在同一 LAN、路由器 IP 正确且 Dropbear 正在监听。原始错误：${e.message}", e)
        }

        val keys = AcceptHostKey()
        val session = JSch().getSession(user,host,22)
        session.setPassword(password)
        session.setUserInfo(PasswordAuth(password))
        session.hostKeyRepository = keys
        session.setConfig("StrictHostKeyChecking","yes")
        session.setConfig("PreferredAuthentications","keyboard-interactive,password")
        try {
            try {
                session.connect(15000)
            } catch (e: Exception) {
                throw IllegalStateException("TCP 22 可达，但 SSH 握手/认证失败：请检查账号、密码、Dropbear 认证配置。原始错误：${e.message}", e)
            }
            val channel = try {
                session.openChannel("exec") as com.jcraft.jsch.ChannelExec
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已连接，但无法创建 exec 命令通道：${e.message}", e)
            }
            channel.setCommand("sh -s")
            val stdout = ByteArrayOutputStream()
            val stderr = ByteArrayOutputStream()
            channel.setOutputStream(stdout)
            channel.setErrStream(stderr)
            try {
                channel.connect(12000)
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已认证，但 exec 通道建立超时：${e.message}", e)
            }
            channel.outputStream.use { it.write(script.toByteArray(StandardCharsets.UTF_8)); it.flush() }
            val deadline = System.currentTimeMillis() + 25000
            while (!channel.isClosed && System.currentTimeMillis() < deadline) Thread.sleep(100)
            if (!channel.isClosed) { channel.disconnect(); error("OpenWrt SSH 命令执行超过 25 秒") }
            val output = stdout.toString("UTF-8") + stderr.toString("UTF-8")
            val code = channel.exitStatus
            channel.disconnect()
            check(code == 0) { "OpenWrt 命令失败（退出码 $code）：$output" }
            return output to keys.fingerprint
        } finally { session.disconnect() }
    }

    private fun validIp(ip: String): Boolean = ip.matches(Regex("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) &&
        ip.split(".").all { it.toInt() in 0..255 }
}}ID backend=${'
""".trimIndent()+"\n"
    }

    internal fun cleanupScript(id:String):String {
        require(id.matches(Regex("[a-f0-9]{32}")))
        val https="g3mig_${id}_https"
        val mqtt="g3mig_${id}_mqtt"
        val domains=listOf(
            "newlifemulti.daikin-china.com.cn",
            "newlifemulti-cdh.daikin-china.com.cn",
            "newlifemulti-cdh-core.daikin-china.com.cn"
        )
        val domainList=domains.joinToString(" ")
        return """
set -eu
ID='$id'; HTTPS='$https'; MQTT='$mqtt'
SESSION="/root/g3-migration-${'$'}ID.session"
FWROLL="/tmp/g3-migration-${'$'}ID.firewall.cleanup"
HOSTROLL="/tmp/g3-migration-${'$'}ID.hosts.cleanup"
HOSTTMP="/etc/hosts.g3mig-${'$'}ID.cleanup.tmp"
MARK_BEGIN="# BEGIN G3MIG-${'$'}ID"
MARK_END="# END G3MIG-${'$'}ID"
[ -z "$(uci changes firewall)" ] || { echo 'Firewall has pending UCI changes' >&2; exit 62; }
[ -f "${'$'}SESSION" ] && grep -Fqx "id=${'$'}ID" "${'$'}SESSION" || { echo 'Session file missing or mismatched' >&2; exit 71; }
[ -f /etc/hosts ] || exit 65
[ -f /etc/config/firewall ] || exit 65
[ "$(uci -q get firewall.${'$'}HTTPS.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'HTTPS rule owner mismatch' >&2; exit 72; }
[ "$(uci -q get firewall.${'$'}MQTT.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'MQTT rule owner mismatch' >&2; exit 72; }
umask 077
cp /etc/config/firewall "${'$'}FWROLL"
cp /etc/hosts "${'$'}HOSTROLL"
rollback() {
  rc=${'$'}?
  if [ "${'$'}rc" -ne 0 ]; then
    cp "${'$'}FWROLL" /etc/config/firewall
    cp "${'$'}HOSTROLL" /etc/hosts
    uci revert firewall || true
    /etc/init.d/firewall reload || true
    /etc/init.d/dnsmasq restart || true
  fi
  rm -f "${'$'}FWROLL" "${'$'}HOSTROLL" "${'$'}HOSTTMP"
}
trap rollback EXIT HUP INT TERM
awk -v b="${'$'}MARK_BEGIN" -v e="${'$'}MARK_END" '
  ${'$'}0==b { if (inside || begin_seen) exit 2; inside=1; begin_seen=1; next }
  ${'$'}0==e { if (!inside || end_seen) exit 3; inside=0; end_seen=1; next }
  !inside { print }
  END { if (inside || !begin_seen || !end_seen) exit 4 }
' /etc/hosts > "${'$'}HOSTTMP"
chmod 644 "${'$'}HOSTTMP"
mv "${'$'}HOSTTMP" /etc/hosts
uci -q delete firewall.${'$'}HTTPS
uci -q delete firewall.${'$'}MQTT
uci commit firewall
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart
! uci -q get firewall.${'$'}HTTPS >/dev/null 2>&1
! uci -q get firewall.${'$'}MQTT >/dev/null 2>&1
! grep -Fq "BEGIN G3MIG-${'$'}ID" /etc/hosts
! grep -Fq "END G3MIG-${'$'}ID" /etc/hosts
rm -f "${'$'}SESSION" "/root/g3-migration-${'$'}ID.firewall.bak" "/root/g3-migration-${'$'}ID.hosts.bak" "/tmp/g3mig-${'$'}ID.nft" "/tmp/g3mig-${'$'}ID.iptables"
trap - EXIT HUP INT TERM
rm -f "${'$'}FWROLL" "${'$'}HOSTROLL"
echo "CLEANED ${'$'}ID hosts=3-domains dnat=443,8883"
""".trimIndent()+"\n"
    }

    private fun run(host: String, user: String, password: String, script: String): Pair<String,String> {
        // Distinguish LAN reachability/Dropbear port failures from SSH authentication and exec-channel failures.
        try {
            Socket().use { probe ->
                probe.connect(InetSocketAddress(host, 22), 4000)
            }
        } catch (e: Exception) {
            throw IllegalStateException("TCP 22 不可达：请确认手机与 OpenWrt 在同一 LAN、路由器 IP 正确且 Dropbear 正在监听。原始错误：${e.message}", e)
        }

        val keys = AcceptHostKey()
        val session = JSch().getSession(user,host,22)
        session.setPassword(password)
        session.setUserInfo(PasswordAuth(password))
        session.hostKeyRepository = keys
        session.setConfig("StrictHostKeyChecking","yes")
        session.setConfig("PreferredAuthentications","keyboard-interactive,password")
        try {
            try {
                session.connect(15000)
            } catch (e: Exception) {
                throw IllegalStateException("TCP 22 可达，但 SSH 握手/认证失败：请检查账号、密码、Dropbear 认证配置。原始错误：${e.message}", e)
            }
            val channel = try {
                session.openChannel("exec") as com.jcraft.jsch.ChannelExec
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已连接，但无法创建 exec 命令通道：${e.message}", e)
            }
            channel.setCommand("sh -s")
            val stdout = ByteArrayOutputStream()
            val stderr = ByteArrayOutputStream()
            channel.setOutputStream(stdout)
            channel.setErrStream(stderr)
            try {
                channel.connect(12000)
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已认证，但 exec 通道建立超时：${e.message}", e)
            }
            channel.outputStream.use { it.write(script.toByteArray(StandardCharsets.UTF_8)); it.flush() }
            val deadline = System.currentTimeMillis() + 25000
            while (!channel.isClosed && System.currentTimeMillis() < deadline) Thread.sleep(100)
            if (!channel.isClosed) { channel.disconnect(); error("OpenWrt SSH 命令执行超过 25 秒") }
            val output = stdout.toString("UTF-8") + stderr.toString("UTF-8")
            val code = channel.exitStatus
            channel.disconnect()
            check(code == 0) { "OpenWrt 命令失败（退出码 $code）：$output" }
            return output to keys.fingerprint
        } finally { session.disconnect() }
    }

    private fun validIp(ip: String): Boolean = ip.matches(Regex("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) &&
        ip.split(".").all { it.toInt() in 0..255 }
} }i==d) found=1 } END { exit !found }' /etc/hosts; then
    echo "Conflicting /etc/hosts entry for ${'$'}d" >&2; exit 66
  fi
done
grep -Fq "BEGIN G3MIG-${'$'}ID" /etc/hosts && { echo 'Migration marker already exists' >&2; exit 67; } || true
umask 077
cp /etc/config/firewall "${'$'}FWBACK"
cp /etc/hosts "${'$'}HOSTBACK"
rollback() {
  rc=${'$'}?
  if [ "${'$'}rc" -ne 0 ]; then
    [ ! -f "${'$'}FWBACK" ] || cp "${'$'}FWBACK" /etc/config/firewall
    [ ! -f "${'$'}HOSTBACK" ] || cp "${'$'}HOSTBACK" /etc/hosts
    uci revert firewall || true
    /etc/init.d/firewall reload || true
    /etc/init.d/dnsmasq restart || true
    rm -f "${'$'}SESSION" "${'$'}FWBACK" "${'$'}HOSTBACK" "${'$'}HOSTTMP"
  fi
}
trap rollback EXIT HUP INT TERM
cat /etc/hosts > "${'$'}HOSTTMP"
printf '\n%s\n%s %s\n%s\n' "${'$'}MARK_BEGIN" "${'$'}ROUTER" "$domainList" "${'$'}MARK_END" >> "${'$'}HOSTTMP"
chmod 644 "${'$'}HOSTTMP"
mv "${'$'}HOSTTMP" /etc/hosts

uci set firewall.${'$'}HTTPS=redirect
uci set firewall.${'$'}HTTPS.name='G3 migration HTTPS'
uci set firewall.${'$'}HTTPS.g3mig_owner="${'$'}ID"
uci set firewall.${'$'}HTTPS.src=lan
uci set firewall.${'$'}HTTPS.src_dip="${'$'}ROUTER"
uci set firewall.${'$'}HTTPS.src_dport=443
uci set firewall.${'$'}HTTPS.dest=lan
uci set firewall.${'$'}HTTPS.dest_ip="${'$'}PHONE"
uci set firewall.${'$'}HTTPS.dest_port=8443
uci set firewall.${'$'}HTTPS.proto=tcp
uci set firewall.${'$'}HTTPS.target=DNAT

uci set firewall.${'$'}MQTT=redirect
uci set firewall.${'$'}MQTT.name='G3 migration MQTT TLS'
uci set firewall.${'$'}MQTT.g3mig_owner="${'$'}ID"
uci set firewall.${'$'}MQTT.src=lan
uci set firewall.${'$'}MQTT.src_dip="${'$'}ROUTER"
uci set firewall.${'$'}MQTT.src_dport=8883
uci set firewall.${'$'}MQTT.dest=lan
uci set firewall.${'$'}MQTT.dest_ip="${'$'}PHONE"
uci set firewall.${'$'}MQTT.dest_port=18883
uci set firewall.${'$'}MQTT.proto=tcp
uci set firewall.${'$'}MQTT.target=DNAT
uci commit firewall
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart

for d in $domainList; do
  nslookup "${'$'}d" 127.0.0.1 | grep -Fq "${'$'}ROUTER" || { echo "dnsmasq did not resolve ${'$'}d to ${'$'}ROUTER" >&2; exit 68; }
done
[ "$(uci -q get firewall.${'$'}HTTPS.g3mig_owner)" = "${'$'}ID" ]
[ "$(uci -q get firewall.${'$'}MQTT.g3mig_owner)" = "${'$'}ID" ]
[ "$(uci -q get firewall.${'$'}HTTPS.dest_ip)" = "${'$'}PHONE" ]
[ "$(uci -q get firewall.${'$'}MQTT.dest_ip)" = "${'$'}PHONE" ]

if command -v fw4 >/dev/null 2>&1; then
  RULES="/tmp/g3mig-${'$'}ID.nft"
  nft -a list ruleset > "${'$'}RULES"
  grep -F 'G3 migration HTTPS' "${'$'}RULES" | grep -F "${'$'}PHONE" | grep -F '8443' >/dev/null
  grep -F 'G3 migration MQTT TLS' "${'$'}RULES" | grep -F "${'$'}PHONE" | grep -F '18883' >/dev/null
  BACKEND=fw4
elif command -v fw3 >/dev/null 2>&1; then
  RULES="/tmp/g3mig-${'$'}ID.iptables"
  iptables-save -t nat > "${'$'}RULES"
  grep -F 'G3 migration HTTPS' "${'$'}RULES" | grep -F "${'$'}PHONE:8443" >/dev/null
  grep -F 'G3 migration MQTT TLS' "${'$'}RULES" | grep -F "${'$'}PHONE:18883" >/dev/null
  BACKEND=fw3
else
  echo 'Neither fw3 nor fw4 is available' >&2; exit 70
fi
printf 'id=%s\nrouter=%s\nphone=%s\nbackend=%s\n' "${'$'}ID" "${'$'}ROUTER" "${'$'}PHONE" "${'$'}BACKEND" > "${'$'}SESSION"
chmod 600 "${'$'}SESSION"
trap - EXIT HUP INT TERM
rm -f "${'$'}FWBACK" "${'$'}HOSTBACK" "${'$'}RULES"
echo "ACTIVE ${'$'}ID backend=${'$'}BACKEND dns=hosts domains=3 global-lan-dnat=443,8883"
""".trimIndent()+"\n"
    }

    internal fun cleanupScript(id:String):String {
        require(id.matches(Regex("[a-f0-9]{32}")))
        val https="g3mig_${id}_https"
        val mqtt="g3mig_${id}_mqtt"
        val domains=listOf(
            "newlifemulti.daikin-china.com.cn",
            "newlifemulti-cdh.daikin-china.com.cn",
            "newlifemulti-cdh-core.daikin-china.com.cn"
        )
        val domainList=domains.joinToString(" ")
        return """
set -eu
ID='$id'; HTTPS='$https'; MQTT='$mqtt'
SESSION="/root/g3-migration-${'$'}ID.session"
FWROLL="/tmp/g3-migration-${'$'}ID.firewall.cleanup"
HOSTROLL="/tmp/g3-migration-${'$'}ID.hosts.cleanup"
HOSTTMP="/etc/hosts.g3mig-${'$'}ID.cleanup.tmp"
MARK_BEGIN="# BEGIN G3MIG-${'$'}ID"
MARK_END="# END G3MIG-${'$'}ID"
[ -z "$(uci changes firewall)" ] || { echo 'Firewall has pending UCI changes' >&2; exit 62; }
[ -f "${'$'}SESSION" ] && grep -Fqx "id=${'$'}ID" "${'$'}SESSION" || { echo 'Session file missing or mismatched' >&2; exit 71; }
[ -f /etc/hosts ] || exit 65
[ -f /etc/config/firewall ] || exit 65
[ "$(uci -q get firewall.${'$'}HTTPS.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'HTTPS rule owner mismatch' >&2; exit 72; }
[ "$(uci -q get firewall.${'$'}MQTT.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'MQTT rule owner mismatch' >&2; exit 72; }
umask 077
cp /etc/config/firewall "${'$'}FWROLL"
cp /etc/hosts "${'$'}HOSTROLL"
rollback() {
  rc=${'$'}?
  if [ "${'$'}rc" -ne 0 ]; then
    cp "${'$'}FWROLL" /etc/config/firewall
    cp "${'$'}HOSTROLL" /etc/hosts
    uci revert firewall || true
    /etc/init.d/firewall reload || true
    /etc/init.d/dnsmasq restart || true
  fi
  rm -f "${'$'}FWROLL" "${'$'}HOSTROLL" "${'$'}HOSTTMP"
}
trap rollback EXIT HUP INT TERM
awk -v b="${'$'}MARK_BEGIN" -v e="${'$'}MARK_END" '
  ${'$'}0==b { if (inside || begin_seen) exit 2; inside=1; begin_seen=1; next }
  ${'$'}0==e { if (!inside || end_seen) exit 3; inside=0; end_seen=1; next }
  !inside { print }
  END { if (inside || !begin_seen || !end_seen) exit 4 }
' /etc/hosts > "${'$'}HOSTTMP"
chmod 644 "${'$'}HOSTTMP"
mv "${'$'}HOSTTMP" /etc/hosts
uci -q delete firewall.${'$'}HTTPS
uci -q delete firewall.${'$'}MQTT
uci commit firewall
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart
! uci -q get firewall.${'$'}HTTPS >/dev/null 2>&1
! uci -q get firewall.${'$'}MQTT >/dev/null 2>&1
! grep -Fq "BEGIN G3MIG-${'$'}ID" /etc/hosts
! grep -Fq "END G3MIG-${'$'}ID" /etc/hosts
rm -f "${'$'}SESSION" "/root/g3-migration-${'$'}ID.firewall.bak" "/root/g3-migration-${'$'}ID.hosts.bak" "/tmp/g3mig-${'$'}ID.nft" "/tmp/g3mig-${'$'}ID.iptables"
trap - EXIT HUP INT TERM
rm -f "${'$'}FWROLL" "${'$'}HOSTROLL"
echo "CLEANED ${'$'}ID hosts=3-domains dnat=443,8883"
""".trimIndent()+"\n"
    }

    private fun run(host: String, user: String, password: String, script: String): Pair<String,String> {
        // Distinguish LAN reachability/Dropbear port failures from SSH authentication and exec-channel failures.
        try {
            Socket().use { probe ->
                probe.connect(InetSocketAddress(host, 22), 4000)
            }
        } catch (e: Exception) {
            throw IllegalStateException("TCP 22 不可达：请确认手机与 OpenWrt 在同一 LAN、路由器 IP 正确且 Dropbear 正在监听。原始错误：${e.message}", e)
        }

        val keys = AcceptHostKey()
        val session = JSch().getSession(user,host,22)
        session.setPassword(password)
        session.setUserInfo(PasswordAuth(password))
        session.hostKeyRepository = keys
        session.setConfig("StrictHostKeyChecking","yes")
        session.setConfig("PreferredAuthentications","keyboard-interactive,password")
        try {
            try {
                session.connect(15000)
            } catch (e: Exception) {
                throw IllegalStateException("TCP 22 可达，但 SSH 握手/认证失败：请检查账号、密码、Dropbear 认证配置。原始错误：${e.message}", e)
            }
            val channel = try {
                session.openChannel("exec") as com.jcraft.jsch.ChannelExec
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已连接，但无法创建 exec 命令通道：${e.message}", e)
            }
            channel.setCommand("sh -s")
            val stdout = ByteArrayOutputStream()
            val stderr = ByteArrayOutputStream()
            channel.setOutputStream(stdout)
            channel.setErrStream(stderr)
            try {
                channel.connect(12000)
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已认证，但 exec 通道建立超时：${e.message}", e)
            }
            channel.outputStream.use { it.write(script.toByteArray(StandardCharsets.UTF_8)); it.flush() }
            val deadline = System.currentTimeMillis() + 25000
            while (!channel.isClosed && System.currentTimeMillis() < deadline) Thread.sleep(100)
            if (!channel.isClosed) { channel.disconnect(); error("OpenWrt SSH 命令执行超过 25 秒") }
            val output = stdout.toString("UTF-8") + stderr.toString("UTF-8")
            val code = channel.exitStatus
            channel.disconnect()
            check(code == 0) { "OpenWrt 命令失败（退出码 $code）：$output" }
            return output to keys.fingerprint
        } finally { session.disconnect() }
    }

    private fun validIp(ip: String): Boolean = ip.matches(Regex("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) &&
        ip.split(".").all { it.toInt() in 0..255 }
}}BACKEND dns=hosts domains=3 global-lan-dnat=443,8883"
""".trimIndent()+"\n"
    }

    internal fun cleanupScript(id:String):String {
        require(id.matches(Regex("[a-f0-9]{32}")))
        val https="g3mig_${id}_https"
        val mqtt="g3mig_${id}_mqtt"
        val domains=listOf(
            "newlifemulti.daikin-china.com.cn",
            "newlifemulti-cdh.daikin-china.com.cn",
            "newlifemulti-cdh-core.daikin-china.com.cn"
        )
        val domainList=domains.joinToString(" ")
        return """
set -eu
ID='$id'; HTTPS='$https'; MQTT='$mqtt'
SESSION="/root/g3-migration-${'$'}ID.session"
FWROLL="/tmp/g3-migration-${'$'}ID.firewall.cleanup"
HOSTROLL="/tmp/g3-migration-${'$'}ID.hosts.cleanup"
HOSTTMP="/etc/hosts.g3mig-${'$'}ID.cleanup.tmp"
MARK_BEGIN="# BEGIN G3MIG-${'$'}ID"
MARK_END="# END G3MIG-${'$'}ID"
[ -z "$(uci changes firewall)" ] || { echo 'Firewall has pending UCI changes' >&2; exit 62; }
[ -f "${'$'}SESSION" ] && grep -Fqx "id=${'$'}ID" "${'$'}SESSION" || { echo 'Session file missing or mismatched' >&2; exit 71; }
[ -f /etc/hosts ] || exit 65
[ -f /etc/config/firewall ] || exit 65
[ "$(uci -q get firewall.${'$'}HTTPS.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'HTTPS rule owner mismatch' >&2; exit 72; }
[ "$(uci -q get firewall.${'$'}MQTT.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'MQTT rule owner mismatch' >&2; exit 72; }
umask 077
cp /etc/config/firewall "${'$'}FWROLL"
cp /etc/hosts "${'$'}HOSTROLL"
rollback() {
  rc=${'$'}?
  if [ "${'$'}rc" -ne 0 ]; then
    cp "${'$'}FWROLL" /etc/config/firewall
    cp "${'$'}HOSTROLL" /etc/hosts
    uci revert firewall || true
    /etc/init.d/firewall reload || true
    /etc/init.d/dnsmasq restart || true
  fi
  rm -f "${'$'}FWROLL" "${'$'}HOSTROLL" "${'$'}HOSTTMP"
}
trap rollback EXIT HUP INT TERM
awk -v b="${'$'}MARK_BEGIN" -v e="${'$'}MARK_END" '
  ${'$'}0==b { if (inside || begin_seen) exit 2; inside=1; begin_seen=1; next }
  ${'$'}0==e { if (!inside || end_seen) exit 3; inside=0; end_seen=1; next }
  !inside { print }
  END { if (inside || !begin_seen || !end_seen) exit 4 }
' /etc/hosts > "${'$'}HOSTTMP"
chmod 644 "${'$'}HOSTTMP"
mv "${'$'}HOSTTMP" /etc/hosts
uci -q delete firewall.${'$'}HTTPS
uci -q delete firewall.${'$'}MQTT
uci commit firewall
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart
! uci -q get firewall.${'$'}HTTPS >/dev/null 2>&1
! uci -q get firewall.${'$'}MQTT >/dev/null 2>&1
! grep -Fq "BEGIN G3MIG-${'$'}ID" /etc/hosts
! grep -Fq "END G3MIG-${'$'}ID" /etc/hosts
rm -f "${'$'}SESSION" "/root/g3-migration-${'$'}ID.firewall.bak" "/root/g3-migration-${'$'}ID.hosts.bak" "/tmp/g3mig-${'$'}ID.nft" "/tmp/g3mig-${'$'}ID.iptables"
trap - EXIT HUP INT TERM
rm -f "${'$'}FWROLL" "${'$'}HOSTROLL"
echo "CLEANED ${'$'}ID hosts=3-domains dnat=443,8883"
""".trimIndent()+"\n"
    }

    private fun run(host: String, user: String, password: String, script: String): Pair<String,String> {
        // Distinguish LAN reachability/Dropbear port failures from SSH authentication and exec-channel failures.
        try {
            Socket().use { probe ->
                probe.connect(InetSocketAddress(host, 22), 4000)
            }
        } catch (e: Exception) {
            throw IllegalStateException("TCP 22 不可达：请确认手机与 OpenWrt 在同一 LAN、路由器 IP 正确且 Dropbear 正在监听。原始错误：${e.message}", e)
        }

        val keys = AcceptHostKey()
        val session = JSch().getSession(user,host,22)
        session.setPassword(password)
        session.setUserInfo(PasswordAuth(password))
        session.hostKeyRepository = keys
        session.setConfig("StrictHostKeyChecking","yes")
        session.setConfig("PreferredAuthentications","keyboard-interactive,password")
        try {
            try {
                session.connect(15000)
            } catch (e: Exception) {
                throw IllegalStateException("TCP 22 可达，但 SSH 握手/认证失败：请检查账号、密码、Dropbear 认证配置。原始错误：${e.message}", e)
            }
            val channel = try {
                session.openChannel("exec") as com.jcraft.jsch.ChannelExec
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已连接，但无法创建 exec 命令通道：${e.message}", e)
            }
            channel.setCommand("sh -s")
            val stdout = ByteArrayOutputStream()
            val stderr = ByteArrayOutputStream()
            channel.setOutputStream(stdout)
            channel.setErrStream(stderr)
            try {
                channel.connect(12000)
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已认证，但 exec 通道建立超时：${e.message}", e)
            }
            channel.outputStream.use { it.write(script.toByteArray(StandardCharsets.UTF_8)); it.flush() }
            val deadline = System.currentTimeMillis() + 25000
            while (!channel.isClosed && System.currentTimeMillis() < deadline) Thread.sleep(100)
            if (!channel.isClosed) { channel.disconnect(); error("OpenWrt SSH 命令执行超过 25 秒") }
            val output = stdout.toString("UTF-8") + stderr.toString("UTF-8")
            val code = channel.exitStatus
            channel.disconnect()
            check(code == 0) { "OpenWrt 命令失败（退出码 $code）：$output" }
            return output to keys.fingerprint
        } finally { session.disconnect() }
    }

    private fun validIp(ip: String): Boolean = ip.matches(Regex("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) &&
        ip.split(".").all { it.toInt() in 0..255 }
} }i==d) found=1 } END { exit !found }' /etc/hosts; then
    echo "Conflicting /etc/hosts entry for ${'$'}d" >&2; exit 66
  fi
done
grep -Fq "BEGIN G3MIG-${'$'}ID" /etc/hosts && { echo 'Migration marker already exists' >&2; exit 67; } || true
umask 077
cp /etc/config/firewall "${'$'}FWBACK"
cp /etc/hosts "${'$'}HOSTBACK"
rollback() {
  rc=${'$'}?
  if [ "${'$'}rc" -ne 0 ]; then
    [ ! -f "${'$'}FWBACK" ] || cp "${'$'}FWBACK" /etc/config/firewall
    [ ! -f "${'$'}HOSTBACK" ] || cp "${'$'}HOSTBACK" /etc/hosts
    uci revert firewall || true
    /etc/init.d/firewall reload || true
    /etc/init.d/dnsmasq restart || true
    rm -f "${'$'}SESSION" "${'$'}FWBACK" "${'$'}HOSTBACK" "${'$'}HOSTTMP"
  fi
}
trap rollback EXIT HUP INT TERM
cat /etc/hosts > "${'$'}HOSTTMP"
printf '\n%s\n%s %s\n%s\n' "${'$'}MARK_BEGIN" "${'$'}ROUTER" "$domainList" "${'$'}MARK_END" >> "${'$'}HOSTTMP"
chmod 644 "${'$'}HOSTTMP"
mv "${'$'}HOSTTMP" /etc/hosts

uci set firewall.${'$'}HTTPS=redirect
uci set firewall.${'$'}HTTPS.name='G3 migration HTTPS'
uci set firewall.${'$'}HTTPS.g3mig_owner="${'$'}ID"
uci set firewall.${'$'}HTTPS.src=lan
uci set firewall.${'$'}HTTPS.src_dip="${'$'}ROUTER"
uci set firewall.${'$'}HTTPS.src_dport=443
uci set firewall.${'$'}HTTPS.dest=lan
uci set firewall.${'$'}HTTPS.dest_ip="${'$'}PHONE"
uci set firewall.${'$'}HTTPS.dest_port=8443
uci set firewall.${'$'}HTTPS.proto=tcp
uci set firewall.${'$'}HTTPS.target=DNAT

uci set firewall.${'$'}MQTT=redirect
uci set firewall.${'$'}MQTT.name='G3 migration MQTT TLS'
uci set firewall.${'$'}MQTT.g3mig_owner="${'$'}ID"
uci set firewall.${'$'}MQTT.src=lan
uci set firewall.${'$'}MQTT.src_dip="${'$'}ROUTER"
uci set firewall.${'$'}MQTT.src_dport=8883
uci set firewall.${'$'}MQTT.dest=lan
uci set firewall.${'$'}MQTT.dest_ip="${'$'}PHONE"
uci set firewall.${'$'}MQTT.dest_port=18883
uci set firewall.${'$'}MQTT.proto=tcp
uci set firewall.${'$'}MQTT.target=DNAT
uci commit firewall
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart

for d in $domainList; do
  nslookup "${'$'}d" 127.0.0.1 | grep -Fq "${'$'}ROUTER" || { echo "dnsmasq did not resolve ${'$'}d to ${'$'}ROUTER" >&2; exit 68; }
done
[ "$(uci -q get firewall.${'$'}HTTPS.g3mig_owner)" = "${'$'}ID" ]
[ "$(uci -q get firewall.${'$'}MQTT.g3mig_owner)" = "${'$'}ID" ]
[ "$(uci -q get firewall.${'$'}HTTPS.dest_ip)" = "${'$'}PHONE" ]
[ "$(uci -q get firewall.${'$'}MQTT.dest_ip)" = "${'$'}PHONE" ]

if command -v fw4 >/dev/null 2>&1; then
  RULES="/tmp/g3mig-${'$'}ID.nft"
  nft -a list ruleset > "${'$'}RULES"
  grep -F 'G3 migration HTTPS' "${'$'}RULES" | grep -F "${'$'}PHONE" | grep -F '8443' >/dev/null
  grep -F 'G3 migration MQTT TLS' "${'$'}RULES" | grep -F "${'$'}PHONE" | grep -F '18883' >/dev/null
  BACKEND=fw4
elif command -v fw3 >/dev/null 2>&1; then
  RULES="/tmp/g3mig-${'$'}ID.iptables"
  iptables-save -t nat > "${'$'}RULES"
  grep -F 'G3 migration HTTPS' "${'$'}RULES" | grep -F "${'$'}PHONE:8443" >/dev/null
  grep -F 'G3 migration MQTT TLS' "${'$'}RULES" | grep -F "${'$'}PHONE:18883" >/dev/null
  BACKEND=fw3
else
  echo 'Neither fw3 nor fw4 is available' >&2; exit 70
fi
printf 'id=%s\nrouter=%s\nphone=%s\nbackend=%s\n' "${'$'}ID" "${'$'}ROUTER" "${'$'}PHONE" "${'$'}BACKEND" > "${'$'}SESSION"
chmod 600 "${'$'}SESSION"
trap - EXIT HUP INT TERM
rm -f "${'$'}FWBACK" "${'$'}HOSTBACK" "${'$'}RULES"
echo "ACTIVE ${'$'}ID backend=${'$'}BACKEND dns=hosts domains=3 global-lan-dnat=443,8883"
""".trimIndent()+"\n"
    }

    internal fun cleanupScript(id:String):String {
        require(id.matches(Regex("[a-f0-9]{32}")))
        val https="g3mig_${id}_https"
        val mqtt="g3mig_${id}_mqtt"
        val domains=listOf(
            "newlifemulti.daikin-china.com.cn",
            "newlifemulti-cdh.daikin-china.com.cn",
            "newlifemulti-cdh-core.daikin-china.com.cn"
        )
        val domainList=domains.joinToString(" ")
        return """
set -eu
ID='$id'; HTTPS='$https'; MQTT='$mqtt'
SESSION="/root/g3-migration-${'$'}ID.session"
FWROLL="/tmp/g3-migration-${'$'}ID.firewall.cleanup"
HOSTROLL="/tmp/g3-migration-${'$'}ID.hosts.cleanup"
HOSTTMP="/etc/hosts.g3mig-${'$'}ID.cleanup.tmp"
MARK_BEGIN="# BEGIN G3MIG-${'$'}ID"
MARK_END="# END G3MIG-${'$'}ID"
[ -z "$(uci changes firewall)" ] || { echo 'Firewall has pending UCI changes' >&2; exit 62; }
[ -f "${'$'}SESSION" ] && grep -Fqx "id=${'$'}ID" "${'$'}SESSION" || { echo 'Session file missing or mismatched' >&2; exit 71; }
[ -f /etc/hosts ] || exit 65
[ -f /etc/config/firewall ] || exit 65
[ "$(uci -q get firewall.${'$'}HTTPS.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'HTTPS rule owner mismatch' >&2; exit 72; }
[ "$(uci -q get firewall.${'$'}MQTT.g3mig_owner || true)" = "${'$'}ID" ] || { echo 'MQTT rule owner mismatch' >&2; exit 72; }
umask 077
cp /etc/config/firewall "${'$'}FWROLL"
cp /etc/hosts "${'$'}HOSTROLL"
rollback() {
  rc=${'$'}?
  if [ "${'$'}rc" -ne 0 ]; then
    cp "${'$'}FWROLL" /etc/config/firewall
    cp "${'$'}HOSTROLL" /etc/hosts
    uci revert firewall || true
    /etc/init.d/firewall reload || true
    /etc/init.d/dnsmasq restart || true
  fi
  rm -f "${'$'}FWROLL" "${'$'}HOSTROLL" "${'$'}HOSTTMP"
}
trap rollback EXIT HUP INT TERM
awk -v b="${'$'}MARK_BEGIN" -v e="${'$'}MARK_END" '
  ${'$'}0==b { if (inside || begin_seen) exit 2; inside=1; begin_seen=1; next }
  ${'$'}0==e { if (!inside || end_seen) exit 3; inside=0; end_seen=1; next }
  !inside { print }
  END { if (inside || !begin_seen || !end_seen) exit 4 }
' /etc/hosts > "${'$'}HOSTTMP"
chmod 644 "${'$'}HOSTTMP"
mv "${'$'}HOSTTMP" /etc/hosts
uci -q delete firewall.${'$'}HTTPS
uci -q delete firewall.${'$'}MQTT
uci commit firewall
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart
! uci -q get firewall.${'$'}HTTPS >/dev/null 2>&1
! uci -q get firewall.${'$'}MQTT >/dev/null 2>&1
! grep -Fq "BEGIN G3MIG-${'$'}ID" /etc/hosts
! grep -Fq "END G3MIG-${'$'}ID" /etc/hosts
rm -f "${'$'}SESSION" "/root/g3-migration-${'$'}ID.firewall.bak" "/root/g3-migration-${'$'}ID.hosts.bak" "/tmp/g3mig-${'$'}ID.nft" "/tmp/g3mig-${'$'}ID.iptables"
trap - EXIT HUP INT TERM
rm -f "${'$'}FWROLL" "${'$'}HOSTROLL"
echo "CLEANED ${'$'}ID hosts=3-domains dnat=443,8883"
""".trimIndent()+"\n"
    }

    private fun run(host: String, user: String, password: String, script: String): Pair<String,String> {
        // Distinguish LAN reachability/Dropbear port failures from SSH authentication and exec-channel failures.
        try {
            Socket().use { probe ->
                probe.connect(InetSocketAddress(host, 22), 4000)
            }
        } catch (e: Exception) {
            throw IllegalStateException("TCP 22 不可达：请确认手机与 OpenWrt 在同一 LAN、路由器 IP 正确且 Dropbear 正在监听。原始错误：${e.message}", e)
        }

        val keys = AcceptHostKey()
        val session = JSch().getSession(user,host,22)
        session.setPassword(password)
        session.setUserInfo(PasswordAuth(password))
        session.hostKeyRepository = keys
        session.setConfig("StrictHostKeyChecking","yes")
        session.setConfig("PreferredAuthentications","keyboard-interactive,password")
        try {
            try {
                session.connect(15000)
            } catch (e: Exception) {
                throw IllegalStateException("TCP 22 可达，但 SSH 握手/认证失败：请检查账号、密码、Dropbear 认证配置。原始错误：${e.message}", e)
            }
            val channel = try {
                session.openChannel("exec") as com.jcraft.jsch.ChannelExec
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已连接，但无法创建 exec 命令通道：${e.message}", e)
            }
            channel.setCommand("sh -s")
            val stdout = ByteArrayOutputStream()
            val stderr = ByteArrayOutputStream()
            channel.setOutputStream(stdout)
            channel.setErrStream(stderr)
            try {
                channel.connect(12000)
            } catch (e: Exception) {
                throw IllegalStateException("SSH 已认证，但 exec 通道建立超时：${e.message}", e)
            }
            channel.outputStream.use { it.write(script.toByteArray(StandardCharsets.UTF_8)); it.flush() }
            val deadline = System.currentTimeMillis() + 25000
            while (!channel.isClosed && System.currentTimeMillis() < deadline) Thread.sleep(100)
            if (!channel.isClosed) { channel.disconnect(); error("OpenWrt SSH 命令执行超过 25 秒") }
            val output = stdout.toString("UTF-8") + stderr.toString("UTF-8")
            val code = channel.exitStatus
            channel.disconnect()
            check(code == 0) { "OpenWrt 命令失败（退出码 $code）：$output" }
            return output to keys.fingerprint
        } finally { session.disconnect() }
    }

    private fun validIp(ip: String): Boolean = ip.matches(Regex("(?:[0-9]{1,3}\\.){3}[0-9]{1,3}")) &&
        ip.split(".").all { it.toInt() in 0..255 }
}