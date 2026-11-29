package io.github.doa2011.g3provision

import org.junit.Assert.*
import org.junit.Test

class RouterHostsForwardTest {
    private val id = "0123456789abcdef0123456789abcdef"

    @Test fun prepareUsesRouterHostsAndPhoneForwardTargets() {
        val script = RouterBootstrap.prepareScript(id, "192.168.99.1", "192.168.99.210")
        assertTrue(script.contains("ROUTER='192.168.99.1'"))
        assertTrue(script.contains("newlifemulti.daikin-china.com.cn newlifemulti-cdh.daikin-china.com.cn newlifemulti-cdh-core.daikin-china.com.cn"))
        assertTrue(script.contains("newlifemulti-cdh.daikin-china.com.cn"))
        assertTrue(script.contains("newlifemulti-cdh-core.daikin-china.com.cn"))
        assertTrue(script.contains("src_dport=443"))
        assertTrue(script.contains("dest_port=8443"))
        assertTrue(script.contains("src_dport=8883"))
        assertTrue(script.contains("dest_port=18883"))
        assertTrue(script.contains("reflection=1"))
        assertTrue(script.contains("reflection_src=internal"))
        assertTrue(script.contains("dest_ip=\"\$PHONE\""))
        assertFalse(script.contains("uci set dhcp."))
        assertFalse(script.contains("src_ip="))
        assertTrue(script.contains("nft -a list ruleset"))
        assertTrue(script.contains("iptables-save -t nat"))
        assertTrue(script.contains("nslookup"))
        assertTrue(script.contains("trap rollback EXIT HUP INT TERM"))
    }

    @Test fun cleanupRemovesOnlySessionMarkerAndOwnedRules() {
        val script = RouterBootstrap.cleanupScript(id)
        assertTrue(script.contains("# BEGIN G3MIG-\$ID"))
        assertTrue(script.contains("# END G3MIG-\$ID"))
        assertTrue(script.contains("g3mig_owner"))
        assertTrue(script.contains("uci -q delete firewall.\$HTTPS"))
        assertTrue(script.contains("uci -q delete firewall.\$MQTT"))
        assertTrue(script.contains("awk"))
        assertTrue(script.contains("nft -a list ruleset"))
        assertTrue(script.contains("iptables-save -t nat"))
        assertTrue(script.contains("cleanup.rules"))
        assertTrue(script.contains("trap rollback EXIT HUP INT TERM"))
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsInvalidSessionId() {
        RouterBootstrap.prepareScript("bad", "192.168.99.1", "192.168.99.210")
    }
}
