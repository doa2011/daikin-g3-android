package io.github.doa2011.g3provision

import org.junit.Test
import org.junit.Assert.*

class G3OtaImageTest {
    private fun raw():ByteArray=ByteArray(1024).apply {
        this[0]=0xe9.toByte();byteArrayOf(0x32,0x54,0xcd.toByte(),0xab.toByte()).copyInto(this,32)
        "BRY88BBA15G".toByteArray().copyInto(this,288)
        "PHICOMM-DAIKIN-1:full".toByteArray().copyInto(this,320)
    }
    @Test fun rawRequiresOptInAndExactTarget() {
        G3OtaImage.validate(raw(),G3OtaImage.Kind.ESP_RAW,true)
        assertThrows(IllegalArgumentException::class.java){G3OtaImage.validate(raw(),G3OtaImage.Kind.ESP_RAW,false)}
        assertThrows(IllegalArgumentException::class.java){G3OtaImage.validate(raw().apply{this[288]=0},G3OtaImage.Kind.ESP_RAW,true)}
    }
    @Test fun signedRequiresEnvelopeAndCorrectOffset() {
        val signed=ByteArray(192).apply{"PHOTA001".toByteArray().copyInto(this)}+raw()
        G3OtaImage.validate(signed,G3OtaImage.Kind.ESP_SIGNED,false)
        assertThrows(IllegalArgumentException::class.java){G3OtaImage.validate(raw(),G3OtaImage.Kind.ESP_SIGNED,false)}
    }
    @Test fun mcuRejectsRecoveryAndWrongSize() {
        val m=ByteArray(421888)
        byteArrayOf(0,0,1,0x20,1,0x40,1,0).copyInto(m)
        "iotcloud-screen/BRY88BBA15G;application=0x14000;install=factory-uart;".toByteArray().copyInto(m,100)
        G3OtaImage.validate(m,G3OtaImage.Kind.MCU,false)
        assertThrows(IllegalArgumentException::class.java){G3OtaImage.validate(m.copyOf(421887),G3OtaImage.Kind.MCU,false)}
        "install=factory-uart;mode=recovery;".toByteArray().copyInto(m,250)
        assertThrows(IllegalArgumentException::class.java){G3OtaImage.validate(m,G3OtaImage.Kind.MCU,false)}
    }
}
