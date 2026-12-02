package io.github.doa2011.g3provision

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** One explicitly opted-in credential, bound to the exact device origin and user. */
internal class RememberedCredentials(context: Context) {
    data class Entry(val origin: String, val user: String, val password: String)
    private val prefs = context.getSharedPreferences("g3_remembered_credentials", Context.MODE_PRIVATE)
    private val alias = "g3-debug-credentials-v1"
    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun key(create: Boolean): SecretKey? {
        val existing = keyStore().getKey(alias, null) as? SecretKey
        if (existing != null || !create) return existing
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build())
            generateKey()
        }
    }
    fun save(entry: Entry) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key(true) ?: error("Keystore unavailable"))
        val plain = JSONObject().put("origin",entry.origin).put("user",entry.user)
            .put("password",entry.password).toString().toByteArray(Charsets.UTF_8)
        try {
            val encrypted = cipher.doFinal(plain)
            val value = Base64.encodeToString(cipher.iv + encrypted, Base64.NO_WRAP)
            check(prefs.edit().putString("encrypted",value).commit()) { "Cannot save credential" }
        } finally { plain.fill(0) }
    }
    fun load(): Entry? {
        val encoded = prefs.getString("encrypted",null) ?: return null
        return try {
            val bytes = Base64.decode(encoded,Base64.NO_WRAP)
            require(bytes.size >= 28)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE,key(false) ?: error("Key unavailable"),GCMParameterSpec(128,bytes.copyOfRange(0,12)))
            val plain = cipher.doFinal(bytes.copyOfRange(12,bytes.size))
            try {
                val json = JSONObject(plain.toString(Charsets.UTF_8))
                Entry(json.getString("origin"),json.getString("user"),json.getString("password"))
            } finally { plain.fill(0) }
        } catch (_: Exception) { clear(); null }
    }
    fun clear() {
        prefs.edit().remove("encrypted").commit()
        try { keyStore().deleteEntry(alias) } catch (_: Exception) { }
    }
}
