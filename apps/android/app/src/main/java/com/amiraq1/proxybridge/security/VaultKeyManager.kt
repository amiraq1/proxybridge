package com.amiraq1.proxybridge.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Arrays
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class EncryptedSecretBlob(
    val iv: ByteArray,
    val ciphertext: ByteArray
)

interface KeyWrappingCipher {
    fun encrypt(plaintext: ByteArray): EncryptedSecretBlob
    fun decrypt(blob: EncryptedSecretBlob): ByteArray
}

interface EncryptedBlobStore {
    fun load(): EncryptedSecretBlob?
    fun save(blob: EncryptedSecretBlob): Boolean
}

/**
 * Hardware-backed AES-256-GCM cipher managed in AndroidKeyStore.
 */
class AndroidKeyStoreCipher(
    private val keyAlias: String = DEFAULT_KEY_ALIAS
) : KeyWrappingCipher {

    override fun encrypt(plaintext: ByteArray): EncryptedSecretBlob {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateSecretKey())
        val ct = cipher.doFinal(plaintext)
        return EncryptedSecretBlob(iv = cipher.iv, ciphertext = ct)
    }

    override fun decrypt(blob: EncryptedSecretBlob): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        val spec = GCMParameterSpec(GCM_TAG_BITS, blob.iv)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateSecretKey(), spec)
        return cipher.doFinal(blob.ciphertext)
    }

    private fun getOrCreateSecretKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(keyAlias, null) as? SecretKey
        if (existing != null) {
            return existing
        }
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val DEFAULT_KEY_ALIAS = "proxybridge_vault_aes256_wrap_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
    }
}

/**
 * Persists ONLY AES-256-GCM ciphertext and random IV (never plaintext secrets).
 */
class SharedPreferencesEncryptedBlobStore(context: Context) : EncryptedBlobStore {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun load(): EncryptedSecretBlob? {
        val ivB64 = prefs.getString(KEY_IV, null) ?: return null
        val ctB64 = prefs.getString(KEY_CIPHERTEXT, null) ?: return null
        val decoder = Base64.getDecoder()
        return EncryptedSecretBlob(
            iv = decoder.decode(ivB64),
            ciphertext = decoder.decode(ctB64)
        )
    }

    // commit() is synchronous; callers must invoke this off the main thread.
    override fun save(blob: EncryptedSecretBlob): Boolean {
        val encoder = Base64.getEncoder()
        return prefs.edit()
            .putString(KEY_IV, encoder.encodeToString(blob.iv))
            .putString(KEY_CIPHERTEXT, encoder.encodeToString(blob.ciphertext))
            .commit()
    }

    companion object {
        private const val PREFS_NAME = "proxybridge_vault_keystore_prefs"
        private const val KEY_IV = "wrapped_iv_b64"
        private const val KEY_CIPHERTEXT = "wrapped_ciphertext_b64"
    }
}

/**
 * Wraps the local vault passphrase using AndroidKeyStore AES-256-GCM so the Go
 * Argon2id + XChaCha20-Poly1305 vault unlocks cleanly without storing plaintext secrets.
 */
class VaultKeyManager(
    private val cipher: KeyWrappingCipher,
    private val blobStore: EncryptedBlobStore,
    private val random: SecureRandom = SecureRandom()
) {
    fun hasWrappedPassphrase(): Boolean = blobStore.load() != null

    fun getOrCreatePassphrase(): String {
        val existing = blobStore.load()
        if (existing != null) {
            val plainBytes = cipher.decrypt(existing)
            return try {
                plainBytes.toString(Charsets.UTF_8)
            } finally {
                Arrays.fill(plainBytes, 0.toByte())
            }
        }

        val entropy = ByteArray(32)
        random.nextBytes(entropy)
        val passphrase = Base64.getUrlEncoder().withoutPadding().encodeToString(entropy)
        Arrays.fill(entropy, 0.toByte())

        val passBytes = passphrase.toByteArray(Charsets.UTF_8)
        return try {
            val wrapped = cipher.encrypt(passBytes)
            if (!blobStore.save(wrapped)) {
                throw IllegalStateException("failed to persist wrapped passphrase")
            }
            passphrase
        } finally {
            Arrays.fill(passBytes, 0.toByte())
        }
    }

    companion object {
        fun create(context: Context): VaultKeyManager =
            VaultKeyManager(
                cipher = AndroidKeyStoreCipher(),
                blobStore = SharedPreferencesEncryptedBlobStore(context)
            )
    }
}
