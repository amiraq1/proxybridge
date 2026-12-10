package com.amiraq1.proxybridge

import com.amiraq1.proxybridge.security.EncryptedBlobStore
import com.amiraq1.proxybridge.security.EncryptedSecretBlob
import com.amiraq1.proxybridge.security.KeyWrappingCipher
import com.amiraq1.proxybridge.security.VaultKeyManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultKeyManagerTest {

    private class FakeWrappingCipher : KeyWrappingCipher {
        private val xorMask = 0x5A.toByte()

        override fun encrypt(plaintext: ByteArray): EncryptedSecretBlob {
            val iv = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)
            val ct = ByteArray(plaintext.size) { i -> (plaintext[i].toInt() xor xorMask.toInt()).toByte() }
            return EncryptedSecretBlob(iv = iv, ciphertext = ct)
        }

        override fun decrypt(blob: EncryptedSecretBlob): ByteArray =
            ByteArray(blob.ciphertext.size) { i -> (blob.ciphertext[i].toInt() xor xorMask.toInt()).toByte() }
    }

    private class InMemoryBlobStore : EncryptedBlobStore {
        var stored: EncryptedSecretBlob? = null
        override fun load(): EncryptedSecretBlob? = stored
        override fun save(blob: EncryptedSecretBlob): Boolean {
            stored = blob
            return true
        }
    }

    @Test
    fun generatesWrapsAndUnwrapsWithoutPersistingPlaintext() {
        val store = InMemoryBlobStore()
        val manager = VaultKeyManager(FakeWrappingCipher(), store)

        assertFalse(manager.hasWrappedPassphrase())

        val generated = manager.getOrCreatePassphrase()
        assertTrue(generated.length >= 32)
        assertTrue(manager.hasWrappedPassphrase())

        val persisted = store.stored
        assertNotNull(persisted)
        assertNotEquals(generated, persisted!!.ciphertext.toString(Charsets.UTF_8))

        val unwrapped = manager.getOrCreatePassphrase()
        assertEquals(generated, unwrapped)
    }

    @Test(expected = IllegalStateException::class)
    fun failsWhenBlobStoreSaveFails() {
        val store = object : EncryptedBlobStore {
            override fun load(): EncryptedSecretBlob? = null
            override fun save(blob: EncryptedSecretBlob): Boolean = false
        }
        val manager = VaultKeyManager(FakeWrappingCipher(), store)
        manager.getOrCreatePassphrase()
    }
}
