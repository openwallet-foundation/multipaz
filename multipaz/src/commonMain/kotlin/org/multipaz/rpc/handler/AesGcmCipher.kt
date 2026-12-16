package org.multipaz.rpc.handler

import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.SecretKey

/** SimpleCipher implementation for AES/GCM with 128/192/256 bit keys. */
class AesGcmCipher(
    /** The secret key used for encryption and decryption. */
    val secretKey: SecretKey
) : SimpleCipher, AutoCloseable {

    private val alg = when (secretKey.size) {
        16 -> Algorithm.A128GCM
        24 -> Algorithm.A192GCM
        32 -> Algorithm.A256GCM
        else -> throw IllegalArgumentException("key length must be 16, 24, or 32 bytes")
    }

    override suspend fun encrypt(plaintext: ByteArray): ByteArray {
        val iv = Crypto.secureRandom.nextBytes(12)
        val encrypted = Crypto.encryptBytes(alg, secretKey, iv, plaintext)
        return iv + encrypted
    }

    override suspend fun decrypt(ciphertext: ByteArray): ByteArray {
        if (ciphertext.size <= 12) {
            // Cannot be valid.
            throw SimpleCipher.DataTamperedException()
        }
        val iv = ByteArray(12)
        ciphertext.copyInto(iv, endIndex = iv.size)
        try {
            return Crypto.decryptBytes(
                alg, secretKey, iv,
                ciphertext.sliceArray(iv.size..ciphertext.lastIndex)
            )
        } catch (ex: IllegalStateException) {
            throw SimpleCipher.DataTamperedException()
        }
    }

    override fun close() {
        secretKey.close()
    }
}
