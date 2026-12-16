package org.multipaz.rpc.handler

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.buildByteString
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.SecretKey
import org.multipaz.util.appendByteString
import org.multipaz.util.wrapAsByteStringUnsafe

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

    override suspend fun encrypt(plaintext: ByteString): ByteString {
        val iv = Crypto.secureRandom.nextBytes(12).wrapAsByteStringUnsafe()
        val encrypted = Crypto.encrypt(alg, secretKey, iv, plaintext)
        return buildByteString(iv.size + encrypted.size) {
            appendByteString(iv)
            appendByteString(encrypted)
        }
    }

    override suspend fun decrypt(ciphertext: ByteString): ByteString {
        if (ciphertext.size <= 12) {
            // Cannot be valid.
            throw SimpleCipher.DataTamperedException()
        }
        val iv = ciphertext.substring(0, 12)
        try {
            return Crypto.decrypt(alg, secretKey, iv, ciphertext.substring(12))
        } catch (ex: IllegalStateException) {
            throw SimpleCipher.DataTamperedException()
        }
    }

    override fun close() {
        secretKey.close()
    }
}
