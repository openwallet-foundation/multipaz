package org.multipaz.rpc.handler

import kotlinx.io.bytestring.ByteString

/**
 * [SimpleCipher] that does not encrypt or decrypt messages.
 */
object NoopCipher: SimpleCipher {
    override suspend fun encrypt(plaintext: ByteString): ByteString = plaintext
    override suspend fun decrypt(ciphertext: ByteString): ByteString = ciphertext
}