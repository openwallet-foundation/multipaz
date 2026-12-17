package org.multipaz.rpc.handler

import kotlinx.io.bytestring.ByteString

/**
 * Interface that is used by the server to (1) protect its data from the client and
 * (2) serve as authentication mechanism (as the client should not be able to generate
 * valid encrypted data). Thus it is important that encryption algorithm provides both
 * data authenticity and confidentiality.
 */
interface SimpleCipher {
    /**
     * Encrypts and authenticates [plaintext].
     *
     * @param plaintext the plaintext bytes to encrypt.
     * @return the authenticated ciphertext bytes.
     */
    suspend fun encrypt(plaintext: ByteString): ByteString

    /**
     * Decrypts and verifies authenticity of [ciphertext].
     *
     * @param ciphertext the ciphertext bytes to decrypt.
     * @return the decrypted plaintext bytes.
     * @throws DataTamperedException if authentication or decryption fails.
     */
    suspend fun decrypt(ciphertext: ByteString): ByteString

    /**
     * Exception thrown by [decrypt] when ciphertext authentication fails or data was tampered with.
     */
    class DataTamperedException : IllegalArgumentException()
}