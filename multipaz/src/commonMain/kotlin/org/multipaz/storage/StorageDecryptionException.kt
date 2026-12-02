package org.multipaz.storage

/**
 * Thrown when an encrypted record or wrapped encryption key cannot be parsed, authenticated,
 * or decrypted.
 *
 * @param message a human-readable description of the decryption failure.
 * @param cause the underlying cryptographic or decoding exception, if any.
 */
class StorageDecryptionException(
    message: String,
    cause: Throwable? = null
) : StorageException(message, cause)
