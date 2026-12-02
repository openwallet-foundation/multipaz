package org.multipaz.storage

/**
 * Thrown when an encrypted [Storage] key wrapper cannot currently access the underlying key
 * encryption key (KEK) because the device is locked or user authentication is required.
 *
 * Unlike [StorageDecryptionException], which indicates corruption, tampering, a wrong key, or a
 * permanently missing KEK, this error is typically transient and callers can retry after the user
 * unlocks the device or authenticates.
 *
 * @param message a human-readable description of the lock or authentication condition.
 * @param cause the underlying platform exception, if any.
 */
class StorageKeyLockedException(
    message: String,
    cause: Throwable? = null
) : StorageException(message, cause)
