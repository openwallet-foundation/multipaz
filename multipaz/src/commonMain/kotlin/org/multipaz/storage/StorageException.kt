package org.multipaz.storage

/**
 * Base class for exceptions thrown by [Storage] and [StorageTable] operations.
 *
 * @param message a human-readable description of the error.
 * @param cause the underlying cause, if any.
 */
sealed class StorageException(
    message: String,
    cause: Throwable? = null
) : Exception(message, cause)