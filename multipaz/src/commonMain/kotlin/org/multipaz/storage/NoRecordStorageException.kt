package org.multipaz.storage

/**
 * Thrown when attempting to update a record that does not exist (or has expired) in a
 * [StorageTable].
 *
 * @param message a human-readable description of the error.
 */
class NoRecordStorageException(message: String): StorageException(message)