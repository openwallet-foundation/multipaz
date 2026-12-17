package org.multipaz.storage

/**
 * Thrown when attempting to insert a record with a key (or partition and key pair) that already
 * exists in a [StorageTable].
 *
 * @param message a human-readable description of the error.
 */
class KeyExistsStorageException(message: String): StorageException(message)