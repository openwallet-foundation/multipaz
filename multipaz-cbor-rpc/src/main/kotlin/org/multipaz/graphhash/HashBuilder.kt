package org.multipaz.graphhash

import kotlinx.io.bytestring.ByteString

/**
 * Hashing interface.
 *
 * Computes hash of the input data.
 */
interface HashBuilder {
    /**
     * Feeds [data] into the running hash computation.
     *
     * @param data bytes to incorporate into the digest.
     */
    fun update(data: ByteString)

    /**
     * Finalizes and returns the computed hash digest.
     *
     * @return the computed hash digest as a [ByteString].
     */
    fun build(): ByteString
}