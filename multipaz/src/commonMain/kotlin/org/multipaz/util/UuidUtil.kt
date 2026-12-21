package org.multipaz.util

import kotlinx.io.bytestring.ByteString
import kotlin.uuid.Uuid

/**
 * Encodes this [Uuid] as a 16-byte big-endian [ByteString].
 *
 * @return a 16-byte big-endian [ByteString] representing this [Uuid].
 */
fun Uuid.toByteString(): ByteString = toByteArray().wrapAsByteStringUnsafe()

/**
 * Decodes a [Uuid] from a 16-byte big-endian [ByteString].
 *
 * @param encodedUuid a 16-byte big-endian [ByteString] representing a [Uuid].
 * @return the decoded [Uuid].
 * @throws IllegalArgumentException if [encodedUuid] is not exactly [Uuid.SIZE_BYTES] bytes long.
 */
@Throws(IllegalArgumentException::class)
fun Uuid.Companion.fromByteString(encodedUuid: ByteString): Uuid {
    require(encodedUuid.size == Uuid.SIZE_BYTES) {
        "Expected ${Uuid.SIZE_BYTES} bytes for a UUID, got ${encodedUuid.size}"
    }
    return encodedUuid.withUnsafeByteArray { Uuid.fromByteArray(it) }
}
