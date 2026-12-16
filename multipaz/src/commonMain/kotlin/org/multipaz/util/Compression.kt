package org.multipaz.util

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import kotlin.math.min

/**
 * Default maximum number of uncompressed bytes allowed by [inflate] and [zlibInflate] (4 MiB).
 */
const val DEFAULT_MAX_INFLATE_SIZE: Int = 4 * 1024 * 1024

/**
 * Compresses data using DEFLATE algorithm according to [RFC 1951](https://www.ietf.org/rfc/rfc1951.txt).
 *
 * The implementation may not support [compressionLevel] and use a fixed level instead.
 *
 * @receiver the data to compress.
 * @param compressionLevel must be between 0 and 9, both inclusive.
 * @return the compressed data.
 * @throws IllegalArgumentException if [compressionLevel] isn't valid.
 */
expect suspend fun ByteString.deflate(compressionLevel: Int = 5): ByteString

/**
 * Decompresses data compressed using the DEFLATE algorithm according to
 * [RFC 1951](https://www.ietf.org/rfc/rfc1951.txt).
 *
 * @receiver the compressed data to decompress.
 * @param maxSize the maximum allowed number of uncompressed bytes. Defaults to
 *   [DEFAULT_MAX_INFLATE_SIZE].
 * @return the decompressed data.
 * @throws IllegalArgumentException if [maxSize] is negative, if the given data is invalid,
 *   or if the decompressed data exceeds [maxSize] bytes.
 */
expect suspend fun ByteString.inflate(maxSize: Int = DEFAULT_MAX_INFLATE_SIZE): ByteString


/**
 * Computes Adler32 checksum.
 *
 * @receiver data to checksum
 * @return checksum serialized as four bytes, as required for zlib wrapper.
 */
fun ByteString.adler32(): ByteString {
    var lo = 1
    var hi = 0
    var i = 0
    while (i < size) {
        // All arithmetic is modulo 65521, but instead of applying mod after every addition
        // we delay actual mod operation until there is a potential to overflow.
        // 3800 is max number of cycles not to overflow in 31 bit
        val count = min(size - i, 3800)
        repeat(count) {
            lo = lo + (this[i++].toInt() and 0xFF)
            hi = hi + lo
        }
        lo %= 65521
        hi %= 65521
    }

    return ByteString(
        ((hi shr 8) and 0xFF).toByte(),
        (hi and 0xFF).toByte(),
        ((lo shr 8) and 0xFF).toByte(),
        (lo and 0xFF).toByte()
    )
}

private val zlibWrapperHeader = byteArrayOf(120, -38)

/**
 * Compresses data using DEFLATE algorithm according to
 * [RFC 1951](https://www.ietf.org/rfc/rfc1951.txt) with zlib wrapper
 * [RFC 1950](https://www.ietf.org/rfc/rfc1950.txt).
 *
 * @receiver the data to compress.
 * @param compressionLevel must be between 0 and 9, both inclusive.
 * @return the compressed data.
 * @throws IllegalArgumentException if [compressionLevel] isn't valid.
 */
suspend fun ByteString.zlibDeflate(compressionLevel: Int = 9): ByteString {
    val compressed = deflate()
    val checksum = adler32()
    return buildByteString(zlibWrapperHeader.size + compressed.size + checksum.size) {
        append(zlibWrapperHeader)
        append(compressed)
        append(checksum)
    }
}


/**
 * Decompresses data compressed using the DEFLATE algorithm according to
 * [RFC 1951](https://www.ietf.org/rfc/rfc1951.txt) with zlib wrapper
 * [RFC 1950](https://www.ietf.org/rfc/rfc1950.txt).
 *
 * @receiver the compressed data to decompress.
 * @param maxSize the maximum allowed number of uncompressed bytes. Defaults to
 *   [DEFAULT_MAX_INFLATE_SIZE].
 * @return the decompressed data.
 * @throws IllegalArgumentException if [maxSize] is negative, if the given data is invalid,
 *   or if the decompressed data exceeds [maxSize] bytes.
 */
suspend fun ByteString.zlibInflate(maxSize: Int = DEFAULT_MAX_INFLATE_SIZE): ByteString {
    require(maxSize >= 0) { "maxSize must be non-negative, was $maxSize" }
    if (size < 6) {
        throw IllegalArgumentException("invalid compression (truncated)")
    }
    val cmf = this[0].toInt() and 0xFF
    val flg = this[1].toInt() and 0xFF
    // RFC 1950 section 2.2. FLEVEL, the upper two bits of FLG, is informational only and varies
    // with the compression level used by the producer, so it must not be part of the check.
    if ((cmf and 0x0F) != 8 || (cmf shr 4) > 7 || (cmf * 256 + flg) % 31 != 0) {
        throw IllegalArgumentException("invalid compression (wrong header)")
    }
    if ((flg and 0x20) != 0) {
        throw IllegalArgumentException("invalid compression (preset dictionary is not supported)")
    }
    val data = substring(2, size - 4).inflate(maxSize = maxSize)
    val checksum = data.adler32()
    val expectedChecksum = substring(size - 4, size)
    if (checksum != expectedChecksum) {
        throw IllegalArgumentException("invalid compression (checksum mismatch)")
    }
    return data
}
