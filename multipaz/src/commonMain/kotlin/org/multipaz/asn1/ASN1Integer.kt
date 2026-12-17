package org.multipaz.asn1

import org.multipaz.crypto.Crypto
import org.multipaz.util.toHex
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append
import org.multipaz.util.withUnsafeByteArray
import kotlin.random.Random

/**
 * ASN.1 INTEGER or ENUMERATED primitive value.
 *
 * @param value the big-endian two's-complement DER content octets.
 * @param tag the ASN.1 tag number.
 */
class ASN1Integer(
    val value: ByteString,
    tag: Int = ASN1IntegerTag.INTEGER.tag
): ASN1PrimitiveValue(tag = tag) {

    constructor(longValue: Long,
                tag: Int = ASN1IntegerTag.INTEGER.tag)
            : this(longValue.derEncodeToByteString(), tag)

    override fun encode(builder: ByteStringBuilder) {
        ASN1.appendUniversalTagEncodingLength(builder, tag, enc, value.size)
        builder.append(value)
    }

    override fun equals(other: Any?): Boolean =
        other is ASN1Integer && tag == other.tag && value == other.value

    override fun hashCode(): Int = value.hashCode()

    override fun toString(): String {
        return "ASN1Integer(${tag}, ${value.toHex()})"
    }

    /**
     * Gets the value as a [Long].
     *
     * @return the integer value as a [Long].
     * @throws IllegalStateException if the value doesn't fit in a [Long].
     */
    fun toLong(): Long {
        if (value.size > 8) {
            throw IllegalStateException("Value doesn't fit in a Long")
        }
        return value.derDecodeAsLong()
    }

    /**
     * Returns the unsigned big-endian byte representation of a non-negative [ASN1Integer],
     * stripping any leading `0x00` sign byte added by two's-complement DER encoding.
     *
     * @return the unsigned big-endian bytes without leading `0x00` sign padding.
     */
    fun toUnsignedByteString(): ByteString {
        var start = 0
        while (start < value.size - 1 && value[start] == 0.toByte()) {
            start++
        }
        return value.substring(start, value.size)
    }

    companion object {
        /**
         * Parses an [ASN1Integer] from its DER content octets.
         *
         * @param content the DER content octets.
         * @param tag the ASN.1 tag number.
         * @return the decoded [ASN1Integer].
         */
        fun parse(content: ByteString, tag: Int): ASN1Integer {
            content.withUnsafeByteArray { validateMinimalDerInteger(it, 0, it.size) }
            return ASN1Integer(content, tag)
        }

        /**
         * Generates a positive [ASN1Integer] with [numBits] bits of random.
         *
         * The generated integer is guaranteed to be positive (greater than zero)
         * and conform to DER encoding rules (e.g. for use as X.509 certificate serial numbers
         * per RFC 5280 section 4.1.2.2).
         *
         * @param numBits number of bits of random, must be positive and divisible by 8.
         * @param random the [Random] to use for randomness.
         * @return a positive [ASN1Integer]
         */
        fun fromRandom(
            numBits: Int,
            random: Random = Crypto.secureRandom
        ): ASN1Integer {
            require(numBits >= 8 && numBits.and(0x07) == 0) {
                "numBits must be positive and a multiple of 8"
            }
            var bytes: ByteArray
            do {
                bytes = random.nextBytes(numBits / 8)
            } while (bytes.all { it == 0.toByte() })

            // Strip redundant leading 0x00 bytes according to ITU-T X.690 8.3.2
            var firstNonZeroIndex = 0
            while (firstNonZeroIndex < bytes.size - 1 &&
                bytes[firstNonZeroIndex] == 0.toByte() &&
                (bytes[firstNonZeroIndex + 1].toInt() and 0x80) == 0
            ) {
                firstNonZeroIndex++
            }
            val trimmed = if (firstNonZeroIndex > 0) {
                bytes.sliceArray(firstNonZeroIndex until bytes.size)
            } else {
                bytes
            }

            // If the leading bit is 1, prepend 0x00 so it is positive in two's-complement DER
            val derBytes = if ((trimmed[0].toInt() and 0x80) != 0) {
                byteArrayOf(0x00) + trimmed
            } else {
                trimmed
            }
            return ASN1Integer(ByteString(derBytes))
        }
    }
}

internal fun validateMinimalDerInteger(buffer: ByteArray, start: Int, end: Int) {
    val len = end - start
    require(len >= 1) { "INTEGER content must not be empty" }
    if (len >= 2) {
        val b0 = buffer[start].toInt() and 0xff
        val b1 = buffer[start + 1].toInt() and 0xff
        require(!(b0 == 0x00 && (b1 and 0x80) == 0)) {
            "Non-minimal positive ASN.1 INTEGER encoding"
        }
        require(!(b0 == 0xff && (b1 and 0x80) != 0)) {
            "Non-minimal negative ASN.1 INTEGER encoding"
        }
    }
}

internal fun derEncodeLongToBuffer(value: Long, out: ByteArray): Int {
    var v = value
    for (i in 7 downTo 0) {
        out[i] = (v and 0xffL).toByte()
        v = v ushr 8
    }
    var start = 0
    if (value >= 0L) {
        while (start < 7 &&
            (out[start].toInt() and 0xff) == 0x00 &&
            (out[start + 1].toInt() and 0x80) == 0
        ) {
            start++
        }
    } else {
        while (start < 7 &&
            (out[start].toInt() and 0xff) == 0xff &&
            (out[start + 1].toInt() and 0x80) != 0
        ) {
            start++
        }
    }
    return start
}

internal fun derDecodeLong(buffer: ByteArray, start: Int, end: Int): Long {
    val len = end - start
    require(len in 1..8) { "ASN.1 INTEGER length $len does not fit in a Long" }
    val first = buffer[start].toInt() and 0xff
    var result = if ((first and 0x80) != 0) -1L else 0L
    for (i in start until end) {
        result = (result shl 8) or (buffer[i].toLong() and 0xffL)
    }
    return result
}

internal fun Long.derEncodeToByteString(): ByteString {
    val buf = ByteArray(8)
    val start = derEncodeLongToBuffer(this, buf)
    return ByteString(buf, start, 8)
}

internal fun ByteString.derDecodeAsLong(): Long =
    withUnsafeByteArray { derDecodeLong(it, 0, it.size) }