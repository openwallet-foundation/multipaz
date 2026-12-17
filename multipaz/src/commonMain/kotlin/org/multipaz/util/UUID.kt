package org.multipaz.util

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import org.multipaz.crypto.Crypto
import kotlin.random.Random

/**
 * A 128-bit universally unique identifier (UUID).
 */
data class UUID(
    val mostSignificantBits: ULong,
    val leastSignificantBits: ULong
) {
    /**
     * Encodes this [UUID] as a 16-byte big-endian [ByteString].
     *
     * @return a 16-byte big-endian [ByteString] representing this [UUID].
     */
    fun toByteString(): ByteString {
        val builder = ByteStringBuilder(16)
        builder.append(mostSignificantBits)
        builder.append(leastSignificantBits)
        return builder.toByteString()
    }

    override fun toString(): String {
        return uuidFragmentToHex(mostSignificantBits shr 32, 8) + "-" +
                uuidFragmentToHex(mostSignificantBits shr 16, 4) + "-" +
                uuidFragmentToHex(mostSignificantBits, 4) + "-" +
                uuidFragmentToHex(leastSignificantBits shr 48, 4) + "-" +
                uuidFragmentToHex(leastSignificantBits, 12)
    }

    companion object {
        /**
         * Decodes a [UUID] from a 16-byte big-endian [ByteString].
         *
         * @param encodedUuid a 16-byte big-endian [ByteString] representing a [UUID].
         * @return the decoded [UUID].
         */
        fun fromByteString(encodedUuid: ByteString): UUID {
            check(encodedUuid.size == 16)
            return encodedUuid.withUnsafeByteArray { bytes ->
                UUID(bytes.getUInt64(0), bytes.getUInt64(8))
            }
        }

        fun fromString(str: String): UUID {
            check(str.length == 36)
            check(str[8] == '-' && str[13] == '-' && str[18] == '-' && str[23] == '-')
            val msb1 = parseUuidFragment(str, 0)
            val msb2 = parseUuidFragment(str, 4)
            val msb3 = parseUuidFragment(str, 9)
            val msb4 = parseUuidFragment(str, 14)
            val lsb1 = parseUuidFragment(str, 19)
            val lsb2 = parseUuidFragment(str, 24)
            val lsb3 = parseUuidFragment(str, 28)
            val lsb4 = parseUuidFragment(str, 32)
            return UUID(
                (msb1 shl 48 or (msb2 shl 32) or (msb3 shl 16) or msb4).toULong(),
                (lsb1 shl 48 or (lsb2 shl 32) or (lsb3 shl 16) or lsb4).toULong()
            )
        }

        /**
         * Generates a random [UUID].
         *
         * @param random the [Random] to use for randomness. Defaults to [Crypto.secureRandom].
         * @return a new random [UUID].
         */
        fun randomUUID(random: Random = Crypto.secureRandom): UUID =
            UUID.fromByteString(random.nextBytes(16).wrapAsByteStringUnsafe())
    }
}

internal fun uuidFragmentToHex(value: ULong, numHexDigits: Int): String {
    val mask = (1UL shl (numHexDigits*4)) - 1UL
    return (value and mask).toString(16).padStart(numHexDigits, '0')
}

internal fun parseUuidFragment(str: String, offset: Int): ULong {
    return str.substring(IntRange(offset, offset + 3)).toULong(16)
}

internal fun ByteStringBuilder.append(value: ULong) = apply {
    append((value shr 56).and(0xffUL).toByte())
    append((value shr 48).and(0xffUL).toByte())
    append((value shr 40).and(0xffUL).toByte())
    append((value shr 32).and(0xffUL).toByte())
    append((value shr 24).and(0xffUL).toByte())
    append((value shr 16).and(0xffUL).toByte())
    append((value shr 8).and(0xffUL).toByte())
    append((value shr 0).and(0xffUL).toByte())
}