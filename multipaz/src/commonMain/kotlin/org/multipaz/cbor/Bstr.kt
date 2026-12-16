package org.multipaz.cbor

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append

/**
 * Byte String (major type 2).
 *
 * @param value the [ByteString] for the value of the byte string.
 */
data class Bstr(val value: ByteString) : DataItem(MajorType.BYTE_STRING) {
    override fun encode(builder: ByteStringBuilder) {
        Cbor.encodeLength(builder, majorType, value.size)
        builder.append(value)
    }

    companion object {
        internal fun decode(encodedCbor: ByteArray, offset: Int): Pair<Int, Bstr> {
            val (payloadBegin, length) = Cbor.decodeLength(encodedCbor, offset)
            val remaining = (encodedCbor.size - payloadBegin).toULong()
            if (length > remaining) {
                throw IllegalArgumentException(
                    "Byte string length $length exceeds remaining $remaining bytes at offset $offset"
                )
            }
            val payloadEnd = payloadBegin + length.toInt()
            val slice = ByteString(encodedCbor, payloadBegin, payloadEnd)
            return Pair(payloadEnd, Bstr(slice))
        }

        private val HEX_DIGITS = "0123456789abcdef".toCharArray()
    }

    override fun equals(other: Any?): Boolean = other is Bstr && value == other.value

    override fun hashCode(): Int = CborHash.hashBytes(CborHash.TAG_BSTR, value)

    override fun toString(): String {
        val sb = StringBuilder("Bstr(")
        for (i in 0..<value.size) {
            val b = value[i]
            sb.append(HEX_DIGITS[b.toInt().and(0xff) shr 4])
            sb.append(HEX_DIGITS[b.toInt().and(0x0f)])
        }
        sb.append(")")
        return sb.toString()
    }
}