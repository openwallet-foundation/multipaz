package org.multipaz.asn1

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import kotlinx.io.bytestring.isEmpty
import kotlinx.io.bytestring.isNotEmpty
import org.multipaz.util.appendUInt8

/**
 * ASN.1 BIT STRING primitive value.
 *
 * @param numUnusedBits number of unused bits in the final octet (0..7).
 * @param value the bit string octets.
 */
class ASN1BitString(
    val numUnusedBits: Int,
    val value: ByteString
): ASN1PrimitiveValue(tag = TAG_NUMBER) {

    constructor(booleanValues: BooleanArray):
            this(
                if (booleanValues.isEmpty()) 0 else (8 - (booleanValues.size % 8)) % 8,
                encodeBooleans(booleanValues)
            )

    override fun encode(builder: ByteStringBuilder) {
        ASN1.appendUniversalTagEncodingLength(builder, tag, enc, value.size + 1)
        builder.appendUInt8(numUnusedBits)
        builder.append(value)
    }

    override fun equals(other: Any?): Boolean =
        other is ASN1BitString && other.numUnusedBits == numUnusedBits && other.value == value

    override fun hashCode(): Int = 31 * numUnusedBits + value.hashCode()

    override fun toString(): String {
        return "ASN1BitString(${renderBitString()})"
    }

    /**
     * Converts the bit string into a [BooleanArray], excluding any trailing [numUnusedBits].
     *
     * @return a [BooleanArray] with one element per bit, ordered from most significant to least significant.
     */
    fun asBooleans(): BooleanArray {
        val result = mutableListOf<Boolean>()
        for (n in IntRange(0, value.size*8 - numUnusedBits - 1)) {
            val offset = n/8
            val bitNum = 7 - (n - offset*8)
            val boolVal = if (value[offset].toInt().and(1.shl(bitNum)) != 0x00) {
                true
            } else {
                false
            }
            result.add(boolVal)
        }
        return result.toBooleanArray()
    }

    internal fun renderBitString(): String {
        val sb = StringBuilder()
        for (n in 0..<value.size) {
            val start = if (n == value.size - 1) {
                numUnusedBits
            } else {
                0
            }
            val byteValue = value[n]
            for (m in IntRange(start, 7).reversed()) {
                val bitSet = byteValue.toInt().and(1.shl(m)) != 0
                sb.append(if (bitSet) "1" else "0")
            }
        }
        return sb.toString()
    }

    companion object {
        /** The universal ASN.1 tag number for BIT STRING (`0x03`). */
        const val TAG_NUMBER = 0x03

        private fun encodeBooleans(booleanValues: BooleanArray): ByteString {
            if (booleanValues.size == 0) {
                return ByteString()
            }
            val numBytes = (booleanValues.size + 7) / 8
            return buildByteString(numBytes) {
                for (n in IntRange(0, numBytes - 1)) {
                    var b = 0
                    for (m in IntRange(0, 7)) {
                        val booleanNum = n * 8 + m
                        if (booleanNum < booleanValues.size && booleanValues[booleanNum]) {
                            b = b or (1.shl(7 - m))
                        }
                    }
                    append(b.and(0xff).toByte())
                }
            }
        }

        /**
         * Parses an [ASN1BitString] from its DER content octets.
         *
         * @param content the DER content octets including the leading unused-bits octet.
         * @return the decoded [ASN1BitString].
         */
        fun parse(content: ByteString): ASN1BitString {
            require(content.isNotEmpty()) { "BIT STRING content must not be empty" }
            val numUnusedBits = content[0].toInt() and 0xff
            require(numUnusedBits in 0..7) {
                "BIT STRING unused bits must be in 0..7, got $numUnusedBits"
            }
            val encodedBits = content.substring(1, content.size)
            if (encodedBits.isEmpty()) {
                require(numUnusedBits == 0) {
                    "Empty BIT STRING must have 0 unused bits, got $numUnusedBits"
                }
            } else if (numUnusedBits > 0) {
                val unusedMask = (1 shl numUnusedBits) - 1
                require((encodedBits[encodedBits.size - 1].toInt() and unusedMask) == 0) {
                    "BIT STRING has non-zero unused trailing bits"
                }
            }
            return ASN1BitString(numUnusedBits, encodedBits)
        }
    }
}
