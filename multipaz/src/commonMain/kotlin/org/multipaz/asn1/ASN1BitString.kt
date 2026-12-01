package org.multipaz.asn1

import kotlinx.io.bytestring.ByteStringBuilder
import org.multipaz.util.appendByteArray
import org.multipaz.util.appendUInt8

class ASN1BitString(
    val numUnusedBits: Int,
    val value: ByteArray
): ASN1PrimitiveValue(tag = TAG_NUMBER) {

    constructor(booleanValues: BooleanArray):
            this(
                if (booleanValues.isEmpty()) 0 else (8 - (booleanValues.size % 8)) % 8,
                encodeBooleans(booleanValues)
            )

    override fun encode(builder: ByteStringBuilder) {
        ASN1.appendUniversalTagEncodingLength(builder, tag, enc, value.size + 1)
        builder.appendUInt8(numUnusedBits)
        builder.appendByteArray(value)
    }

    override fun equals(other: Any?): Boolean =
        other is ASN1BitString && other.numUnusedBits == numUnusedBits && other.value contentEquals value

    override fun hashCode(): Int = 31 * numUnusedBits + value.contentHashCode()

    override fun toString(): String {
        return "ASN1BitString(${renderBitString()})"
    }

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
        for (n in value.indices) {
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
        const val TAG_NUMBER = 0x03

        private fun encodeBooleans(booleanValues: BooleanArray): ByteArray {
            if (booleanValues.size == 0) {
                return byteArrayOf()
            }
            val encodedBooleans = mutableListOf<Byte>()
            val numBytes = (booleanValues.size + 7)/8
            for (n in IntRange(0, numBytes - 1)) {
                var b: Int = 0
                for (m in IntRange(0, 7)) {
                    val booleanNum = n*8 + m
                    if (booleanNum < booleanValues.size) {
                        if (booleanValues[booleanNum]) {
                            b = b or (1.shl(7 - m))
                        }
                    }
                }
                encodedBooleans.add(b.and(0xff).toByte())
            }
            return encodedBooleans.toByteArray()
        }

        fun parse(content: ByteArray): ASN1BitString {
            require(content.isNotEmpty()) { "BIT STRING content must not be empty" }
            val numUnusedBits = content[0].toInt() and 0xff
            require(numUnusedBits in 0..7) {
                "BIT STRING unused bits must be in 0..7, got $numUnusedBits"
            }
            val encodedBits = content.copyOfRange(1, content.size)
            if (encodedBits.isEmpty()) {
                require(numUnusedBits == 0) {
                    "Empty BIT STRING must have 0 unused bits, got $numUnusedBits"
                }
            } else if (numUnusedBits > 0) {
                val unusedMask = (1 shl numUnusedBits) - 1
                require((encodedBits.last().toInt() and unusedMask) == 0) {
                    "BIT STRING has non-zero unused trailing bits"
                }
            }
            return ASN1BitString(numUnusedBits, encodedBits)
        }
    }
}
