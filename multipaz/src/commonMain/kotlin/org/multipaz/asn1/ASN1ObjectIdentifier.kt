package org.multipaz.asn1

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.isNotEmpty
import kotlin.math.max

/**
 * ASN.1 OBJECT IDENTIFIER primitive value.
 *
 * @property oid the dotted-decimal object identifier string (for example `"1.2.840.113549.1.1.11"`).
 */
class ASN1ObjectIdentifier(val oid: String): ASN1PrimitiveValue(tag = TAG_NUMBER) {

    override fun encode(builder: ByteStringBuilder) {
        require(isValidOidString(oid)) { "Invalid OID: $oid" }
        val parts = oid.split(".")
        val bsb = ByteStringBuilder()
        val c0 = parts[0]
        if (c0 == "0" || c0 == "1") {
            val firstSubid = c0.toLong() * 40L + parts[1].toLong()
            appendBase128Long(bsb, firstSubid)
        } else {
            // Root arc 2 encodes 80 + second component across one or more octets per X.690 8.19.4.
            encodeDecimalComponent(bsb, parts[1], add80 = true)
        }
        for (i in 2 until parts.size) {
            encodeDecimalComponent(bsb, parts[i], add80 = false)
        }
        val componentsEncoded = bsb.toByteString()
        ASN1.appendUniversalTagEncodingLength(builder, TAG_NUMBER, enc, componentsEncoded.size)
        builder.append(componentsEncoded)
    }

    override fun equals(other: Any?): Boolean = other is ASN1ObjectIdentifier && oid == other.oid

    override fun hashCode(): Int = oid.hashCode()

    override fun toString(): String {
        return "ASN1ObjectIdentifier($oid)"
    }

    companion object {
        /** The universal ASN.1 tag number for OBJECT IDENTIFIER (`0x06`). */
        const val TAG_NUMBER = 0x06
        private const val DECIMAL_BASE = 1_000_000_000
        private const val MAX_SUBIDENTIFIER_OCTETS = 64
        private const val MAX_COMPONENTS = 128
        // 2^(64 * 7) < 10^135, so any longer decimal component cannot fit in MAX_SUBIDENTIFIER_OCTETS.
        private const val MAX_DECIMAL_DIGITS = 135

        internal fun isValidOidString(str: String): Boolean {
            if (str.isEmpty()) return false
            val parts = str.split(".")
            if (parts.size !in 2..MAX_COMPONENTS) return false
            for (part in parts) {
                if (part.isEmpty()) return false
                if (part.length > 1 && part[0] == '0') return false
                if (!part.all { it in '0'..'9' }) return false
            }
            val c0 = parts[0]
            if (c0 != "0" && c0 != "1" && c0 != "2") return false
            if (c0 == "0" || c0 == "1") {
                val c1 = parts[1].toIntOrNull() ?: return false
                if (c1 !in 0..39) return false
            }
            return true
        }

        private fun appendBase128Long(bsb: ByteStringBuilder, value: Long) {
            if (value == 0L) {
                bsb.append(0.toByte())
                return
            }
            val bitLength = Long.SIZE_BITS - value.countLeadingZeroBits()
            val bytesNeeded = (bitLength + 6) / 7
            for (n in (bytesNeeded - 1) downTo 0) {
                var digit = ((value ushr (n * 7)) and 0x7fL).toInt()
                if (n > 0) {
                    digit = digit or 0x80
                }
                bsb.append(digit.toByte())
            }
        }

        private fun encodeDecimalComponent(
            bsb: ByteStringBuilder,
            decimalStr: String,
            add80: Boolean
        ) {
            if (decimalStr.length <= 18) {
                val value = decimalStr.toLong() + if (add80) 80L else 0L
                appendBase128Long(bsb, value)
                return
            }
            require(decimalStr.length <= MAX_DECIMAL_DIGITS) {
                "OID subidentifier exceeds maximum length of $MAX_SUBIDENTIFIER_OCTETS octets"
            }
            val limbs = mutableListOf<Int>()
            var end = decimalStr.length
            while (end > 0) {
                val start = max(0, end - 9)
                limbs.add(decimalStr.substring(start, end).toInt())
                end = start
            }
            if (add80) {
                var carry = 80
                var j = 0
                while (carry > 0) {
                    if (j == limbs.size) {
                        limbs.add(0)
                    }
                    val sum = limbs[j] + carry
                    limbs[j] = sum % DECIMAL_BASE
                    carry = sum / DECIMAL_BASE
                    j++
                }
            }
            val digits = mutableListOf<Byte>()
            while (limbs.size > 1 || limbs[0] != 0) {
                var rem = 0L
                for (i in limbs.lastIndex downTo 0) {
                    val cur = rem * DECIMAL_BASE.toLong() + limbs[i]
                    limbs[i] = (cur / 128L).toInt()
                    rem = cur % 128L
                }
                digits.add(rem.toByte())
                while (limbs.size > 1 && limbs.last() == 0) {
                    limbs.removeAt(limbs.lastIndex)
                }
            }
            require(digits.size <= MAX_SUBIDENTIFIER_OCTETS) {
                "OID subidentifier exceeds maximum length of $MAX_SUBIDENTIFIER_OCTETS octets"
            }
            for (i in digits.lastIndex downTo 0) {
                val b = digits[i].toInt() and 0x7f
                bsb.append((if (i > 0) b or 0x80 else b).toByte())
            }
        }

        private fun decodeBigBase128(
            content: ByteString,
            start: Int,
            end: Int,
            subtract80: Boolean
        ): String {
            val limbs = mutableListOf(0)
            for (i in start..end) {
                var carry = content[i].toInt() and 0x7f
                for (j in limbs.indices) {
                    val cur = limbs[j].toLong() * 128L + carry
                    limbs[j] = (cur % DECIMAL_BASE).toInt()
                    carry = (cur / DECIMAL_BASE).toInt()
                }
                while (carry > 0) {
                    limbs.add(carry % DECIMAL_BASE)
                    carry /= DECIMAL_BASE
                }
            }
            if (subtract80) {
                var borrow = 80
                var j = 0
                while (borrow > 0) {
                    val diff = limbs[j] - borrow
                    if (diff < 0) {
                        limbs[j] = diff + DECIMAL_BASE
                        borrow = 1
                    } else {
                        limbs[j] = diff
                        borrow = 0
                    }
                    j++
                }
                while (limbs.size > 1 && limbs.last() == 0) {
                    limbs.removeAt(limbs.lastIndex)
                }
            }
            return buildString {
                append(limbs.last())
                for (j in (limbs.size - 2) downTo 0) {
                    append(limbs[j].toString().padStart(9, '0'))
                }
            }
        }

        /**
         * Decodes an OBJECT IDENTIFIER from its DER content octets per ITU-T X.690 §8.19.
         *
         * @param content the DER content octets of the OBJECT IDENTIFIER.
         * @return the decoded [ASN1ObjectIdentifier].
         * @throws IllegalArgumentException if [content] is empty, truncated, non-minimal, or exceeds bounds.
         */
        @Throws(IllegalArgumentException::class)
        fun parse(content: ByteString): ASN1ObjectIdentifier {
            require(content.isNotEmpty()) { "OID content must not be empty" }
            val sb = StringBuilder()
            var offset = 0
            var isFirst = true
            var componentCount = 0
            while (offset < content.size) {
                val start = offset
                val firstOctet = content[offset].toInt() and 0xff
                require(firstOctet != 0x80) {
                    "OID subidentifier has non-minimal leading 0x80 octet"
                }
                var octets = 0
                while (true) {
                    if (offset >= content.size) {
                        throw IllegalArgumentException("Truncated OID subidentifier")
                    }
                    val b = content[offset++].toInt() and 0xff
                    octets++
                    require(octets <= MAX_SUBIDENTIFIER_OCTETS) {
                        "OID subidentifier exceeds maximum length of $MAX_SUBIDENTIFIER_OCTETS octets"
                    }
                    if ((b and 0x80) == 0) break
                }
                val end = offset - 1
                componentCount += if (isFirst) 2 else 1
                require(componentCount <= MAX_COMPONENTS) {
                    "OID exceeds maximum of $MAX_COMPONENTS components"
                }
                if (octets <= 9) {
                    var value = 0L
                    for (i in start..end) {
                        value = (value shl 7) or (content[i].toInt() and 0x7f).toLong()
                    }
                    if (isFirst) {
                        when {
                            value < 40L -> sb.append("0.$value")
                            value < 80L -> sb.append("1.${value - 40L}")
                            else -> sb.append("2.${value - 80L}")
                        }
                    } else {
                        sb.append('.').append(value)
                    }
                } else {
                    val decimal = decodeBigBase128(content, start, end, subtract80 = isFirst)
                    if (isFirst) {
                        sb.append("2.").append(decimal)
                    } else {
                        sb.append('.').append(decimal)
                    }
                }
                isFirst = false
            }
            return ASN1ObjectIdentifier(sb.toString())
        }
    }
}