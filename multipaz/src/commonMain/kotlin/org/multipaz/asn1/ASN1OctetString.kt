package org.multipaz.asn1

import org.multipaz.util.toHex
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append

/**
 * ASN.1 OCTET STRING primitive value.
 *
 * @param value the octets in the string.
 */
class ASN1OctetString(
    val value: ByteString
): ASN1PrimitiveValue(tag = TAG_NUMBER) {

    override fun encode(builder: ByteStringBuilder) {
        ASN1.appendUniversalTagEncodingLength(builder, tag, enc, value.size)
        builder.append(value)
    }

    override fun equals(other: Any?): Boolean = other is ASN1OctetString && other.value == value

    override fun hashCode(): Int = value.hashCode()

    override fun toString(): String {
        return "ASN1OctetString(${value.toHex()})"
    }

    companion object {
        /** The universal ASN.1 tag number for OCTET STRING (`0x04`). */
        const val TAG_NUMBER = 0x04

        /**
         * Parses an [ASN1OctetString] from its DER content octets.
         *
         * @param content the DER content octets.
         * @return the decoded [ASN1OctetString].
         */
        fun parse(content: ByteString): ASN1OctetString {
            return ASN1OctetString(content)
        }
    }
}
