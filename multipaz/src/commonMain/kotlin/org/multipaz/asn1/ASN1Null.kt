package org.multipaz.asn1

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder

/**
 * ASN.1 NULL primitive value.
 */
class ASN1Null(): ASN1PrimitiveValue(tag = TAG_NUMBER) {

    override fun encode(builder: ByteStringBuilder) {
        ASN1.appendUniversalTagEncodingLength(builder, TAG_NUMBER, enc, 0)
    }

    override fun equals(other: Any?): Boolean = other is ASN1Null

    override fun hashCode(): Int = 0

    override fun toString(): String {
        return "ASN1Null()"
    }

    companion object {
        /** The universal ASN.1 tag number for NULL (`0x05`). */
        const val TAG_NUMBER = 0x05

        /**
         * Parses an [ASN1Null] from its DER content octets.
         *
         * @param content the DER content octets, which must be empty.
         * @return an [ASN1Null] instance.
         */
        fun parse(content: ByteString): ASN1Null {
            require(content.size == 0) { "Content size is ${content.size}, expected 0" }
            return ASN1Null()
        }
    }
}