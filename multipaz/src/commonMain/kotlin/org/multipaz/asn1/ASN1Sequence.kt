package org.multipaz.asn1

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append


/**
 * ASN.1 SEQUENCE constructed value containing an ordered list of [ASN1Object] elements.
 *
 * @property elements the ordered list of ASN.1 objects in the sequence.
 */
class ASN1Sequence(val elements: List<ASN1Object>): ASN1Object(
        cls = ASN1TagClass.UNIVERSAL,
        enc = ASN1Encoding.CONSTRUCTED,
        tag = TAG_NUMBER) {

    override fun encode(builder: ByteStringBuilder) {
        val bsb = ByteStringBuilder()
        for (elem in elements) {
            elem.encode(bsb)
        }
        val encodedElements = bsb.toByteString()
        ASN1.appendUniversalTagEncodingLength(builder, TAG_NUMBER, enc, encodedElements.size)
        builder.append(encodedElements)
    }

    override fun equals(other: Any?): Boolean = other is ASN1Sequence && elements == other.elements

    override fun hashCode(): Int = elements.hashCode()

    override fun toString(): String {
        val sb = StringBuilder("ASN1Sequence(")
        var first = true
        for (elem in elements) {
            if (!first) {
                sb.append(", ")
            }
            first = false
            sb.append("$elem")
        }
        sb.append(")")
        return sb.toString()
    }

    companion object {
        /** The universal ASN.1 tag number for SEQUENCE (`0x10`). */
        const val TAG_NUMBER = 0x10

        /**
         * Parses an [ASN1Sequence] from its DER content octets.
         *
         * @param content the DER content octets.
         * @return the decoded [ASN1Sequence].
         */
        fun parse(content: ByteString): ASN1Sequence {
            return ASN1Sequence(ASN1.decodeMultiple(content))
        }
    }
}