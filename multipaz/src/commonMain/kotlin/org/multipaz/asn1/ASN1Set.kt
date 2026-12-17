package org.multipaz.asn1

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append

/**
 * ASN.1 SET constructed value containing a collection of [ASN1Object] elements.
 *
 * @property elements the ASN.1 objects in the set.
 */
class ASN1Set(val elements: List<ASN1Object>): ASN1Object(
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

    override fun equals(other: Any?): Boolean = other is ASN1Set && elements == other.elements

    override fun hashCode(): Int = elements.hashCode()

    override fun toString(): String {
        val sb = StringBuilder("ASN1Set(")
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
        /** The universal ASN.1 tag number for SET (`0x11`). */
        const val TAG_NUMBER = 0x11

        /**
         * Parses an [ASN1Set] from its DER content octets.
         *
         * @param content the DER content octets.
         * @return the decoded [ASN1Set].
         */
        fun parse(content: ByteString): ASN1Set {
            return ASN1Set(ASN1.decodeMultiple(content))
        }
    }
}