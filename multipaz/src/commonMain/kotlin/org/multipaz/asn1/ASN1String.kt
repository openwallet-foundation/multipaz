package org.multipaz.asn1

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.decodeToString

/**
 * ASN.1 string primitive value.
 *
 * @property value the string value.
 * @param tag the ASN.1 string tag number (see [ASN1StringTag]), defaulting to [ASN1StringTag.UTF8_STRING].
 */
class ASN1String(
    val value: String,
    tag: Int = ASN1StringTag.UTF8_STRING.tag
): ASN1PrimitiveValue(tag) {

    override fun encode(builder: ByteStringBuilder) {
        val encoded = value.encodeToByteArray()
        ASN1.appendUniversalTagEncodingLength(builder, tag, enc, encoded.size)
        builder.append(encoded)
    }

    override fun equals(other: Any?): Boolean =
        other is ASN1String && other.tag == tag && other.value == value

    override fun hashCode(): Int = value.hashCode()

    override fun toString(): String {
        return "ASN1String(${tag}, \"$value\")"
    }

    companion object {
        /**
         * Parses an [ASN1String] from its DER content octets.
         *
         * @param content the DER content octets.
         * @param tag the ASN.1 string tag number.
         * @return the decoded [ASN1String].
         */
        fun parse(content: ByteString, tag: Int): ASN1String {
            return ASN1String(content.decodeToString(), tag)
        }
    }
}
