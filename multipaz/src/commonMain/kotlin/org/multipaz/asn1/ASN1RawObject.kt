package org.multipaz.asn1

import org.multipaz.util.toHex
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append

/**
 * Fallback representation for unsupported ASN.1 tags.
 *
 * @param cls the ASN.1 tag class.
 * @param enc the ASN.1 encoding form.
 * @param tag the ASN.1 tag number.
 * @param content the raw DER content octets.
 */
class ASN1RawObject(
    cls: ASN1TagClass,
    enc: ASN1Encoding,
    tag: Int,
    val content: ByteString
): ASN1Object(cls, enc, tag) {

    override fun encode(builder: ByteStringBuilder) {
        ASN1.appendUniversalTagEncodingLength(builder, tag, enc, content.size)
        builder.append(content)
    }

    override fun equals(other: Any?): Boolean = other is ASN1RawObject &&
            other.cls == cls &&
            other.enc == enc &&
            other.tag == tag &&
            other.content == content

    override fun hashCode(): Int = content.hashCode()

    override fun toString(): String {
        return "ASN1RawObject($cls, $enc, $tag, ${content.toHex()})"
    }
}