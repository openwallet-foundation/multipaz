package org.multipaz.asn1

import org.multipaz.util.toHex
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append

/**
 * Tagged ASN.1 object.
 *
 * @param cls the ASN.1 tag class.
 * @param enc the ASN.1 encoding form.
 * @param tag the ASN.1 tag number.
 * @param content the raw DER content octets.
 */
class ASN1TaggedObject(
    cls: ASN1TagClass,
    enc: ASN1Encoding,
    tag: Int,
    val content: ByteString
): ASN1Object(
    cls = cls,
    enc = enc,
    tag = tag) {

    override fun encode(builder: ByteStringBuilder) {
        ASN1.appendIdentifierAndLength(builder, cls, enc, tag, content.size)
        builder.append(content)
    }

    override fun equals(other: Any?): Boolean = other is ASN1TaggedObject &&
            cls == other.cls && tag == other.tag && content == other.content

    override fun hashCode(): Int {
        var result = cls.value
        result = 31*result + enc.value
        result = 31*result + tag
        result = 31*result + content.hashCode()
        return result
    }

    override fun toString(): String {
        val sb = StringBuilder("ASN1TaggedObject(")
        sb.append("cls=${cls}, tag=${tag}, content=${content.toHex()}")
        sb.append(")")
        return sb.toString()
    }

    companion object {
        /**
         * Parses an [ASN1TaggedObject] from its components and DER content octets.
         *
         * @param cls the ASN.1 tag class.
         * @param enc the ASN.1 encoding form.
         * @param tag the ASN.1 tag number.
         * @param content the DER content octets.
         * @return the decoded [ASN1TaggedObject].
         */
        fun parse(cls: ASN1TagClass, enc: ASN1Encoding, tag: Int, content: ByteString): ASN1TaggedObject {
            return ASN1TaggedObject(cls, enc, tag, content)
        }
    }
}