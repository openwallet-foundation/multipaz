package org.multipaz.asn1

import kotlinx.io.bytestring.ByteString
import org.multipaz.util.withUnsafeByteArray

/**
 * Lightweight view of a decoded ASN.1 DER TLV backed by a caller-owned [ByteArray].
 *
 * Unlike [ASN1Object] subclasses, this type never copies content octets into an immutable
 * [ByteString] unless explicitly requested via [copyContentByteString] for non-secret fields.
 */
internal class DerElement(
    val buffer: ByteArray,
    val cls: ASN1TagClass,
    val enc: ASN1Encoding,
    val tag: Int,
    val contentOffset: Int,
    val contentEnd: Int,
) {
    val nextOffset: Int
        get() = contentEnd

    val contentLength: Int
        get() = contentEnd - contentOffset

    val isSequence: Boolean
        get() = cls == ASN1TagClass.UNIVERSAL &&
            enc == ASN1Encoding.CONSTRUCTED &&
            tag == ASN1Sequence.TAG_NUMBER

    val isSet: Boolean
        get() = cls == ASN1TagClass.UNIVERSAL &&
            enc == ASN1Encoding.CONSTRUCTED &&
            tag == ASN1Set.TAG_NUMBER

    val isOctetString: Boolean
        get() = cls == ASN1TagClass.UNIVERSAL &&
            enc == ASN1Encoding.PRIMITIVE &&
            tag == ASN1OctetString.TAG_NUMBER

    val isInteger: Boolean
        get() = cls == ASN1TagClass.UNIVERSAL &&
            enc == ASN1Encoding.PRIMITIVE &&
            tag == ASN1IntegerTag.INTEGER.tag

    val isOid: Boolean
        get() = cls == ASN1TagClass.UNIVERSAL &&
            enc == ASN1Encoding.PRIMITIVE &&
            tag == ASN1ObjectIdentifier.TAG_NUMBER

    fun copyContentBytes(): ByteArray = buffer.copyOfRange(contentOffset, contentEnd)

    fun copyContentByteString(): ByteString = ByteString(buffer, contentOffset, contentEnd)
}

/**
 * Zero-ByteString ASN.1 DER encoder and decoder for sensitive private-key material.
 *
 * Every sensitive encoding produces exact-size `ByteArray` allocations so callers can wipe all
 * intermediate and output buffers with `secureZero()` in `finally` blocks, without ever passing
 * plaintext private key bytes through immutable `ByteString` or resizable builders.
 */
internal object SensitiveDer {

    fun decodeElement(
        buffer: ByteArray,
        offset: Int,
        end: Int = buffer.size
    ): DerElement = ASN1.decodeTlv(buffer, offset, end)

    fun decodeWhole(
        buffer: ByteArray,
        start: Int = 0,
        end: Int = buffer.size
    ): DerElement {
        if (end < 0 || end > buffer.size) {
            throw IllegalArgumentException("End offset $end out of bounds for buffer of size ${buffer.size}")
        }
        require(start in 0 until end) { "No ASN.1 element at range [$start, $end)" }
        val elem = decodeElement(buffer, start, end)
        if (elem.nextOffset != end) {
            throw IllegalArgumentException("${end - elem.nextOffset} bytes leftover after decoding")
        }
        return elem
    }

    fun decodeChildren(container: DerElement, depth: Int = 0): List<DerElement> {
        if (depth > ASN1.MAX_DECODE_DEPTH) {
            throw IllegalArgumentException("Maximum ASN.1 nesting depth (${ASN1.MAX_DECODE_DEPTH}) exceeded")
        }
        val elements = mutableListOf<DerElement>()
        var offset = container.contentOffset
        while (offset < container.contentEnd) {
            val elem = decodeElement(container.buffer, offset, container.contentEnd)
            check(elem.nextOffset > offset) {
                "ASN.1 decoder failed to advance offset (offset=$offset, nextOffset=${elem.nextOffset})"
            }
            elements.add(elem)
            offset = elem.nextOffset
        }
        return elements
    }

    fun decodeSequence(
        buffer: ByteArray,
        start: Int = 0,
        end: Int = buffer.size
    ): List<DerElement> = requireSequence(decodeWhole(buffer, start, end))

    fun requireSequence(elem: DerElement, depth: Int = 0): List<DerElement> {
        require(elem.isSequence) { "Expected ASN.1 SEQUENCE" }
        return decodeChildren(elem, depth)
    }

    fun requireOctetString(elem: DerElement): DerElement {
        require(elem.isOctetString) { "Expected ASN.1 OCTET STRING" }
        return elem
    }

    fun parseOid(elem: DerElement): String {
        require(elem.isOid) { "Expected ASN.1 OBJECT IDENTIFIER" }
        return ASN1ObjectIdentifier.parse(elem.copyContentByteString()).oid
    }

    private fun requireMinimalInteger(elem: DerElement) {
        require(elem.isInteger) { "Expected ASN.1 INTEGER" }
        validateMinimalDerInteger(elem.buffer, elem.contentOffset, elem.contentEnd)
    }

    fun parseLong(elem: DerElement): Long {
        requireMinimalInteger(elem)
        return derDecodeLong(elem.buffer, elem.contentOffset, elem.contentEnd)
    }

    private fun unsignedIntegerRange(elem: DerElement): Pair<Int, Int> {
        requireMinimalInteger(elem)
        val first = elem.buffer[elem.contentOffset].toInt() and 0xff
        require((first and 0x80) == 0) { "Expected non-negative ASN.1 INTEGER" }
        val start = if (elem.contentLength > 1 && first == 0x00) {
            elem.contentOffset + 1
        } else {
            elem.contentOffset
        }
        return start to elem.contentEnd
    }

    fun parseUnsignedIntegerBytes(elem: DerElement): ByteArray {
        val (start, end) = unsignedIntegerRange(elem)
        return elem.buffer.copyOfRange(start, end)
    }

    fun parsePublicUnsignedIntegerByteString(elem: DerElement): ByteString {
        val (start, end) = unsignedIntegerRange(elem)
        return ByteString(elem.buffer, start, end)
    }

    fun parseBitStringZeroUnused(elem: DerElement): ByteString {
        require(
            elem.cls == ASN1TagClass.UNIVERSAL &&
                elem.enc == ASN1Encoding.PRIMITIVE &&
                elem.tag == ASN1BitString.TAG_NUMBER
        ) {
            "Expected ASN.1 BIT STRING"
        }
        val bitString = ASN1BitString.parse(elem.copyContentByteString())
        require(bitString.numUnusedBits == 0) {
            "Expected 0 unused bits in BIT STRING, got ${bitString.numUnusedBits}"
        }
        return bitString.value
    }

    fun encodeTlv(
        cls: ASN1TagClass,
        enc: ASN1Encoding,
        tag: Int,
        content: ByteArray,
        offset: Int = 0,
        length: Int = content.size
    ): ByteArray {
        require(offset >= 0 && length >= 0 && length <= content.size - offset) {
            "Range [$offset, length=$length) out of bounds for array of size ${content.size}"
        }
        val headerSize = ASN1.identifierAndLengthSize(tag, length)
        val out = ByteArray(headerSize + length)
        val bodyOffset = ASN1.writeIdentifierAndLength(out, 0, cls, enc, tag, length)
        content.copyInto(out, destinationOffset = bodyOffset, startIndex = offset, endIndex = offset + length)
        return out
    }

    fun encodeOctetString(
        content: ByteArray,
        offset: Int = 0,
        length: Int = content.size
    ): ByteArray = encodeTlv(
        cls = ASN1TagClass.UNIVERSAL,
        enc = ASN1Encoding.PRIMITIVE,
        tag = ASN1OctetString.TAG_NUMBER,
        content = content,
        offset = offset,
        length = length
    )

    fun encodeConstructed(
        cls: ASN1TagClass,
        tag: Int,
        vararg elements: ByteArray
    ): ByteArray {
        var totalLen = 0
        for (elem in elements) {
            require(elem.size <= Int.MAX_VALUE - totalLen) { "ASN.1 constructed element overflows Int" }
            totalLen += elem.size
        }
        val headerSize = ASN1.identifierAndLengthSize(tag, totalLen)
        val out = ByteArray(headerSize + totalLen)
        var pos = ASN1.writeIdentifierAndLength(out, 0, cls, ASN1Encoding.CONSTRUCTED, tag, totalLen)
        for (elem in elements) {
            elem.copyInto(out, destinationOffset = pos)
            pos += elem.size
        }
        return out
    }

    fun encodeSequence(vararg elements: ByteArray): ByteArray =
        encodeConstructed(ASN1TagClass.UNIVERSAL, ASN1Sequence.TAG_NUMBER, *elements)

    fun encodeInteger(value: Long): ByteArray {
        val buf = ByteArray(8)
        val start = derEncodeLongToBuffer(value, buf)
        return encodeTlv(
            cls = ASN1TagClass.UNIVERSAL,
            enc = ASN1Encoding.PRIMITIVE,
            tag = ASN1IntegerTag.INTEGER.tag,
            content = buf,
            offset = start,
            length = 8 - start
        )
    }

    fun encodePositiveInteger(unsignedBytes: ByteArray): ByteArray {
        require(unsignedBytes.isNotEmpty()) { "Unsigned integer must not be empty" }
        var start = 0
        while (start < unsignedBytes.size - 1 && unsignedBytes[start] == 0.toByte()) {
            start++
        }
        val needsLeadingZero = (unsignedBytes[start].toInt() and 0x80) != 0
        val valueLen = unsignedBytes.size - start
        val contentLen = valueLen + if (needsLeadingZero) 1 else 0
        val tag = ASN1IntegerTag.INTEGER.tag
        val headerSize = ASN1.identifierAndLengthSize(tag, contentLen)
        val out = ByteArray(headerSize + contentLen)
        var pos = ASN1.writeIdentifierAndLength(
            out,
            0,
            ASN1TagClass.UNIVERSAL,
            ASN1Encoding.PRIMITIVE,
            tag,
            contentLen
        )
        if (needsLeadingZero) {
            out[pos++] = 0x00
        }
        unsignedBytes.copyInto(out, destinationOffset = pos, startIndex = start)
        return out
    }

    fun encodePositiveInteger(unsignedBytes: ByteString): ByteArray =
        unsignedBytes.withUnsafeByteArray { encodePositiveInteger(it) }

    fun encodeOid(oid: String): ByteArray =
        ASN1.encode(ASN1ObjectIdentifier(oid)).toByteArray()

    fun encodeNull(): ByteArray = byteArrayOf(0x05, 0x00)

    fun encodePublicObject(obj: ASN1Object): ByteArray = ASN1.encode(obj).toByteArray()
}
