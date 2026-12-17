package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import kotlinx.io.bytestring.isNotEmpty
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.buildCborMap
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe

/**
 * An Elliptic Curve Cryptography signature.
 *
 * @param r the R value.
 * @param s the S value.
 */
@CborSerializationImplemented(schemaId = "gNUtRYauOgwxNqDcHj-yzJE-3todHsBMhT7MObK1wCs")
data class EcSignature(
    val r: ByteString,
    val s: ByteString
) : Signature {
    override fun toCoseEncoded(): ByteString = buildByteString(r.size + s.size) {
        append(r)
        append(s)
    }

    override fun toDataItem(): DataItem {
        return buildCborMap {
            put("r", r)
            put("s", s)
        }
    }

    override fun toDerEncoded(): ByteString {
        require(r.isNotEmpty() && s.isNotEmpty()) {
            "EC signature components must not be empty"
        }
        // r and s are both encoded without a sign but ASN1Integer uses a sign. So we need
        // to insert zeroes as needed...
        val rS = stripLeadingZeroes(r)
        val sS = stripLeadingZeroes(s)
        val rP = if (rS[0].toInt().and(0x80) != 0) {
            buildByteString(rS.size + 1) { append(0x00); append(rS) }
        } else {
            rS
        }
        val sP = if (sS[0].toInt().and(0x80) != 0) {
            buildByteString(sS.size + 1) { append(0x00); append(sS) }
        } else {
            sS
        }
        return ASN1.encode(ASN1Sequence(listOf(
            ASN1Integer(rP),
            ASN1Integer(sP)
        )))
    }

    companion object {
        /**
         * Creates an [EcSignature] from a COSE-encoded signature (`r || s`).
         *
         * @param coseSignature the concatenated `r` and `s` signature bytes.
         * @return the decoded [EcSignature].
         */
        fun fromCoseEncoded(coseSignature: ByteString): EcSignature {
            val len = coseSignature.size
            val r = coseSignature.substring(0, len / 2)
            val s = coseSignature.substring(len / 2, len)
            return EcSignature(r, s)
        }

        /**
         * Creates an [EcSignature] from a CBOR [DataItem].
         *
         * @param dataItem the [DataItem] encoding the signature, must have been created with [toDataItem].
         * @return the decoded [EcSignature].
         * @throws IllegalArgumentException if [dataItem] is not a [CborMap] or `r`/`s` is not a byte string.
         * @throws IllegalStateException if `r` or `s` is missing from [dataItem].
         */
        fun fromDataItem(dataItem: DataItem): EcSignature {
            require(dataItem is CborMap)
            return EcSignature(dataItem["r"].asBstr, dataItem["s"].asBstr)
        }

        /**
         * Creates an [EcSignature] from a DER-encoded ASN.1 ECDSA signature.
         *
         * @param keySizeBits the curve size in bits.
         * @param derEncodedSignature the DER-encoded ASN.1 `SEQUENCE` of `r` and `s`.
         * @return the decoded [EcSignature].
         * @throws IllegalArgumentException if [derEncodedSignature] is not a valid DER-encoded
         *   ECDSA signature or its components exceed the size for [keySizeBits].
         */
        fun fromDerEncoded(
            keySizeBits: Int,
            derEncodedSignature: ByteString
        ): EcSignature {
            val derSignature = ASN1.decode(derEncodedSignature) as? ASN1Sequence
                ?: throw IllegalArgumentException("Expected ASN.1 SEQUENCE for DER ECDSA signature")
            require(derSignature.elements.size == 2) {
                "Expected 2 elements in DER ECDSA signature, got ${derSignature.elements.size}"
            }
            val rInt = derSignature.elements[0] as? ASN1Integer
                ?: throw IllegalArgumentException("Expected ASN.1 INTEGER for r in DER ECDSA signature")
            val sInt = derSignature.elements[1] as? ASN1Integer
                ?: throw IllegalArgumentException("Expected ASN.1 INTEGER for s in DER ECDSA signature")
            val r = rInt.value
            val s = sInt.value
            require(r.isNotEmpty() && s.isNotEmpty()) {
                "ECDSA signature components must not be empty"
            }
            require((r[0].toInt() and 0x80) == 0 && (s[0].toInt() and 0x80) == 0) {
                "ECDSA signature components must be non-negative"
            }
            // Need to make sure that each component is exactly as big as the key size.
            val rS = stripLeadingZeroes(r)
            val sS = stripLeadingZeroes(s)
            val keySize = (keySizeBits + 7) / 8
            require(rS.size <= keySize && sS.size <= keySize) {
                "ECDSA signature component size exceeds $keySize bytes (r=${rS.size}, s=${sS.size})"
            }
            val rPadded = ByteArray(keySize)
            val sPadded = ByteArray(keySize)
            rS.withUnsafeByteArray { it.copyInto(rPadded, keySize - rS.size) }
            sS.withUnsafeByteArray { it.copyInto(sPadded, keySize - sS.size) }
            check(rPadded.size == keySize)
            check(sPadded.size == keySize)
            return EcSignature(rPadded.wrapAsByteStringUnsafe(), sPadded.wrapAsByteStringUnsafe())
        }
    }
}

private fun stripLeadingZeroes(bs: ByteString): ByteString {
    for (i in 0..<bs.size) {
        if (bs[i] != 0.toByte()) {
            return if (i == 0) bs else bs.substring(i, bs.size)
        }
    }
    return bs
}
