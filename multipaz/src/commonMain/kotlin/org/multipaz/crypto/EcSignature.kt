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
            put("r", r.toByteArray())
            put("s", s.toByteArray())
        }
    }

    override fun toDerEncoded(): ByteString {
        require(r.isNotEmpty() && s.isNotEmpty()) {
            "EC signature components must not be empty"
        }
        // r and s are both encoded without a sign but ASN1Integer uses a sign. So we need
        // to insert zeroes as needed...
        val derEncoded = r.withUnsafeByteArray { rArr ->
            s.withUnsafeByteArray { sArr ->
                val rS = stripLeadingZeroes(rArr)
                val sS = stripLeadingZeroes(sArr)
                val rP = if (rS[0].toInt().and(0x80) != 0) { byteArrayOf(0x00) + rS } else { rS }
                val sP = if (sS[0].toInt().and(0x80) != 0) { byteArrayOf(0x00) + sS } else { sS }
                ASN1.encode(ASN1Sequence(listOf(
                    ASN1Integer(rP),
                    ASN1Integer(sP)
                )))
            }
        }
        return derEncoded.wrapAsByteStringUnsafe()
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

        fun fromDataItem(dataItem: DataItem): EcSignature {
            require(dataItem is CborMap)
            return EcSignature(ByteString(dataItem["r"].asBstr), ByteString(dataItem["s"].asBstr))
        }

        /**
         * Creates an [EcSignature] from a DER-encoded ASN.1 ECDSA signature.
         *
         * @param keySizeBits the curve size in bits.
         * @param derEncodedSignature the DER-encoded ASN.1 `SEQUENCE` of `r` and `s`.
         * @return the decoded [EcSignature].
         */
        fun fromDerEncoded(
            keySizeBits: Int,
            derEncodedSignature: ByteString
        ): EcSignature {
            val derSignature = derEncodedSignature.withUnsafeByteArray { ASN1.decode(it) } as? ASN1Sequence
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
            rS.copyInto(rPadded, keySize - rS.size)
            sS.copyInto(sPadded, keySize - sS.size)
            check(rPadded.size == keySize)
            check(sPadded.size == keySize)
            return EcSignature(rPadded.wrapAsByteStringUnsafe(), sPadded.wrapAsByteStringUnsafe())
        }
    }
}

private fun stripLeadingZeroes(array: ByteArray): ByteArray {
    val idx = array.indexOfFirst { it != 0.toByte() }
    if (idx == -1)
        return array
    return array.copyOfRange(idx, array.size)
}
