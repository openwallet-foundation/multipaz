package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.buildCborMap

/**
 * A digital signature produced by a PQ/T hybrid composite private key.
 *
 * The raw signature bytes consist of the fixed-size ML-DSA signature immediately followed by
 * the traditional signature component (`mlDsaSignature || traditionalSignature`) as specified
 * in `draft-ietf-jose-pq-composite-sigs-07`.
 *
 * @property signature the raw composite signature bytes.
 */
@CborSerializationImplemented(schemaId = "")
data class HybridSignature(
    val signature: ByteString
) : Signature {

    /**
     * Encodes the signature for use in COSE or JOSE.
     *
     * @return the composite signature bytes.
     */
    override fun toCoseEncoded(): ByteString = signature

    /**
     * Encodes the signature for use in X.509 certificates and other ASN.1 DER structures.
     *
     * @return the composite signature bytes.
     */
    override fun toDerEncoded(): ByteString = signature

    /**
     * Serializes this signature as a CBOR [DataItem].
     *
     * @return a CBOR map containing the composite signature bytes under key `"hybrid"`.
     */
    override fun toDataItem(): DataItem {
        return buildCborMap {
            put("hybrid", signature.toByteArray())
        }
    }

    override fun toString(): String = "HybridSignature(size=${signature.size})"

    companion object {
        /**
         * Parses a [HybridSignature] from COSE or JOSE encoded bytes.
         *
         * @param encoded the raw composite signature bytes.
         * @return the parsed [HybridSignature].
         */
        fun fromCoseEncoded(encoded: ByteString): HybridSignature = HybridSignature(encoded)

        /**
         * Parses a [HybridSignature] from ASN.1 BIT STRING bytes in a DER structure.
         *
         * @param encoded the raw composite signature bytes.
         * @return the parsed [HybridSignature].
         */
        fun fromDerEncoded(encoded: ByteString): HybridSignature = HybridSignature(encoded)

        /**
         * Parses a [HybridSignature] from a CBOR [DataItem].
         *
         * @param dataItem the CBOR map serialized by [toDataItem].
         * @return the parsed [HybridSignature].
         * @throws IllegalArgumentException if [dataItem] is malformed or missing the `"hybrid"` field.
         */
        @Throws(IllegalArgumentException::class)
        fun fromDataItem(dataItem: DataItem): HybridSignature {
            require(dataItem is CborMap && dataItem.hasKey("hybrid")) {
                "Invalid HybridSignature CBOR: $dataItem"
            }
            return HybridSignature(ByteString(dataItem["hybrid"].asBstr))
        }
    }
}
