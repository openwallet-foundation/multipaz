package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.buildCborMap

/**
 * An ML-DSA digital signature (FIPS 204).
 *
 * @param signature the raw signature bytes.
 */
@CborSerializationImplemented(schemaId = "")
data class MlDsaSignature(
    val signature: ByteString
) : Signature {
    override fun toCoseEncoded(): ByteString = signature

    override fun toDerEncoded(): ByteString = signature

    override fun toDataItem(): DataItem = buildCborMap {
        put("mldsa", signature.toByteArray())
    }

    companion object {
        /**
         * Parses an [MlDsaSignature] from a CBOR [DataItem].
         *
         * @param dataItem the CBOR map containing the signature.
         * @return the parsed [MlDsaSignature].
         */
        fun fromDataItem(dataItem: DataItem): MlDsaSignature {
            require(dataItem is CborMap)
            return MlDsaSignature(ByteString(dataItem["mldsa"].asBstr))
        }
    }
}

