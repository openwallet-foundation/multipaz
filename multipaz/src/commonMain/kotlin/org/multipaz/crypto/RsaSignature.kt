package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.annotation.CborSerializationImplemented
import org.multipaz.cbor.buildCborMap

/**
 * An RSA digital signature.
 *
 * @param signature the raw signature bytes.
 */
@CborSerializationImplemented(schemaId = "")
data class RsaSignature(
    val signature: ByteString
) : Signature {
    override fun toCoseEncoded(): ByteString = signature

    override fun toDerEncoded(): ByteString = signature

    override fun toDataItem(): DataItem = buildCborMap {
        put("rsa", signature.toByteArray())
    }

    companion object {
        /**
         * Parses an [RsaSignature] from a CBOR [DataItem].
         *
         * @param dataItem the CBOR map containing the signature.
         * @return the parsed [RsaSignature].
         */
        fun fromDataItem(dataItem: DataItem): RsaSignature {
            require(dataItem is CborMap)
            return RsaSignature(ByteString(dataItem["rsa"].asBstr))
        }
    }
}

