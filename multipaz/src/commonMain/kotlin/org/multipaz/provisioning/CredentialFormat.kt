package org.multipaz.provisioning

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.rpc.handler.InvalidRequestException

/**
 * Describes a format of a credential.
 */
@CborSerializable
sealed class CredentialFormat {
    /** Format identifier string (for example `"mso_mdoc"` or `"dc+sd-jwt"`). */
    abstract val formatId: String

    /**
     * ISO/IEC 18013-5 mdoc credential format (`"mso_mdoc"`).
     *
     * @property docType mdoc document type identifier.
     */
    data class Mdoc(val docType: String) : CredentialFormat() {
        override val formatId: String get() = "mso_mdoc"
    }

    /**
     * IETF SD-JWT VC credential format (`"dc+sd-jwt"`).
     *
     * @property vct verifiable credential type identifier.
     */
    data class SdJwt(val vct: String) : CredentialFormat() {
        override val formatId: String get() = "dc+sd-jwt"
    }

    companion object {
        /**
         * Parses a [CredentialFormat] from a JSON object.
         *
         * @param json JSON object containing `"format"` and its corresponding `"doctype"` or `"vct"` field.
         * @return the parsed [CredentialFormat], or `null` if the `"format"` field is absent.
         * @throws InvalidRequestException if the `"format"` value is not supported.
         */
        fun fromJson(json: JsonObject): CredentialFormat? {
            return when (val format = json["format"]?.jsonPrimitive?.content) {
                "dc+sd-jwt" -> SdJwt(json["vct"]!!.jsonPrimitive.content)
                "mso_mdoc" -> Mdoc(json["doctype"]!!.jsonPrimitive.content)
                null -> null
                else -> throw InvalidRequestException("Unsupported format '$format'")
            }
        }
    }
}