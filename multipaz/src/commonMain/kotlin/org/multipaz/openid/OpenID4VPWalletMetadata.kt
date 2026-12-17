package org.multipaz.openid

import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.util.decodeFromStringBounded

/**
 * OpenID4VP 1.0 Wallet Metadata sent by the wallet to a verifier's `request_uri` endpoint
 * when `request_uri_method=post`.
 *
 * Reference: OpenID4VP 1.0 Section 5.10 and Section 10.1.
 *
 * @property vpFormatsSupported verifiable presentation formats and signing algorithms supported
 *   by the wallet, or `null` if omitted.
 * @property clientIdPrefixesSupported non-empty list of supported Client Identifier Prefixes
 *   (e.g. `["x509_san_dns", "x509_hash"]`), or `null` if omitted.
 * @property requestObjectSigningAlgValuesSupported non-empty list of supported Request Object
 *   JWS signing algorithms, or `null` if omitted.
 * @property responseTypesSupported non-empty list of supported OAuth response types (e.g.
 *   `["vp_token"]`), or `null` if omitted.
 * @property responseModesSupported non-empty list of supported OAuth response modes (e.g.
 *   `["direct_post", "direct_post.jwt"]`), or `null` if omitted.
 * @property jwks wallet JWK entries if advertised, defaulting to empty.
 * @property authorizationEncryptionAlgValuesSupported non-empty list of supported JWE `alg`
 *   values for encrypted Request Objects, or `null` if omitted.
 * @property authorizationEncryptionEncValuesSupported non-empty list of supported JWE `enc`
 *   values for encrypted Request Objects, or `null` if omitted.
 */
data class OpenID4VPWalletMetadata(
    val vpFormatsSupported: OpenID4VPVpFormatsSupported? = null,
    val clientIdPrefixesSupported: List<String>? = null,
    val requestObjectSigningAlgValuesSupported: List<String>? = null,
    val responseTypesSupported: List<String>? = null,
    val responseModesSupported: List<String>? = null,
    val jwks: List<JsonObject> = emptyList(),
    val authorizationEncryptionAlgValuesSupported: List<String>? = null,
    val authorizationEncryptionEncValuesSupported: List<String>? = null,
) {
    init {
        requireNonEmptyStrings(clientIdPrefixesSupported, CLIENT_ID_PREFIXES_SUPPORTED)
        requireNonEmptyStrings(
            requestObjectSigningAlgValuesSupported,
            REQUEST_OBJECT_SIGNING_ALG_VALUES_SUPPORTED,
        )
        requireNonEmptyStrings(responseTypesSupported, RESPONSE_TYPES_SUPPORTED)
        requireNonEmptyStrings(responseModesSupported, RESPONSE_MODES_SUPPORTED)
        requireNonEmptyStrings(
            authorizationEncryptionAlgValuesSupported,
            AUTHORIZATION_ENCRYPTION_ALG_VALUES_SUPPORTED,
        )
        requireNonEmptyStrings(
            authorizationEncryptionEncValuesSupported,
            AUTHORIZATION_ENCRYPTION_ENC_VALUES_SUPPORTED,
        )
    }

    /**
     * Serializes this wallet metadata object to JSON.
     *
     * @return the JSON object representation of this wallet metadata.
     */
    fun toJson(): JsonObject = buildJsonObject {
        vpFormatsSupported?.let { put(VP_FORMATS_SUPPORTED, it.toJson()) }
        clientIdPrefixesSupported?.let { values ->
            putJsonArray(CLIENT_ID_PREFIXES_SUPPORTED) { values.forEach { add(it) } }
        }
        requestObjectSigningAlgValuesSupported?.let { values ->
            putJsonArray(REQUEST_OBJECT_SIGNING_ALG_VALUES_SUPPORTED) { values.forEach { add(it) } }
        }
        responseTypesSupported?.let { values ->
            putJsonArray(RESPONSE_TYPES_SUPPORTED) { values.forEach { add(it) } }
        }
        responseModesSupported?.let { values ->
            putJsonArray(RESPONSE_MODES_SUPPORTED) { values.forEach { add(it) } }
        }
        if (jwks.isNotEmpty()) {
            put(
                JWKS,
                buildJsonObject {
                    putJsonArray(KEYS) { jwks.forEach { add(it) } }
                },
            )
        }
        authorizationEncryptionAlgValuesSupported?.let { values ->
            putJsonArray(AUTHORIZATION_ENCRYPTION_ALG_VALUES_SUPPORTED) {
                values.forEach { add(it) }
            }
        }
        authorizationEncryptionEncValuesSupported?.let { values ->
            putJsonArray(AUTHORIZATION_ENCRYPTION_ENC_VALUES_SUPPORTED) {
                values.forEach { add(it) }
            }
        }
    }

    companion object {
        private const val VP_FORMATS_SUPPORTED = "vp_formats_supported"
        private const val CLIENT_ID_PREFIXES_SUPPORTED = "client_id_prefixes_supported"
        private const val REQUEST_OBJECT_SIGNING_ALG_VALUES_SUPPORTED =
            "request_object_signing_alg_values_supported"
        private const val RESPONSE_TYPES_SUPPORTED = "response_types_supported"
        private const val RESPONSE_MODES_SUPPORTED = "response_modes_supported"
        private const val JWKS = "jwks"
        private const val KEYS = "keys"
        private const val AUTHORIZATION_ENCRYPTION_ALG_VALUES_SUPPORTED =
            "authorization_encryption_alg_values_supported"
        private const val AUTHORIZATION_ENCRYPTION_ENC_VALUES_SUPPORTED =
            "authorization_encryption_enc_values_supported"

        private fun requireNonEmptyStrings(values: List<String>?, fieldName: String) {
            if (values != null) {
                require(values.isNotEmpty() && values.all { it.isNotBlank() }) {
                    "$fieldName must be non-empty and contain no blank values"
                }
            }
        }

        private fun parseNonEmptyStringList(elem: JsonElement?, fieldName: String): List<String>? {
            if (elem == null) {
                return null
            }
            val arr = elem as? JsonArray
                ?: throw IllegalArgumentException("'$fieldName' must be a JSON array")
            require(arr.isNotEmpty()) { "'$fieldName' must not be empty" }
            return arr.map { entry ->
                val prim = entry as? JsonPrimitive
                    ?: throw IllegalArgumentException("'$fieldName' entries must be strings")
                require(prim.isString && prim.content.isNotBlank()) {
                    "'$fieldName' entries must be non-blank strings"
                }
                prim.content
            }
        }

        /**
         * Returns default [OpenID4VPWalletMetadata] reflecting Multipaz wallet capabilities on
         * the current platform.
         *
         * @param includeMsoMdocZk whether to advertise `mso_mdoc_zk` support.
         * @return the default [OpenID4VPWalletMetadata].
         */
        fun default(includeMsoMdocZk: Boolean = false): OpenID4VPWalletMetadata {
            val sdJwtFormat = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat()
            return OpenID4VPWalletMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.defaultMsoMdocFormat(),
                    msoMdocZk = if (includeMsoMdocZk) {
                        OpenID4VPVpFormatsSupported.defaultMsoMdocZkFormat()
                    } else {
                        null
                    },
                    sdJwtVc = sdJwtFormat,
                ),
                clientIdPrefixesSupported = listOf("x509_san_dns", "x509_hash"),
                requestObjectSigningAlgValuesSupported = sdJwtFormat.sdJwtAlgValues,
                responseTypesSupported = listOf("vp_token"),
                responseModesSupported = listOf("direct_post", "direct_post.jwt"),
            )
        }

        /**
         * Parses [OpenID4VPWalletMetadata] from a JSON object.
         *
         * @param json the JSON object to parse.
         * @return the parsed [OpenID4VPWalletMetadata].
         * @throws IllegalArgumentException if any recognized metadata field is malformed.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJson(json: JsonObject): OpenID4VPWalletMetadata {
            val vpFormatsSupported = json[VP_FORMATS_SUPPORTED]?.let { elem ->
                val obj = elem as? JsonObject
                    ?: throw IllegalArgumentException("'$VP_FORMATS_SUPPORTED' must be a JSON object")
                OpenID4VPVpFormatsSupported.fromJson(obj)
            }
            val jwks = json[JWKS]?.let { elem ->
                val jwksObj = elem as? JsonObject
                    ?: throw IllegalArgumentException("'$JWKS' must be a JSON object")
                val keysArr = jwksObj[KEYS] as? JsonArray
                    ?: throw IllegalArgumentException("'$JWKS.$KEYS' must be a JSON array")
                keysArr.map { entry ->
                    entry as? JsonObject
                        ?: throw IllegalArgumentException(
                            "Each entry in '$JWKS.$KEYS' must be a JSON object"
                        )
                }
            } ?: emptyList()
            return OpenID4VPWalletMetadata(
                vpFormatsSupported = vpFormatsSupported,
                clientIdPrefixesSupported = parseNonEmptyStringList(
                    json[CLIENT_ID_PREFIXES_SUPPORTED],
                    CLIENT_ID_PREFIXES_SUPPORTED,
                ),
                requestObjectSigningAlgValuesSupported = parseNonEmptyStringList(
                    json[REQUEST_OBJECT_SIGNING_ALG_VALUES_SUPPORTED],
                    REQUEST_OBJECT_SIGNING_ALG_VALUES_SUPPORTED,
                ),
                responseTypesSupported = parseNonEmptyStringList(
                    json[RESPONSE_TYPES_SUPPORTED],
                    RESPONSE_TYPES_SUPPORTED,
                ),
                responseModesSupported = parseNonEmptyStringList(
                    json[RESPONSE_MODES_SUPPORTED],
                    RESPONSE_MODES_SUPPORTED,
                ),
                jwks = jwks,
                authorizationEncryptionAlgValuesSupported = parseNonEmptyStringList(
                    json[AUTHORIZATION_ENCRYPTION_ALG_VALUES_SUPPORTED],
                    AUTHORIZATION_ENCRYPTION_ALG_VALUES_SUPPORTED,
                ),
                authorizationEncryptionEncValuesSupported = parseNonEmptyStringList(
                    json[AUTHORIZATION_ENCRYPTION_ENC_VALUES_SUPPORTED],
                    AUTHORIZATION_ENCRYPTION_ENC_VALUES_SUPPORTED,
                ),
            )
        }

        /**
         * Parses [OpenID4VPWalletMetadata] from a JSON string with bounded nesting depth.
         *
         * @param json the JSON string to parse.
         * @return the parsed [OpenID4VPWalletMetadata].
         * @throws IllegalArgumentException if [json] is not a valid JSON object or contains
         *   malformed metadata fields.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJsonString(json: String): OpenID4VPWalletMetadata {
            val parsed = try {
                Json.decodeFromStringBounded(JsonObject.serializer(), json)
            } catch (e: SerializationException) {
                throw IllegalArgumentException("Invalid wallet_metadata JSON: ${e.message}", e)
            }
            return fromJson(parsed)
        }
    }
}
