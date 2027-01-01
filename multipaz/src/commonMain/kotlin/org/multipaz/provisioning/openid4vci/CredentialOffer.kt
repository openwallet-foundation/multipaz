package org.multipaz.provisioning.openid4vci

import io.ktor.client.HttpClient
import io.ktor.http.Url
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import org.multipaz.provisioning.SecretCodeRequest
import org.multipaz.util.Logger
import org.multipaz.util.parseToJsonElementBounded

/**
 * Parsed Openid4Vci credential offer.
 */
internal sealed class CredentialOffer {
    abstract val issuerUri: String
    abstract val configurationId: String
    abstract val offeredConfigurationIds: List<String>
    abstract val authorizationServer: String?
    // TODO: Out-of-spec extension from unmerged OpenID4VCI PR #476
    //  (https://github.com/openid/OpenID4VCI/pull/476) used by https://digital-credentials.dev.
    //  Remove or update once OpenID4VCI over Digital Credentials API is standardized.
    abstract val credentialIssuerMetadata: JsonObject?
    abstract val authorizationServerMetadata: JsonObject?

    /**
     * Returns a copy of this offer with [configurationId] set to one of [offeredConfigurationIds].
     *
     * @throws IllegalArgumentException if [id] is not in [offeredConfigurationIds].
     */
    fun select(id: String): CredentialOffer {
        require(id in offeredConfigurationIds) {
            "Credential configuration id '$id' is not in the credential offer $offeredConfigurationIds"
        }
        return when (this) {
            is Grantless -> copy(configurationId = id)
            is PreauthorizedCode -> copy(configurationId = id)
            is AuthorizationCode -> copy(configurationId = id)
        }
    }

    /**
     * Credential offer that does not contain grants.
     */
    data class Grantless(
        override val issuerUri: String,
        override val configurationId: String,
        override val authorizationServer: String? = null,
        override val credentialIssuerMetadata: JsonObject? = null,
        override val authorizationServerMetadata: JsonObject? = null,
        override val offeredConfigurationIds: List<String> = listOf(configurationId)
    ): CredentialOffer()

    /**
     * Credential offer with Grant Type `urn:ietf:params:oauth:grant-type:pre-authorized_code`.
     */
    data class PreauthorizedCode(
        override val issuerUri: String,
        override val configurationId: String,
        override val authorizationServer: String?,
        val preauthorizedCode: String,
        /* Describes tx_code parameter (see OpenId4Vci spec referenced above) */
        val txCode: SecretCodeRequest?,
        override val credentialIssuerMetadata: JsonObject? = null,
        override val authorizationServerMetadata: JsonObject? = null,
        override val offeredConfigurationIds: List<String> = listOf(configurationId)
    ) : CredentialOffer()

    /**
     * Credential offer with Grant Type `authorization_code`.
     */
    data class AuthorizationCode(
        override val issuerUri: String,
        override val configurationId: String,
        override val authorizationServer: String?,
        val issuerState: String?,
        override val credentialIssuerMetadata: JsonObject? = null,
        override val authorizationServerMetadata: JsonObject? = null,
        override val offeredConfigurationIds: List<String> = listOf(configurationId)
    ) : CredentialOffer()


    internal companion object: JsonParsing("Credential offer") {
        private const val TAG = "CredentialOffer"

        /**
         * Parse openid4vci credential offer Url (from a deep link or Qr scan) and return
         * a [CredentialOffer].
         */
        suspend fun parseCredentialOffer(
            offerUri: String,
            httpClient: HttpClient,
        ): CredentialOffer {
            try {
                Logger.d(TAG, "Parsing credential offer from URI: $offerUri")
                val params = Url(offerUri).parameters
                val inlineOfferParam = params["credential_offer"]
                val offerUriParam = params["credential_offer_uri"]
                if (inlineOfferParam != null && offerUriParam != null) {
                    throw IllegalStateException(
                        "Credential offer must not specify both 'credential_offer' and 'credential_offer_uri'"
                    )
                }
                val credentialOfferString = if (inlineOfferParam != null) {
                    inlineOfferParam
                } else {
                    val url = offerUriParam
                        ?: throw IllegalStateException("Neither 'credential_offer' nor 'credential_offer_uri' are given")
                    validateExternalHttpsUrl(url, "credential_offer_uri")
                    Logger.d(TAG, "Fetching credential offer from URI: $url")
                    try {
                        readBoundedBytes(
                            httpClient = httpClient,
                            uri = url,
                            maxBytes = MAX_OPENID4VCI_OFFER_BYTES,
                            label = "Credential offer",
                            throwOnNonOk = true,
                            validateRedirectTarget = true,
                        )!!.decodeToString()
                    } catch (err: TimeoutCancellationException) {
                        currentCoroutineContext().ensureActive()
                        throw IllegalStateException("Credential offer HTTP request timed out", err)
                    }
                }
                val json = Json.parseToJsonElementBounded(credentialOfferString).jsonObject
                Logger.dJson(TAG, "Parsed credential offer", json)
                return parseJson(json)
            } catch (err: CancellationException) {
                throw err
            } catch (err: Exception) {
                Logger.e(TAG, "Parsing error", err)
                throw err
            }
        }

        fun parseJson(json: JsonObject): CredentialOffer {
            val credentialIssuerUri = json.string("credential_issuer")
            validateHttpsUrl(credentialIssuerUri, "Credential offer 'credential_issuer'")
            val credentialConfigurationIds = json.array("credential_configuration_ids")
            if (credentialConfigurationIds.isEmpty()) {
                throw IllegalStateException("Credential offer: 'credential_configuration_ids' must not be empty")
            }
            val offeredConfigurationIds = credentialConfigurationIds.map { element ->
                if (element !is JsonPrimitive || !element.isString || element.content.isEmpty()) {
                    throw IllegalStateException(
                        "Credential offer: 'credential_configuration_ids' elements must be non-empty strings"
                    )
                }
                element.content
            }.distinct()
            val credentialConfigurationId = offeredConfigurationIds.first()
            // TODO: Out-of-spec extension from unmerged OpenID4VCI PR #476
            //  (https://github.com/openid/OpenID4VCI/pull/476) used by https://digital-credentials.dev.
            //  Remove or update once OpenID4VCI over Digital Credentials API is standardized.
            val credentialIssuerMetadata = json.objOrNull("credential_issuer_metadata")
            val authorizationServerMetadata = json.objOrNull("authorization_server_metadata")
            if (authorizationServerMetadata != null && credentialIssuerMetadata == null) {
                throw IllegalStateException(
                    "Credential offer: 'authorization_server_metadata' must not be present without " +
                        "'credential_issuer_metadata'"
                )
            }
            if (!json.containsKey("grants")) {
                return Grantless(
                    issuerUri = credentialIssuerUri,
                    configurationId = credentialConfigurationId,
                    credentialIssuerMetadata = credentialIssuerMetadata,
                    authorizationServerMetadata = authorizationServerMetadata,
                    offeredConfigurationIds = offeredConfigurationIds
                )
            }
            val grants = json.obj("grants")
            val preAuthGrant = grants.objOrNull("urn:ietf:params:oauth:grant-type:pre-authorized_code")
            if (preAuthGrant != null) {
                val preauthorizedCode = preAuthGrant.string("pre-authorized_code")
                val authorizationServer = preAuthGrant.stringOrNull("authorization_server")
                authorizationServer?.let { validateHttpsUrl(it, "Credential offer 'authorization_server'") }
                if (authorizationServerMetadata != null && authorizationServer != null) {
                    throw IllegalStateException(
                        "Credential offer: 'authorization_server' must not be present when 'authorization_server_metadata' is provided"
                    )
                }
                val txCode = extractTxCode(preAuthGrant.objOrNull("tx_code"))
                return PreauthorizedCode(
                    issuerUri = credentialIssuerUri,
                    configurationId = credentialConfigurationId,
                    authorizationServer = authorizationServer,
                    preauthorizedCode = preauthorizedCode,
                    txCode = txCode,
                    credentialIssuerMetadata = credentialIssuerMetadata,
                    authorizationServerMetadata = authorizationServerMetadata,
                    offeredConfigurationIds = offeredConfigurationIds
                )
            } else {
                val grant = grants.obj("authorization_code")
                val issuerState = grant.stringOrNull("issuer_state")
                val authorizationServer = grant.stringOrNull("authorization_server")
                authorizationServer?.let { validateHttpsUrl(it, "Credential offer 'authorization_server'") }
                if (authorizationServerMetadata != null && authorizationServer != null) {
                    throw IllegalStateException(
                        "Credential offer: 'authorization_server' must not be present when 'authorization_server_metadata' is provided"
                    )
                }
                return AuthorizationCode(
                    issuerUri = credentialIssuerUri,
                    configurationId = credentialConfigurationId,
                    authorizationServer = authorizationServer,
                    issuerState = issuerState,
                    credentialIssuerMetadata = credentialIssuerMetadata,
                    authorizationServerMetadata = authorizationServerMetadata,
                    offeredConfigurationIds = offeredConfigurationIds
                )
            }
        }

        private fun extractTxCode(txCodeJson: JsonElement?): SecretCodeRequest? {
            return if (txCodeJson == null) {
                null
            } else {
                val obj = txCodeJson.jsonObject
                SecretCodeRequest(
                    description = obj.stringOrNull("description"),
                    length = obj.integerOrNull("length") ?: Int.MAX_VALUE,
                    isNumeric = obj.stringOrNull("input_mode") != "text"
                )
            }
        }
    }
}