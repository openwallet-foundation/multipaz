package org.multipaz.provisioning.openid4vci

import io.ktor.client.HttpClient
import io.ktor.client.request.prepareGet
import io.ktor.http.HttpStatusCode
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.openid.wellKnown
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.util.Logger
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.readBodyBounded
import kotlin.time.Duration

// Authorization details type for credential issuance, see OpenID4VCI 1.0 section 5.1.1.
internal const val OPENID_CREDENTIAL_AUTHORIZATION_DETAILS_TYPE = "openid_credential"

internal data class AuthorizationConfiguration(
    val identifier: String,
    val challengeEndpoint: String?,
    val pushedAuthorizationRequestEndpoint: String?,
    val authorizationEndpoint: String?,
    val tokenEndpoint: String,
    val codeResponseTypeSupported: Boolean,
    val s256CodeChallengeSupported: Boolean,
    val dpopSigningAlgorithm: Algorithm,
    val clientAttestationSigningAlgorithm: Algorithm,
    val clientAuthentication: ClientAuthenticationType,
    val authorizationResponseIssParameterSupported: Boolean = false,
    val openIdCredentialAuthorizationDetailsSupported: Boolean = false,
) {
    companion object: JsonParsing("Authorization server metadata") {
        suspend fun get(
            url: String,
            clientPreferences: OpenID4VCIClientPreferences,
            // TODO: Out-of-spec inline metadata from unmerged OpenID4VCI PR #476
            //  (https://github.com/openid/OpenID4VCI/pull/476). Remove once standardized/no longer needed.
            authorizationServerMetadata: JsonObject? = null,
            httpTimeout: Duration = OPENID4VCI_REQUEST_TIMEOUT,
        ): AuthorizationConfiguration {
            validateHttpsUrl(url, "Authorization server URL")
            val metadata = if (authorizationServerMetadata != null) {
                // TODO: Out-of-spec inline metadata from unmerged OpenID4VCI PR #476
                //  (https://github.com/openid/OpenID4VCI/pull/476). Remove once standardized/no longer needed.
                Logger.w(TAG, "Using out-of-spec inline authorization_server_metadata (OpenID4VCI PR #476)")
                Logger.dJson(TAG, "Using inline authorization server metadata", authorizationServerMetadata)
                authorizationServerMetadata
            } else {
                val httpClient = BackendEnvironment.getInterface(HttpClient::class)!!

                // Fetch issuer metadata
                val metadataUrl = wellKnown(url, "oauth-authorization-server", dropTrailingSlash = true)
                Logger.d(TAG, "Fetching authorization server metadata from $metadataUrl")
                val metadataText = withOpenId4VciTimeout(
                    timeout = httpTimeout,
                    label = "Authorization server metadata",
                ) {
                    httpClient.prepareGet(metadataUrl).execute { metadataRequest ->
                        if (metadataRequest.status != HttpStatusCode.OK) {
                            throw IllegalStateException("Invalid issuer, no $metadataUrl")
                        }
                        metadataRequest.readBodyBounded(
                            maxBytes = MAX_OPENID4VCI_METADATA_BYTES,
                            label = "Authorization server metadata",
                        ).decodeToString()
                    }
                }
                val parsed = Json.parseToJsonElementBounded(metadataText).jsonObject
                Logger.dJson(TAG, "Received authorization server metadata", parsed)
                parsed
            }
            val identifier = metadata.string("issuer")
            if (identifier != url) {
                throw IllegalStateException("Authorization server metadata: 'issuer' does not match server url")
            }
            val challengeEndpoint = metadata.stringOrNull("challenge_endpoint")
            challengeEndpoint?.let { validateHttpsUrl(it, "Authorization server 'challenge_endpoint'") }
            val authorizationEndpoint = metadata.stringOrNull("authorization_endpoint")
            authorizationEndpoint?.let { validateHttpsUrl(it, "Authorization server 'authorization_endpoint'") }
            val parEndpoint = metadata.stringOrNull("pushed_authorization_request_endpoint")
            parEndpoint?.let { validateHttpsUrl(it, "Authorization server 'pushed_authorization_request_endpoint'") }
            val tokenEndpoint = metadata.string("token_endpoint")
            validateHttpsUrl(tokenEndpoint, "Authorization server 'token_endpoint'")
            val authorizationResponseIssParameterSupported =
                metadata.booleanOrNull("authorization_response_iss_parameter_supported") ?: false

            val openIdCredentialAuthorizationDetailsSupported =
                metadata.arrayOrNull("authorization_details_types_supported")?.any {
                    it is JsonPrimitive && it.isString && it.content == OPENID_CREDENTIAL_AUTHORIZATION_DETAILS_TYPE
                } ?: false

            val responseTypes = metadata.arrayOrNull("response_types_supported")
            val codeResponseTypeSupported = responseTypes == null ||
                responseTypes.any { it is JsonPrimitive && it.isString && it.content == "code" }
            val codeChallengeMethods = metadata.arrayOrNull("code_challenge_methods_supported")
            val s256CodeChallengeSupported = codeChallengeMethods == null ||
                codeChallengeMethods.any { it is JsonPrimitive && it.isString && it.content == "S256" }

            val dpopSigningAlgorithm = preferredAlgorithm(
                available = metadata.arrayOrNull("dpop_signing_alg_values_supported"),
                clientPreferences = clientPreferences)
            val clientAttestationSigningAlgorithm = preferredAlgorithm(
                available = metadata.arrayOrNull("client_attestation_pop_signing_alg_values_supported"),
                clientPreferences = clientPreferences
            )
            var clientAuthentication = ClientAuthenticationType.CLIENT_ATTESTATION
            val authMethods = metadata.arrayOrNull("token_endpoint_auth_methods_supported")
            if (authMethods != null) {
                var walletAttestationSupported = false
                var clientAssertionSupported = false
                var noAuthentication = false
                for (authMethod in authMethods) {
                    if (authMethod is JsonPrimitive && authMethod.isString) {
                        when (val auth = authMethod.content) {
                            "private_key_jwt" -> clientAssertionSupported = true
                            "attest_jwt_client_auth" -> walletAttestationSupported = true
                            "none" -> noAuthentication = true
                            else -> Logger.w(TAG, "Unknown auth method: '$auth'")
                        }
                    }
                }
                if (walletAttestationSupported) {
                    Logger.i(TAG, "Will use client attestation")
                    clientAuthentication = ClientAuthenticationType.CLIENT_ATTESTATION
                } else if (clientAssertionSupported) {
                    Logger.w(TAG, "Will use client assertion, client attestation is not supported")
                    clientAuthentication = ClientAuthenticationType.CLIENT_ASSERTION
                } else if (noAuthentication) {
                    Logger.i(TAG, "Will use no client authentication")
                    clientAuthentication = ClientAuthenticationType.NONE
                } else {
                    throw IllegalStateException(
                        "Authorization server metadata: no supported method in 'token_endpoint_auth_methods_supported'"
                    )
                }
            }
            return AuthorizationConfiguration(
                identifier = identifier,
                challengeEndpoint = challengeEndpoint,
                pushedAuthorizationRequestEndpoint = parEndpoint,
                authorizationEndpoint = authorizationEndpoint,
                tokenEndpoint = tokenEndpoint,
                codeResponseTypeSupported = codeResponseTypeSupported,
                s256CodeChallengeSupported = s256CodeChallengeSupported,
                dpopSigningAlgorithm = dpopSigningAlgorithm,
                clientAttestationSigningAlgorithm = clientAttestationSigningAlgorithm,
                clientAuthentication = clientAuthentication,
                authorizationResponseIssParameterSupported = authorizationResponseIssParameterSupported,
                openIdCredentialAuthorizationDetailsSupported = openIdCredentialAuthorizationDetailsSupported,
            )
        }

        const val TAG = "AuthorizationConfiguration"

    }
}