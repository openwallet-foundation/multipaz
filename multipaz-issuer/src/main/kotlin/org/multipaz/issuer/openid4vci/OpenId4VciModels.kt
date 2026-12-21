package org.multipaz.issuer.openid4vci

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.crypto.PublicKey
import org.multipaz.provisioning.CredentialFormat
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant

/**
 * Display metadata entry advertised in `credential_issuer_metadata.display`.
 *
 * @property name Human-readable issuer display name.
 * @property locale BCP 47 language tag (defaults to `"en-US"`).
 * @property logoUri Optional HTTPS URL pointing to the issuer logo asset.
 */
data class IssuerDisplayMetadata(
    val name: String,
    val locale: String = "en-US",
    val logoUri: String? = null,
)

/**
 * Definition of one credential configuration advertised and issued by [OpenId4VciServer].
 *
 * @property configurationId Key in `credential_configurations_supported`.
 * @property scope OAuth 2.0 scope value mapped to this configuration.
 * @property format Credential wire format (`CredentialFormat.Mdoc` or `CredentialFormat.SdJwt`).
 * @property displayName Human-readable credential name.
 * @property displayLocale BCP 47 language tag (defaults to `"en-US"`).
 * @property logoUri Optional URL for the credential card-art or icon image.
 * @property supportsKeyless Whether scoped proof policies may issue this credential without key binding.
 * @property defaultProofPolicy Default [ProofPolicy] advertised and enforced when no override applies.
 * @property cryptographicBindingMethods Values advertised in `cryptographic_binding_methods_supported`.
 * @property credentialSigningAlgValues Values advertised in `credential_signing_alg_values_supported`.
 */
data class OpenId4VciCredentialConfiguration(
    val configurationId: String,
    val scope: String,
    val format: CredentialFormat,
    val displayName: String,
    val displayLocale: String = "en-US",
    val logoUri: String? = null,
    val supportsKeyless: Boolean = false,
    val defaultProofPolicy: ProofPolicy = ProofPolicy.defaultKeyBound(),
    val cryptographicBindingMethods: List<String> = defaultBindingMethods(format),
    val credentialSigningAlgValues: List<JsonPrimitive> = defaultSigningAlgValues(format),
) {
    init {
        require(configurationId.isNotBlank()) { "configurationId must not be blank" }
        require(scope.isNotBlank()) { "scope must not be blank" }
        if (defaultProofPolicy.keyless) {
            require(supportsKeyless) {
                "Credential configuration '$configurationId' defaults to keyless but supportsKeyless is false"
            }
        }
    }

    companion object {
        /**
         * Returns the default `cryptographic_binding_methods_supported` list for [format].
         *
         * @param format Credential wire format.
         * @return `["cose_key"]` for ISO mdoc or `["jwk"]` for SD-JWT VC.
         */
        fun defaultBindingMethods(format: CredentialFormat): List<String> = when (format) {
            is CredentialFormat.Mdoc -> listOf("cose_key")
            is CredentialFormat.SdJwt -> listOf("jwk")
        }

        /**
         * Returns default `credential_signing_alg_values_supported` metadata entries for [format].
         *
         * @param format Credential wire format.
         * @return Legacy COSE integer algorithm IDs (`-7`, `-35`, `-36`) for mdoc or JOSE names for SD-JWT VC.
         */
        fun defaultSigningAlgValues(format: CredentialFormat): List<JsonPrimitive> = when (format) {
            is CredentialFormat.Mdoc -> listOf(JsonPrimitive(-7), JsonPrimitive(-35), JsonPrimitive(-36))
            is CredentialFormat.SdJwt -> listOf(JsonPrimitive("ES256"), JsonPrimitive("ES384"), JsonPrimitive("ES512"))
        }
    }
}

/**
 * Details of a pending Authorization Code Flow session retrieved by a host consent UI.
 *
 * @property requestUri Original `urn:ietf:params:oauth:request_uri:...` value.
 * @property session Underlying persisted [IssuanceSession].
 * @property configuration Matched [OpenId4VciCredentialConfiguration].
 * @property effectiveProofPolicy Validated [ProofPolicy] enforced for this session.
 * @property redirectHost Host (or scheme fallback) extracted from `redirect_uri` for display.
 */
data class PendingAuthorization(
    val requestUri: String,
    val session: IssuanceSession,
    val configuration: OpenId4VciCredentialConfiguration,
    val effectiveProofPolicy: ProofPolicy,
    val redirectHost: String,
)

/**
 * Specification for a transaction code (`tx_code`) protecting a pre-authorized credential offer.
 *
 * @property numeric If `true`, generates digits (`0-9`); otherwise generates unambiguous uppercase alphanumerics.
 * @property length Code length in characters (must be in `4..8`).
 * @property description Human-readable prompt displayed by the wallet (`1..120` chars).
 */
data class PreAuthorizedTxCodeSpec(
    val numeric: Boolean = true,
    val length: Int = 4,
    val description: String = "Transaction Code",
) {
    init {
        require(length in 4..8) { "Transaction code length must be between 4 and 8" }
        require(description.isNotBlank() && description.length <= 120) {
            "Transaction code description must be between 1 and 120 characters"
        }
    }
}

/**
 * Parameters for creating a pre-authorized OpenID4VCI credential offer.
 *
 * @property configurationId Target credential configuration identifier.
 * @property applicationData Optional host-owned JSON payload stored on the session for minting.
 * @property txCodeSpec Optional `tx_code` requirement protecting redemption.
 * @property urlScheme URI scheme for the returned `offerUri` (defaults to `"openid-credential-offer"`).
 * @property proofPolicy Optional [ProofPolicy] override stored on the session.
 * @property profileSlug Optional scoped `/p/{profileSlug}` path segment (requires `proofPolicyResolver`).
 * @property expiresIn Offer lifetime (defaults to 20 hours).
 */
data class PreAuthorizedOfferRequest(
    val configurationId: String,
    val applicationData: JsonObject? = null,
    val txCodeSpec: PreAuthorizedTxCodeSpec? = null,
    val urlScheme: String = "openid-credential-offer",
    val proofPolicy: ProofPolicy? = null,
    val profileSlug: String? = null,
    val expiresIn: Duration = 20.hours,
)

/**
 * Result returned by [OpenId4VciServer.createPreAuthorizedOffer].
 *
 * @property sessionId Identifier of the persisted [IssuanceSession].
 * @property configurationId Target credential configuration identifier.
 * @property offerUri Complete deep-link URI embedding the URL-encoded `credential_offer` JSON.
 * @property offerJson Raw `credential_offer` JSON document.
 * @property txCode Generated out-of-band `tx_code`, or `null` when no `tx_code` was requested.
 * @property txCodeDescription Prompt description accompanying [txCode], if any.
 * @property expiresAtEpochSeconds Epoch second at which the offer expires.
 */
data class PreAuthorizedOfferResult(
    val sessionId: String,
    val configurationId: String,
    val offerUri: String,
    val offerJson: String,
    val txCode: String?,
    val txCodeDescription: String?,
    val expiresAtEpochSeconds: Long,
)

/**
 * Context supplied to [OpenId4VciCredentialMinter.mintCredentials] on `/credential`.
 *
 * @property session Active validated [IssuanceSession].
 * @property configuration Authorized [OpenId4VciCredentialConfiguration].
 * @property proofPolicy Effective validated [ProofPolicy] for this session.
 * @property authenticationKeys Holder proof-of-possession public keys (single `null` element when keyless).
 * @property startCredentialIndex Zero-based index reserved atomically on the session for this batch.
 * @property isRefresh `true` when [startCredentialIndex] is greater than zero.
 * @property clientIp Resolved caller IP address.
 * @property now Timestamp captured for credential issuance.
 */
data class CredentialMintRequest(
    val session: IssuanceSession,
    val configuration: OpenId4VciCredentialConfiguration,
    val proofPolicy: ProofPolicy,
    val authenticationKeys: List<PublicKey?>,
    val startCredentialIndex: Long,
    val isRefresh: Boolean,
    val clientIp: String,
    val now: Instant,
)

/**
 * Optional per-credential display metadata returned alongside issued credentials.
 *
 * @property name Display title for the issued credential.
 * @property locale BCP 47 language tag (defaults to `"en-US"`).
 * @property logoUri Optional card-art image URI or `data:` URI.
 */
data class CredentialDisplayOverride(
    val name: String,
    val locale: String = "en-US",
    val logoUri: String? = null,
)

/**
 * Output produced by [OpenId4VciCredentialMinter.mintCredentials].
 *
 * @property credentials Serialized credentials matching `request.authenticationKeys` order and count.
 * @property displayOverride Optional `display` array included in the OpenID4VCI credential response.
 */
data class CredentialMintResult(
    val credentials: List<String>,
    val displayOverride: List<CredentialDisplayOverride> = emptyList(),
)

/**
 * Application hook responsible for minting ISO mdoc or SD-JWT VC credentials once [OpenId4VciServer]
 * has completed authentication, authorization, DPoP, nonce, and proof verification.
 */
fun interface OpenId4VciCredentialMinter {
    /**
     * Mints one credential for each entry in `request.authenticationKeys`.
     *
     * @param request Validated minting context.
     * @return [CredentialMintResult] containing exactly `request.authenticationKeys.size` credentials.
     */
    suspend fun mintCredentials(request: CredentialMintRequest): CredentialMintResult
}
