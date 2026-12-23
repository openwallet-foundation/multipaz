package org.multipaz.issuer.openid4vci

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.secureZero
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import org.multipaz.util.validateAndroidKeyAttestation
import org.multipaz.webtoken.ChallengeInvalidException
import org.multipaz.webtoken.WebTokenCheck
import org.multipaz.webtoken.validateJwt
import java.net.URI
import java.security.MessageDigest
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Framework-agnostic OpenID4VCI 1.0 issuer engine supporting both Authorization Code Flow
 * (with PAR, PKCE S256, RFC 9207 `iss`, wallet attestation PoP, and DPoP) and Pre-Authorized Code
 * Flow (with optional `tx_code` and brute-force lockout).
 *
 * Host applications wire this engine to any HTTP framework (or use `Route.configureOpenId4Vci` from
 * `org.multipaz.issuer.ktor`). [walletTrustVerifier] has no default value so callers must choose
 * their wallet trust policy explicitly.
 *
 * @property issuerBaseUrl Canonical external issuer identifier URL (for example `"https://issuer.example.com"` or `"https://tools.multipaz.org/issuer"`).
 * @property authorizationEndpoint Browser authorization endpoint advertised in OAuth metadata.
 * @property display Issuer display entries advertised in credential issuer metadata.
 * @property configurations Supported credential configurations (must be non-empty with unique IDs).
 * @property walletTrustVerifier Explicit wallet attestation and key attestation trust verifier.
 * @property credentialMinter Application callback minting serialized credentials.
 * @property tokenCipher AEAD cipher protecting opaque PAR, authorization, pre-authorized, access, and refresh tokens.
 * @property sessionStore Persistent session store tracking issuance state and single-use flags.
 * @property nonceStore Single-use nonce, challenge, and `jti` replay-protection store.
 * @property proofPolicyResolver Optional resolver enabling `/p/{profileSlug}` scoped proof-policy aliases.
 * @property batchSize Maximum number of credentials minted in a single `/credential` request.
 * @property dpopSigningAlgorithms Algorithms advertised and enforced for `dpop+jwt` proofs.
 * @property clientAttestationSigningAlgorithms Algorithms advertised and enforced for `oauth-client-attestation+jwt`.
 * @property clientAttestationPopSigningAlgorithms Algorithms advertised and enforced for `oauth-client-attestation-pop+jwt`.
 * @property parTimeout Lifetime of pending PAR sessions.
 * @property authorizationCodeTtl Lifetime of issued single-use authorization codes.
 * @property accessTokenTtl Lifetime of issued DPoP-bound access tokens.
 * @property refreshTokenTtl Lifetime of issued DPoP-bound refresh tokens.
 * @property clock Clock source used for validity, expiration, and issuance timestamps.
 * @property random Cryptographically secure random source for `tx_code` generation.
 */
class OpenId4VciServer(
    val issuerBaseUrl: String,
    val authorizationEndpoint: String = "${issuerBaseUrl.trimEnd('/')}/authorize",
    val display: List<IssuerDisplayMetadata>,
    val configurations: List<OpenId4VciCredentialConfiguration>,
    val walletTrustVerifier: WalletTrustVerifier,
    val credentialMinter: OpenId4VciCredentialMinter,
    val tokenCipher: OpaqueTokenCipher,
    val sessionStore: IssuanceSessionStore,
    val nonceStore: IssuerNonceStore = IssuerNonceStore(),
    val proofPolicyResolver: ProofPolicyResolver? = null,
    val batchSize: Int = DEFAULT_BATCH_SIZE,
    val dpopSigningAlgorithms: List<String> = ProofPolicy.ALLOWED_PROOF_SIGNING_ALGORITHMS,
    val clientAttestationSigningAlgorithms: List<String> = ProofPolicy.ALLOWED_PROOF_SIGNING_ALGORITHMS,
    val clientAttestationPopSigningAlgorithms: List<String> = ProofPolicy.ALLOWED_PROOF_SIGNING_ALGORITHMS,
    val parTimeout: Duration = 5.minutes,
    val authorizationCodeTtl: Duration = 2.minutes,
    val accessTokenTtl: Duration = 60.minutes,
    val refreshTokenTtl: Duration = 365.days,
    val clock: Clock = Clock.System,
    val random: Random = Crypto.secureRandom,
) {
    /** Normalized [issuerBaseUrl] without a trailing slash. */
    val normalizedIssuerBaseUrl: String = validateHttpBaseUrl(issuerBaseUrl, "issuerBaseUrl")

    private val normalizedAuthorizationEndpoint: String =
        validateHttpBaseUrl(authorizationEndpoint, "authorizationEndpoint")

    /** RFC 8414 / OpenID4VCI well-known credential issuer metadata URL derived from [normalizedIssuerBaseUrl]. */
    val credentialIssuerMetadataUrl: String

    /** RFC 8414 OAuth authorization server metadata URL derived from [normalizedIssuerBaseUrl]. */
    val oauthAuthorizationServerMetadataUrl: String

    private val configById: Map<String, OpenId4VciCredentialConfiguration>
    private val configByScope: Map<String, OpenId4VciCredentialConfiguration>

    init {
        require(configurations.isNotEmpty()) { "At least one credential configuration is required" }
        require(batchSize >= 1) { "batchSize must be at least 1" }
        require(parTimeout > Duration.ZERO) { "parTimeout must be positive" }
        require(authorizationCodeTtl > Duration.ZERO) { "authorizationCodeTtl must be positive" }
        require(accessTokenTtl > Duration.ZERO) { "accessTokenTtl must be positive" }
        require(refreshTokenTtl > Duration.ZERO) { "refreshTokenTtl must be positive" }
        validateAllowedSigningAlgs(dpopSigningAlgorithms, "dpopSigningAlgorithms")
        validateAllowedSigningAlgs(clientAttestationSigningAlgorithms, "clientAttestationSigningAlgorithms")
        validateAllowedSigningAlgs(clientAttestationPopSigningAlgorithms, "clientAttestationPopSigningAlgorithms")

        val byId = linkedMapOf<String, OpenId4VciCredentialConfiguration>()
        val byScope = linkedMapOf<String, OpenId4VciCredentialConfiguration>()
        for (config in configurations) {
            require(byId.put(config.configurationId, config) == null) {
                "Duplicate credential configurationId '${config.configurationId}'"
            }
            byScope.putIfAbsent(config.scope, config)
        }
        configById = byId
        configByScope = byScope

        val uri = URI(normalizedIssuerBaseUrl)
        val origin = "${uri.scheme}://${uri.authority}"
        val path = uri.rawPath.orEmpty().trimEnd('/')
        credentialIssuerMetadataUrl = "$origin/.well-known/openid-credential-issuer$path"
        oauthAuthorizationServerMetadataUrl = "$origin/.well-known/oauth-authorization-server$path"
    }

    /**
     * Builds the OpenID4VCI Credential Issuer Metadata document for the root issuer or a scoped
     * `/p/{profileSlug}` variant.
     *
     * @param profileSlug Optional proof profile slug resolved via [proofPolicyResolver].
     * @return Serialized metadata [JsonObject].
     * @throws OpenId4VciException if [profileSlug] is unsupported or invalid.
     */
    fun buildCredentialIssuerMetadata(profileSlug: String? = null): JsonObject {
        val profilePolicy = profileSlug?.let { resolveProfileSlugOrThrow(it) }
        val effectiveUrl = effectiveIssuerUrl(profileSlug)
        return buildJsonObject {
            put("credential_issuer", effectiveUrl)
            put("credential_endpoint", "$effectiveUrl/credential")
            put("nonce_endpoint", "$normalizedIssuerBaseUrl/nonce")
            putJsonArray("authorization_servers") {
                add(effectiveUrl)
            }
            if (display.isNotEmpty()) {
                putJsonArray("display") {
                    for (entry in display) {
                        addJsonObject {
                            put("name", entry.name)
                            put("locale", entry.locale)
                            entry.logoUri?.let { logo ->
                                putJsonObject("logo") {
                                    put("uri", logo)
                                }
                            }
                        }
                    }
                }
            }
            putJsonObject("batch_credential_issuance") {
                put("batch_size", batchSize)
            }
            putJsonObject("credential_configurations_supported") {
                for (config in configurations) {
                    if (profilePolicy != null && profilePolicy.keyless && !config.supportsKeyless) {
                        continue
                    }
                    val policy = profilePolicy ?: config.defaultProofPolicy
                    putJsonObject(config.configurationId) {
                        put("scope", config.scope)
                        put("format", config.format.formatId)
                        when (val fmt = config.format) {
                            is CredentialFormat.Mdoc -> put("doctype", fmt.docType)
                            is CredentialFormat.SdJwt -> put("vct", fmt.vct)
                        }
                        if (!policy.keyless) {
                            putJsonObject("proof_types_supported") {
                                if (policy.acceptJwt) {
                                    putJsonObject("jwt") {
                                        putJsonArray("proof_signing_alg_values_supported") {
                                            policy.proofSigningAlgorithms.forEach { add(it) }
                                        }
                                    }
                                }
                                if (policy.acceptAttestation) {
                                    putJsonObject("attestation") {
                                        if (policy.keyAttestationKeyStorage.isNotEmpty() ||
                                            policy.keyAttestationUserAuthentication.isNotEmpty()
                                        ) {
                                            putJsonObject("key_attestations_required") {
                                                if (policy.keyAttestationKeyStorage.isNotEmpty()) {
                                                    putJsonArray("key_storage") {
                                                        policy.keyAttestationKeyStorage.forEach { add(it) }
                                                    }
                                                }
                                                if (policy.keyAttestationUserAuthentication.isNotEmpty()) {
                                                    putJsonArray("user_authentication") {
                                                        policy.keyAttestationUserAuthentication.forEach { add(it) }
                                                    }
                                                }
                                            }
                                        }
                                        putJsonArray("proof_signing_alg_values_supported") {
                                            policy.proofSigningAlgorithms.forEach { add(it) }
                                        }
                                    }
                                }
                                if (policy.acceptAndroidKeystoreAttestation) {
                                    putJsonObject("android_keystore_attestation") {
                                        putJsonObject("key_attestations_required") {
                                            put("key_mint_security_level", policy.keyMintSecurityLevelWireName())
                                        }
                                        putJsonArray("proof_signing_alg_values_supported") {
                                            policy.proofSigningAlgorithms.forEach { add(it) }
                                        }
                                    }
                                }
                            }
                            putJsonArray("cryptographic_binding_methods_supported") {
                                config.cryptographicBindingMethods.forEach { add(it) }
                            }
                        }
                        putJsonArray("credential_signing_alg_values_supported") {
                            config.credentialSigningAlgValues.forEach { add(it) }
                        }
                        putJsonObject("credential_metadata") {
                            putJsonArray("display") {
                                addJsonObject {
                                    put("name", config.displayName)
                                    put("locale", config.displayLocale)
                                    config.logoUri?.let { logo ->
                                        putJsonObject("logo") {
                                            put("uri", logo)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * Builds the RFC 8414 OAuth Authorization Server Metadata document for the root issuer or a
     * scoped `/p/{profileSlug}` variant.
     *
     * @param profileSlug Optional proof profile slug resolved via [proofPolicyResolver].
     * @return Serialized metadata [JsonObject].
     * @throws OpenId4VciException if [profileSlug] is unsupported or invalid.
     */
    fun buildOauthAuthorizationServerMetadata(profileSlug: String? = null): JsonObject {
        if (profileSlug != null) {
            resolveProfileSlugOrThrow(profileSlug)
        }
        val effectiveUrl = effectiveIssuerUrl(profileSlug)
        return buildJsonObject {
            put("issuer", effectiveUrl)
            put("challenge_endpoint", "$normalizedIssuerBaseUrl/challenge")
            put("authorization_endpoint", normalizedAuthorizationEndpoint)
            put("token_endpoint", "$effectiveUrl/token")
            put("pushed_authorization_request_endpoint", "$effectiveUrl/par")
            put("require_pushed_authorization_requests", true)
            put("authorization_response_iss_parameter_supported", true)
            putJsonArray("authorization_details_types_supported") {
                add("openid_credential")
            }
            putJsonArray("token_endpoint_auth_methods_supported") {
                add("attest_jwt_client_auth")
            }
            putJsonArray("response_types_supported") {
                add("code")
            }
            putJsonArray("code_challenge_methods_supported") {
                add("S256")
            }
            putJsonArray("dpop_signing_alg_values_supported") {
                dpopSigningAlgorithms.forEach { add(it) }
            }
            putJsonArray("client_attestation_signing_alg_values_supported") {
                clientAttestationSigningAlgorithms.forEach { add(it) }
            }
            putJsonArray("client_attestation_pop_signing_alg_values_supported") {
                clientAttestationPopSigningAlgorithms.forEach { add(it) }
            }
        }
    }

    /**
     * Handles `POST /challenge`, returning a fresh `attestation_challenge` and `DPoP-Nonce` header.
     *
     * @return [IssuerHttpResponse] with HTTP 200.
     */
    suspend fun handleChallenge(): IssuerHttpResponse {
        val attestationChallenge = nonceStore.issueAttestationChallenge()
        val dpopNonce = nonceStore.issueAsDPoPNonce()
        return IssuerHttpResponse.json(
            statusCode = 200,
            body = buildJsonObject {
                put("attestation_challenge", attestationChallenge)
            }.toString(),
            headers = mapOf("DPoP-Nonce" to dpopNonce),
        )
    }

    /**
     * Handles `POST /nonce`, returning a fresh `c_nonce` and Resource Server `DPoP-Nonce` header.
     *
     * @return [IssuerHttpResponse] with HTTP 200.
     */
    suspend fun handleNonce(): IssuerHttpResponse {
        val cNonce = nonceStore.issueCredentialNonce()
        val dpopNonce = nonceStore.issueRsDPoPNonce()
        return IssuerHttpResponse.json(
            statusCode = 200,
            body = buildJsonObject {
                put("c_nonce", cNonce)
            }.toString(),
            headers = mapOf("DPoP-Nonce" to dpopNonce),
        )
    }

    /**
     * Handles `POST /par` (or `POST /p/{profileSlug}/par`), authenticating the wallet attestation,
     * validating PKCE S256 and optional initial DPoP proof, and returning a `request_uri`.
     *
     * @param request Decoded HTTP request containing form parameters and authentication headers.
     * @param profileSlug Optional proof profile slug from the request route.
     * @return [IssuerHttpResponse] with HTTP 201 (or HTTP 400 `use_attestation_challenge`).
     * @throws OpenId4VciException if request validation or wallet authentication fails.
     */
    suspend fun handlePar(
        request: IssuerHttpRequest,
        profileSlug: String? = null,
    ): IssuerHttpResponse {
        val profilePolicy = profileSlug?.let { resolveProfileSlugOrThrow(it) }
        val effectiveUrl = effectiveIssuerUrl(profileSlug)
        val params = request.formParameters
        val clientId = params["client_id"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw invalidRequest("Missing parameter 'client_id'")
        val (scope, configurationId) = resolveScopeAndConfigurationId(params, effectiveUrl)
        val config = configById[configurationId]
            ?: throw invalidRequest("Unsupported credential_configuration_id '$configurationId'")
        if (profilePolicy != null && profilePolicy.keyless && !config.supportsKeyless) {
            throw invalidRequest("Keyless proof profile is not supported for '${config.configurationId}'")
        }
        if (params["response_type"] != "code") {
            throw invalidRequest("Invalid parameter 'response_type' (expected 'code')")
        }
        if (params["code_challenge_method"] != "S256") {
            throw invalidRequest("Invalid parameter 'code_challenge_method' (expected 'S256')")
        }
        val codeChallengeStr = params["code_challenge"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw invalidRequest("Missing parameter 'code_challenge'")
        val codeChallengeBytes = try {
            codeChallengeStr.fromBase64Url()
        } catch (_: IllegalArgumentException) {
            throw invalidRequest("Invalid parameter 'code_challenge'")
        }
        if (codeChallengeBytes.size != SHA256_DIGEST_BYTES) {
            throw invalidRequest("Invalid parameter 'code_challenge' (expected SHA-256 digest)")
        }
        val redirectUri = validateRedirectUri(
            params["redirect_uri"] ?: throw invalidRequest("Missing parameter 'redirect_uri'")
        )
        val clientState = params["state"]

        val (wallet, attestationKey) = validateWalletAttestation(request, clientId)
        try {
            validateWalletAttestationPoP(request, clientId, attestationKey, expectedAud = effectiveUrl)
        } catch (_: ChallengeInvalidException) {
            return respondNewAttestationChallenge()
        }

        val dpopKey = extractInitialDPoPKey(request)
        if (dpopKey != null) {
            validateDPoP(
                request = request,
                publicKey = dpopKey,
                clientId = clientId,
                expectedHtu = "$effectiveUrl/par",
                accessToken = null,
                isResourceServer = false,
                initial = true,
            )
        }

        val now = clock.now()
        val expiresAt = now + parTimeout
        val attestationJwkStr = attestationKey.toJwk().toString()
        val dpopJwkStr = dpopKey?.toJwk()?.toString()
        val session = sessionStore.createSession { id ->
            IssuanceSession(
                id = id,
                flowType = IssuanceSession.FLOW_AUTH_CODE,
                configurationId = configurationId,
                scope = scope,
                clientId = clientId,
                walletId = wallet.id,
                walletDisplayName = wallet.displayName,
                clientAttestationJwk = attestationJwkStr,
                dpopJwk = dpopJwkStr,
                redirectUri = redirectUri,
                codeChallengeBase64Url = codeChallengeStr,
                clientState = clientState,
                proofProfileSlug = profileSlug,
                proofPolicy = profilePolicy,
                expiresAtEpochSeconds = expiresAt.epochSeconds,
            )
        }
        val parCode = tokenCipher.encrypt(OpaqueTokenPurpose.PAR_CODE, session.id, parTimeout)
        val dpopNonce = nonceStore.issueAsDPoPNonce()
        val nextChallenge = nonceStore.issueAttestationChallenge()
        return IssuerHttpResponse.json(
            statusCode = 201,
            body = buildJsonObject {
                put("request_uri", "$OAUTH_REQUEST_URI_PREFIX$parCode")
                put("expires_in", parTimeout.inWholeSeconds)
            }.toString(),
            headers = mapOf(
                "DPoP-Nonce" to dpopNonce,
                "OAuth-Client-Attestation-Challenge" to nextChallenge,
            ),
        )
    }

    /**
     * Resolves an active Authorization Code session for rendering a browser consent screen.
     *
     * @param requestUri Opaque `request_uri` query parameter from the authorization redirect.
     * @return [PendingAuthorization] containing session, configuration, policy, and redirect host.
     * @throws OpenId4VciException if [requestUri] is invalid, expired, or references an unknown configuration.
     */
    suspend fun getPendingAuthorization(requestUri: String): PendingAuthorization {
        val session = resolveParSession(requestUri)
        val config = configById[session.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${session.configurationId}'")
        val redirectHost = try {
            val u = URI(session.redirectUri.orEmpty())
            u.host ?: u.scheme ?: "app"
        } catch (_: IllegalArgumentException) {
            "app"
        }
        return PendingAuthorization(
            requestUri = requestUri,
            session = session,
            configuration = config,
            effectiveProofPolicy = resolveSessionPolicy(config, session),
            redirectHost = redirectHost,
        )
    }

    /**
     * Approves a pending Authorization Code session, stores optional [applicationData], and returns
     * the OAuth redirect URL carrying the single-use `code`, RFC 9207 `iss`, and optional `state`.
     *
     * @param requestUri Opaque `request_uri` identifying the pending PAR session.
     * @param applicationData Optional host-owned JSON payload forwarded to [credentialMinter].
     * @return Complete redirect URL for the wallet.
     * @throws OpenId4VciException if the session is invalid, expired, or already completed.
     */
    suspend fun approveAuthorization(
        requestUri: String,
        applicationData: JsonObject? = null,
    ): String {
        val session = resolveParSession(requestUri)
        val redirectUri = session.redirectUri
            ?: throw invalidRequest("Authorization session has no redirect_uri")
        if (session.authorizedAtEpochSeconds != null) {
            throw invalidRequest("Authorization session has already been completed")
        }
        val config = configById[session.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${session.configurationId}'")
        val effectivePolicy = resolveSessionPolicy(config, session)
        val effectiveUrl = effectiveIssuerUrl(session.proofProfileSlug)
        val now = clock.now()
        val updated = sessionStore.updateSession(session.id) { current ->
            if (current.authorizedAtEpochSeconds != null) {
                throw invalidRequest("Authorization session already completed")
            }
            if (current.revoked) {
                throw invalidRequest("Authorization session has been revoked")
            }
            current.copy(
                applicationData = applicationData,
                proofPolicy = effectivePolicy,
                authorizedAtEpochSeconds = now.epochSeconds,
                expiresAtEpochSeconds = maxOf(
                    current.expiresAtEpochSeconds,
                    (now + authorizationCodeTtl).epochSeconds,
                ),
            )
        } ?: throw invalidRequest("Authorization session expired")

        val authCode = tokenCipher.encrypt(
            OpaqueTokenPurpose.AUTHORIZATION_CODE,
            updated.id,
            authorizationCodeTtl,
        )
        return buildRedirectUrl(
            redirectUri = redirectUri,
            params = buildMap {
                put("code", authCode)
                put("iss", effectiveUrl)
                updated.clientState?.let { put("state", it) }
            },
        )
    }

    /**
     * Denies a pending Authorization Code session, invalidates it immediately, and returns the
     * OAuth `access_denied` redirect URL carrying RFC 9207 `iss` and optional `state`.
     *
     * @param requestUri Opaque `request_uri` identifying the pending PAR session.
     * @param errorDescription Optional human-readable error description.
     * @return Complete redirect URL for the wallet.
     * @throws OpenId4VciException if the session is invalid, expired, or already completed.
     */
    suspend fun denyAuthorization(
        requestUri: String,
        errorDescription: String = "User declined authorization",
    ): String {
        val session = resolveParSession(requestUri)
        val redirectUri = session.redirectUri
            ?: throw invalidRequest("Authorization session has no redirect_uri")
        if (session.authorizedAtEpochSeconds != null) {
            throw invalidRequest("Authorization session has already been completed")
        }
        val effectiveUrl = effectiveIssuerUrl(session.proofProfileSlug)
        sessionStore.updateSession(session.id) { current ->
            if (current.authorizedAtEpochSeconds != null) {
                throw invalidRequest("Authorization session has already been completed")
            }
            current.copy(expiresAtEpochSeconds = clock.now().epochSeconds)
        } ?: throw invalidRequest("Authorization session expired")
        return buildRedirectUrl(
            redirectUri = redirectUri,
            params = buildMap {
                put("error", "access_denied")
                put("error_description", errorDescription)
                put("iss", effectiveUrl)
                session.clientState?.let { put("state", it) }
            },
        )
    }

    /**
     * Creates a persisted pre-authorized credential offer with an optional `tx_code`.
     *
     * @param request Offer parameters including credential configuration, optional `applicationData`, and optional `txCodeSpec`.
     * @return [PreAuthorizedOfferResult] containing the offer URI, raw JSON, and generated `tx_code` (if any).
     * @throws OpenId4VciException if the configuration, profile slug, proof policy, or URI scheme is invalid.
     */
    suspend fun createPreAuthorizedOffer(request: PreAuthorizedOfferRequest): PreAuthorizedOfferResult {
        val config = configById[request.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${request.configurationId}'")
        if (request.expiresIn <= Duration.ZERO) {
            throw invalidRequest("Offer expiresIn must be positive")
        }
        val slugPolicy = request.profileSlug?.let { resolveProfileSlugOrThrow(it) }
        if (slugPolicy != null && request.proofPolicy != null && slugPolicy != request.proofPolicy) {
            throw invalidRequest("Conflicting profileSlug and proofPolicy values in offer request")
        }
        val resolvedPolicy = slugPolicy ?: request.proofPolicy ?: config.defaultProofPolicy
        if (resolvedPolicy.keyless && !config.supportsKeyless) {
            throw invalidRequest("Keyless mode is not supported for '${config.configurationId}'")
        }
        val scheme = validateOfferScheme(request.urlScheme)
        val txSpec = request.txCodeSpec
        val txCode = txSpec?.let { generateTxCode(it.numeric, it.length, random) }
        val txCodeHash = txCode?.let {
            val txBytes = it.encodeToByteArray()
            try {
                Crypto.digest(Algorithm.SHA256, ByteString(txBytes)).toBase64Url()
            } finally {
                txBytes.secureZero()
            }
        }
        val now = clock.now()
        val expiresAt = now + request.expiresIn
        val session = sessionStore.createSession { id ->
            IssuanceSession(
                id = id,
                flowType = IssuanceSession.FLOW_PRE_AUTHORIZED,
                configurationId = config.configurationId,
                scope = config.scope,
                authorizedAtEpochSeconds = now.epochSeconds,
                txCodeNumeric = txSpec?.numeric,
                txCodeLength = txSpec?.length,
                txCodeDescription = txSpec?.description,
                txCodeHashBase64Url = txCodeHash,
                applicationData = request.applicationData,
                proofProfileSlug = request.profileSlug,
                proofPolicy = resolvedPolicy,
                expiresAtEpochSeconds = expiresAt.epochSeconds,
            )
        }
        val preAuthCode = tokenCipher.encrypt(
            OpaqueTokenPurpose.PRE_AUTHORIZED_CODE,
            session.id,
            request.expiresIn,
        )
        val effectiveUrl = effectiveIssuerUrl(request.profileSlug)
        val offerObj = buildJsonObject {
            put("credential_issuer", effectiveUrl)
            putJsonArray("credential_configuration_ids") {
                add(config.configurationId)
            }
            putJsonObject("grants") {
                putJsonObject(PRE_AUTHORIZED_GRANT_TYPE) {
                    put("pre-authorized_code", preAuthCode)
                    if (txSpec != null) {
                        putJsonObject("tx_code") {
                            put("input_mode", if (txSpec.numeric) "numeric" else "text")
                            put("length", txSpec.length)
                            put("description", txSpec.description)
                        }
                    }
                }
            }
        }
        val offerJson = offerObj.toString()
        val offerUri = "$scheme://?credential_offer=${encodeUrlComponent(offerJson)}"
        return PreAuthorizedOfferResult(
            sessionId = session.id,
            configurationId = config.configurationId,
            offerUri = offerUri,
            offerJson = offerJson,
            txCode = txCode,
            txCodeDescription = txSpec?.description,
            expiresAtEpochSeconds = expiresAt.epochSeconds,
        )
    }

    /**
     * Handles `POST /token` (or `POST /p/{profileSlug}/token`) for `authorization_code`,
     * `pre-authorized_code`, and `refresh_token` grants.
     *
     * Wallet attestation and PoP are verified before consuming single-use codes or incrementing
     * `tx_code` failure counters so unauthenticated callers cannot probe or lock out sessions.
     *
     * @param request Decoded HTTP request containing form parameters and authentication headers.
     * @param profileSlug Optional proof profile slug from the request route.
     * @return [IssuerHttpResponse] with HTTP 200 (or challenge retry response).
     * @throws OpenId4VciException if authentication, PKCE, `tx_code`, DPoP, or grant checks fail.
     */
    suspend fun handleToken(
        request: IssuerHttpRequest,
        profileSlug: String? = null,
    ): IssuerHttpResponse {
        if (profileSlug != null) {
            resolveProfileSlugOrThrow(profileSlug)
        }
        val effectiveUrl = effectiveIssuerUrl(profileSlug)
        val params = request.formParameters
        val grantType = params["grant_type"]
            ?: throw invalidRequest("Missing parameter 'grant_type'")
        val now = clock.now()

        val (sessionId, pkceVerifier, txCodeParam) = when (grantType) {
            "authorization_code" -> {
                val code = params["code"] ?: throw invalidRequest("Missing parameter 'code'")
                val verifier = params["code_verifier"]
                    ?: throw OpenId4VciException(400, "invalid_grant", "Missing parameter 'code_verifier'")
                val id = try {
                    tokenCipher.decrypt(OpaqueTokenPurpose.AUTHORIZATION_CODE, code)
                } catch (e: IllegalArgumentException) {
                    throw OpenId4VciException(400, "invalid_grant", e.message ?: "Invalid code")
                }
                Triple(id, verifier, null)
            }
            PRE_AUTHORIZED_GRANT_TYPE -> {
                val code = params["pre-authorized_code"]
                    ?: throw invalidRequest("Missing parameter 'pre-authorized_code'")
                val id = try {
                    tokenCipher.decrypt(OpaqueTokenPurpose.PRE_AUTHORIZED_CODE, code)
                } catch (e: IllegalArgumentException) {
                    throw OpenId4VciException(400, "invalid_grant", e.message ?: "Invalid pre-authorized_code")
                }
                Triple(id, null, params["tx_code"])
            }
            "refresh_token" -> {
                val refreshToken = params["refresh_token"]
                    ?: throw invalidRequest("Missing parameter 'refresh_token'")
                val id = try {
                    tokenCipher.decrypt(OpaqueTokenPurpose.REFRESH_TOKEN, refreshToken)
                } catch (e: IllegalArgumentException) {
                    throw OpenId4VciException(400, "invalid_grant", e.message ?: "Invalid refresh_token")
                }
                Triple(id, null, null)
            }
            else -> throw invalidRequest("Unsupported grant_type '$grantType'")
        }

        val state = sessionStore.getSession(sessionId)
            ?: throw OpenId4VciException(400, "invalid_grant", "Unknown or expired session")
        if (state.revoked) {
            throw OpenId4VciException(400, "invalid_grant", "Issuance session has been revoked")
        }
        if (state.proofProfileSlug != profileSlug) {
            throw OpenId4VciException(400, "invalid_grant", "Token endpoint does not match session proof profile")
        }

        val isInitialPreAuth = grantType == PRE_AUTHORIZED_GRANT_TYPE && state.clientId == null
        val explicitClientId = params["client_id"]?.trim()?.takeIf { it.isNotEmpty() }
        val clientId = if (isInitialPreAuth) {
            explicitClientId
                ?: extractClientIdFromAttestationHeader(request)
                ?: throw invalidRequest("Missing parameter 'client_id'")
        } else {
            val boundClientId = state.clientId
                ?: throw OpenId4VciException(400, "invalid_grant", "Session missing client_id")
            if (explicitClientId != null && explicitClientId != boundClientId) {
                throw OpenId4VciException(400, "invalid_grant", "Parameter 'client_id' does not match session client")
            }
            boundClientId
        }

        val (wallet, attestationKey) = validateWalletAttestation(request, clientId)
        if (!isInitialPreAuth) {
            if (state.walletId != wallet.id) {
                throw OpenId4VciException(
                    400,
                    "invalid_client_attestation",
                    "Wallet attestation does not match session wallet",
                )
            }
            val expectedAttJwk = state.clientAttestationJwk
                ?: throw invalidRequest("Session missing client attestation key")
            if (attestationKey.toJwk().toString() != expectedAttJwk) {
                throw invalidRequest("Inconsistent client attestation key")
            }
        }
        try {
            validateWalletAttestationPoP(request, clientId, attestationKey, expectedAud = effectiveUrl)
        } catch (_: ChallengeInvalidException) {
            return respondNewAttestationChallenge()
        }

        val existingDpopKey = state.dpopJwk?.let {
            PublicKey.fromJwk(Json.parseToJsonElementBounded(it).jsonObject)
        }
        if (grantType == "refresh_token" && existingDpopKey == null) {
            throw OpenId4VciException(400, "invalid_grant", "Refresh session missing bound DPoP key")
        }
        val dpopKey = if (existingDpopKey != null) {
            try {
                validateDPoP(
                    request = request,
                    publicKey = existingDpopKey,
                    clientId = clientId,
                    expectedHtu = "$effectiveUrl/token",
                    accessToken = null,
                    isResourceServer = false,
                    initial = false,
                )
            } catch (_: ChallengeInvalidException) {
                return respondNewDPoPNonce(isResourceServer = false)
            }
            existingDpopKey
        } else {
            val initialKey = extractInitialDPoPKey(request)
                ?: throw invalidRequest("DPoP header is required")
            validateDPoP(
                request = request,
                publicKey = initialKey,
                clientId = clientId,
                expectedHtu = "$effectiveUrl/token",
                accessToken = null,
                isResourceServer = false,
                initial = true,
            )
            initialKey
        }

        val attestationJwkStr = attestationKey.toJwk().toString()
        val dpopJwkStr = dpopKey.toJwk().toString()
        val redirectUriParam = params["redirect_uri"]
        val pkceActualDigest: ByteArray? = if (grantType == "authorization_code") {
            val verifierBytes = pkceVerifier!!.encodeToByteArray()
            try {
                Crypto.digest(Algorithm.SHA256, ByteString(verifierBytes)).toByteArray()
            } finally {
                verifierBytes.secureZero()
            }
        } else {
            null
        }
        val txCodeActualHash: ByteArray? = if (grantType == PRE_AUTHORIZED_GRANT_TYPE && txCodeParam != null) {
            val txBytes = txCodeParam.encodeToByteArray()
            try {
                Crypto.digest(Algorithm.SHA256, ByteString(txBytes)).toByteArray()
            } finally {
                txBytes.secureZero()
            }
        } else {
            null
        }

        val refreshExpiration = now + refreshTokenTtl
        var tokenError: OpenId4VciException? = null
        val updated = try {
            sessionStore.updateSession(sessionId) { cur ->
                if (cur.revoked) {
                    tokenError = OpenId4VciException(400, "invalid_grant", "Issuance session has been revoked")
                    return@updateSession cur
                }
                when (grantType) {
                    "authorization_code" -> {
                        if (cur.flowType != IssuanceSession.FLOW_AUTH_CODE || cur.authorizedAtEpochSeconds == null) {
                            tokenError = OpenId4VciException(400, "invalid_grant", "Session not authorized")
                            return@updateSession cur
                        }
                        if (cur.authorizationCodeUsed) {
                            tokenError = OpenId4VciException(400, "invalid_grant", "Authorization code already used")
                            return@updateSession cur
                        }
                        if (cur.redirectUri == null || redirectUriParam != cur.redirectUri) {
                            tokenError = OpenId4VciException(400, "invalid_grant", "Missing or mismatched 'redirect_uri'")
                            return@updateSession cur
                        }
                        val expectedChallenge = cur.codeChallengeBase64Url
                        if (expectedChallenge == null) {
                            tokenError = OpenId4VciException(400, "invalid_grant", "Missing code_challenge")
                            return@updateSession cur
                        }
                        val expectedBytes = try {
                            expectedChallenge.fromBase64Url().toByteArray()
                        } catch (_: IllegalArgumentException) {
                            null
                        }
                        if (expectedBytes == null || !MessageDigest.isEqual(pkceActualDigest, expectedBytes)) {
                            tokenError = OpenId4VciException(400, "invalid_grant", "Invalid code_verifier")
                            return@updateSession cur
                        }
                        cur.copy(
                            authorizationCodeUsed = true,
                            dpopJwk = cur.dpopJwk ?: dpopJwkStr,
                            codeChallengeBase64Url = null,
                            redirectUri = null,
                            clientState = null,
                            expiresAtEpochSeconds = refreshExpiration.epochSeconds,
                        )
                    }
                    PRE_AUTHORIZED_GRANT_TYPE -> {
                        if (cur.flowType != IssuanceSession.FLOW_PRE_AUTHORIZED) {
                            tokenError = OpenId4VciException(400, "invalid_grant", "Invalid flow for pre-authorized_code")
                            return@updateSession cur
                        }
                        if (cur.preAuthorizedCodeUsed) {
                            tokenError = OpenId4VciException(400, "invalid_grant", "Pre-authorized code already used")
                            return@updateSession cur
                        }
                        val expectedHash = cur.txCodeHashBase64Url
                        if (expectedHash != null) {
                            if (cur.txCodeFailedAttempts >= IssuanceSession.MAX_TX_CODE_ATTEMPTS) {
                                tokenError = OpenId4VciException(
                                    400,
                                    "invalid_grant",
                                    "Pre-authorized code locked after too many failed tx_code attempts",
                                )
                                return@updateSession cur
                            }
                            if (txCodeActualHash == null) {
                                tokenError = invalidRequest("Missing parameter 'tx_code'")
                                return@updateSession cur
                            }
                            val expectedBytes = try {
                                expectedHash.fromBase64Url().toByteArray()
                            } catch (_: IllegalArgumentException) {
                                null
                            }
                            if (expectedBytes == null || !MessageDigest.isEqual(txCodeActualHash, expectedBytes)) {
                                tokenError = OpenId4VciException(
                                    400,
                                    "invalid_grant",
                                    "Incorrect 'tx_code' parameter value",
                                )
                                return@updateSession cur.copy(txCodeFailedAttempts = cur.txCodeFailedAttempts + 1)
                            }
                        } else if (txCodeParam != null) {
                            tokenError = invalidRequest("'tx_code' parameter must not be supplied")
                            return@updateSession cur
                        }
                        cur.copy(
                            preAuthorizedCodeUsed = true,
                            clientId = clientId,
                            walletId = wallet.id,
                            walletDisplayName = wallet.displayName,
                            clientAttestationJwk = attestationJwkStr,
                            dpopJwk = dpopJwkStr,
                            expiresAtEpochSeconds = refreshExpiration.epochSeconds,
                        )
                    }
                    else -> cur.copy(expiresAtEpochSeconds = refreshExpiration.epochSeconds)
                }
            }
        } finally {
            pkceActualDigest?.secureZero()
            txCodeActualHash?.secureZero()
        }
        tokenError?.let { throw it }
        if (updated == null) {
            throw OpenId4VciException(400, "invalid_grant", "Session expired")
        }

        val accessToken = tokenCipher.encrypt(OpaqueTokenPurpose.ACCESS_TOKEN, updated.id, accessTokenTtl)
        val refreshToken = tokenCipher.encrypt(OpaqueTokenPurpose.REFRESH_TOKEN, updated.id, refreshTokenTtl)
        val nextDpopNonce = nonceStore.issueAsDPoPNonce()
        val nextChallenge = nonceStore.issueAttestationChallenge()
        return IssuerHttpResponse.json(
            statusCode = 200,
            body = buildJsonObject {
                put("access_token", accessToken)
                put("refresh_token", refreshToken)
                put("expires_in", accessTokenTtl.inWholeSeconds.toInt())
                put("token_type", "DPoP")
            }.toString(),
            headers = mapOf(
                "DPoP-Nonce" to nextDpopNonce,
                "OAuth-Client-Attestation-Challenge" to nextChallenge,
            ),
        )
    }

    /**
     * Handles `POST /credential` (or `POST /p/{profileSlug}/credential`), enforcing DPoP binding,
     * active wallet status, session revocation, proof policy, proof cryptography, and `c_nonce`
     * single-use consumption before invoking [credentialMinter].
     *
     * @param request Decoded HTTP request containing JSON body, headers, and client IP.
     * @param profileSlug Optional proof profile slug from the request route.
     * @return [IssuerHttpResponse] with HTTP 200 (or HTTP 401 `use_dpop_nonce`).
     * @throws OpenId4VciException if token, wallet, DPoP, proof, or revocation checks fail.
     */
    suspend fun handleCredential(
        request: IssuerHttpRequest,
        profileSlug: String? = null,
    ): IssuerHttpResponse {
        if (profileSlug != null) {
            resolveProfileSlugOrThrow(profileSlug)
        }
        val effectiveUrl = effectiveIssuerUrl(profileSlug)
        val accessToken = extractDPoPAccessToken(request)
        val sessionId = try {
            tokenCipher.decrypt(OpaqueTokenPurpose.ACCESS_TOKEN, accessToken)
        } catch (e: IllegalArgumentException) {
            throw OpenId4VciException(401, "invalid_token", e.message ?: "Invalid access token")
        }
        val state = sessionStore.getSession(sessionId)
            ?: throw OpenId4VciException(401, "invalid_token", "Session not found or expired")
        if (state.revoked) {
            throw OpenId4VciException(401, "invalid_token", "Issuance session has been revoked")
        }
        if (state.proofProfileSlug != profileSlug) {
            throw OpenId4VciException(401, "invalid_token", "Credential endpoint does not match session proof profile")
        }
        val dpopKey = state.dpopJwk?.let {
            PublicKey.fromJwk(Json.parseToJsonElementBounded(it).jsonObject)
        } ?: throw OpenId4VciException(401, "invalid_token", "Session missing DPoP key")
        val clientId = state.clientId
            ?: throw OpenId4VciException(401, "invalid_token", "Session missing client_id")
        val sessionWalletId = state.walletId
            ?: throw OpenId4VciException(401, "invalid_token", "Session missing wallet binding")
        if (!walletTrustVerifier.isWalletActive(sessionWalletId)) {
            throw OpenId4VciException(401, "invalid_token", "Wallet is no longer registered")
        }

        try {
            validateDPoP(
                request = request,
                publicKey = dpopKey,
                clientId = clientId,
                expectedHtu = "$effectiveUrl/credential",
                accessToken = accessToken,
                isResourceServer = true,
                initial = false,
            )
        } catch (_: ChallengeInvalidException) {
            return respondNewDPoPNonce(isResourceServer = true)
        }

        val json = try {
            Json.parseToJsonElementBounded(request.body) as? JsonObject
                ?: throw invalidRequest("Credential request body must be a JSON object")
        } catch (e: CancellationException) {
            throw e
        } catch (e: OpenId4VciException) {
            throw e
        } catch (e: Exception) {
            throw invalidRequest("Malformed JSON in credential request: ${e.message}")
        }

        val requestedConfigId = extractOptionalNonBlankString(json, "credential_configuration_id")
        val requestedCredIdentifier = extractOptionalNonBlankString(json, "credential_identifier")
        if (requestedConfigId != null && requestedCredIdentifier != null) {
            throw invalidRequest("Specify only one of 'credential_configuration_id' or 'credential_identifier'")
        }
        val configId = requestedConfigId ?: requestedCredIdentifier ?: state.configurationId
        if (configId != state.configurationId) {
            throw OpenId4VciException(
                400,
                "invalid_credential_request",
                "Requested credential '$configId' does not match authorized configuration '${state.configurationId}'",
            )
        }
        val config = configById[configId]
            ?: throw OpenId4VciException(
                400,
                "unsupported_credential_type",
                "Unsupported credential configuration '$configId'",
            )
        val effectivePolicy = resolveSessionPolicy(config, state)
        val now = clock.now()
        val authKeys: List<PublicKey?> = if (effectivePolicy.keyless) {
            if (json.containsKey("proofs") || json.containsKey("proof")) {
                throw invalidRequest("Keyless credential '$configId' must not include proofs")
            }
            listOf(null)
        } else {
            val keys = extractAndVerifyProofKeys(
                json = json,
                config = config,
                policy = effectivePolicy,
                expectedAud = effectiveUrl,
                sessionWalletId = sessionWalletId,
                now = now,
            )
            if (keys.size > batchSize) {
                throw invalidRequest("Batch size ${keys.size} exceeds maximum of $batchSize")
            }
            keys
        }

        var startOffset = 0L
        var sessionRevoked = false
        val updatedSession = sessionStore.updateSession(sessionId) { cur ->
            if (cur.revoked) {
                sessionRevoked = true
                return@updateSession cur
            }
            startOffset = cur.issuedCredentialCount
            cur.copy(issuedCredentialCount = cur.issuedCredentialCount + authKeys.size.toLong())
        } ?: throw OpenId4VciException(401, "invalid_token", "Session not found or expired")
        if (sessionRevoked) {
            throw OpenId4VciException(401, "invalid_token", "Issuance session has been revoked")
        }

        val mintResult = credentialMinter.mintCredentials(
            CredentialMintRequest(
                session = updatedSession,
                configuration = config,
                proofPolicy = effectivePolicy,
                authenticationKeys = authKeys,
                startCredentialIndex = startOffset,
                isRefresh = startOffset > 0L,
                clientIp = request.clientIp,
                now = now,
            )
        )
        check(mintResult.credentials.size == authKeys.size) {
            "Credential minter returned ${mintResult.credentials.size} credentials for ${authKeys.size} keys"
        }
        if (sessionStore.getSession(sessionId)?.revoked == true) {
            throw OpenId4VciException(401, "invalid_token", "Issuance session has been revoked")
        }

        val nextDpopNonce = nonceStore.issueRsDPoPNonce()
        val body = buildJsonObject {
            putJsonArray("credentials") {
                for (credential in mintResult.credentials) {
                    addJsonObject {
                        put("credential", credential)
                    }
                }
            }
            if (mintResult.displayOverride.isNotEmpty()) {
                putJsonArray("display") {
                    for (entry in mintResult.displayOverride) {
                        addJsonObject {
                            put("name", entry.name)
                            put("locale", entry.locale)
                            entry.logoUri?.let { uri ->
                                putJsonObject("logo") {
                                    put("uri", uri)
                                }
                            }
                        }
                    }
                }
            }
        }.toString()
        return IssuerHttpResponse.json(
            statusCode = 200,
            body = body,
            headers = mapOf("DPoP-Nonce" to nextDpopNonce),
        )
    }

    private suspend fun extractAndVerifyProofKeys(
        json: JsonObject,
        config: OpenId4VciCredentialConfiguration,
        policy: ProofPolicy,
        expectedAud: String,
        sessionWalletId: String,
        now: Instant,
    ): List<PublicKey> {
        val proofsObj = json["proofs"] as? JsonObject
            ?: throw OpenId4VciException(400, "invalid_proof", "Missing 'proofs' object")
        val proofType = when {
            proofsObj.containsKey("attestation") -> "attestation"
            proofsObj.containsKey("android_keystore_attestation") -> "android_keystore_attestation"
            proofsObj.containsKey("jwt") -> "jwt"
            else -> throw OpenId4VciException(400, "invalid_proof", "Unsupported proof type")
        }
        if (proofsObj.size != 1) {
            throw invalidRequest("Only a single proof type may be provided per credential request")
        }
        val proofs = proofsObj[proofType] as? JsonArray
            ?: throw OpenId4VciException(400, "invalid_proof", "'proofs.$proofType' must be an array")
        if (proofs.isEmpty()) {
            throw OpenId4VciException(400, "invalid_proof", "'proofs.$proofType' is empty")
        }
        if (proofs.size > batchSize) {
            throw invalidRequest("Batch size ${proofs.size} exceeds maximum of $batchSize")
        }
        return when (proofType) {
            "attestation" -> verifyKeyAttestationProofs(proofs, config, policy, sessionWalletId, now)
            "android_keystore_attestation" -> verifyAndroidKeystoreProofs(proofs, config, policy, now)
            "jwt" -> verifyJwtProofs(proofs, config, policy, expectedAud, now)
            else -> throw OpenId4VciException(400, "invalid_proof", "Unsupported proof type")
        }
    }

    private suspend fun verifyKeyAttestationProofs(
        proofs: JsonArray,
        config: OpenId4VciCredentialConfiguration,
        policy: ProofPolicy,
        sessionWalletId: String,
        now: Instant,
    ): List<PublicKey> {
        if (!policy.acceptAttestation) {
            throw OpenId4VciException(
                400,
                "invalid_proof",
                "attestation proof is not accepted for '${config.configurationId}'",
            )
        }
        val keys = mutableListOf<PublicKey>()
        var expectedNonce: String? = null
        for (entry in proofs) {
            val jwtStr = (entry as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw OpenId4VciException(400, "invalid_proof", "Invalid attestation proof")
            val head = parseJwtHeader(jwtStr, "Key attestation", "invalid_proof")
            val proofAlg = (head["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw OpenId4VciException(400, "invalid_proof", "Key attestation missing 'alg'")
            if (proofAlg !in policy.proofSigningAlgorithms) {
                throw OpenId4VciException(
                    400,
                    "invalid_proof",
                    "Key attestation algorithm '$proofAlg' is not allowed by proof policy",
                )
            }
            val body = try {
                validateJwt(
                    jwt = jwtStr,
                    jwtName = "Key attestation",
                    publicKey = null,
                    maxValidity = MAX_PROOF_VALIDITY,
                    checks = mapOf(WebTokenCheck.TYP to "key-attestation+jwt"),
                    certificateChainValidator = { chain, atTime ->
                        val ok = walletTrustVerifier.verifyKeyAttestation(chain, sessionWalletId, atTime)
                        if (!ok) {
                            throw InvalidRequestException(
                                "Key attestation certificate does not match session wallet"
                            )
                        }
                        true
                    },
                    atTime = now,
                )
            } catch (e: InvalidRequestException) {
                throw OpenId4VciException(400, "invalid_proof", e.message ?: "Invalid key attestation")
            } catch (e: IllegalArgumentException) {
                throw OpenId4VciException(400, "invalid_proof", e.message ?: "Invalid key attestation")
            }
            if (policy.keyAttestationKeyStorage.isNotEmpty()) {
                val claimed = (body["key_storage"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                    ?.toSet()
                    .orEmpty()
                if (claimed.intersect(policy.keyAttestationKeyStorage.toSet()).isEmpty()) {
                    throw OpenId4VciException(
                        400,
                        "invalid_proof",
                        "Key attestation 'key_storage' does not meet policy requirements",
                    )
                }
            }
            if (policy.keyAttestationUserAuthentication.isNotEmpty()) {
                val claimed = (body["user_authentication"] as? JsonArray)
                    ?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                    ?.toSet()
                    .orEmpty()
                if (claimed.intersect(policy.keyAttestationUserAuthentication.toSet()).isEmpty()) {
                    throw OpenId4VciException(
                        400,
                        "invalid_proof",
                        "Key attestation 'user_authentication' does not meet policy requirements",
                    )
                }
            }
            val nonce = (body["nonce"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw OpenId4VciException(400, "invalid_proof", "Key attestation missing 'nonce'")
            if (expectedNonce == null) {
                expectedNonce = nonce
                try {
                    nonceStore.consumeCredentialNonce(nonce)
                } catch (_: ChallengeInvalidException) {
                    throw OpenId4VciException(400, "invalid_nonce", "Invalid or expired c_nonce")
                }
            } else if (nonce != expectedNonce) {
                throw OpenId4VciException(400, "invalid_proof", "Inconsistent c_nonce across batch")
            }
            val attestedKeys = body["attested_keys"] as? JsonArray
                ?: throw OpenId4VciException(400, "invalid_proof", "Missing 'attested_keys'")
            if (attestedKeys.isEmpty()) {
                throw OpenId4VciException(400, "invalid_proof", "'attested_keys' is empty")
            }
            if (keys.size + attestedKeys.size > batchSize) {
                throw invalidRequest("Batch size ${keys.size + attestedKeys.size} exceeds maximum of $batchSize")
            }
            for (k in attestedKeys) {
                val kObj = k as? JsonObject
                    ?: throw OpenId4VciException(400, "invalid_proof", "Each entry in 'attested_keys' must be a JWK object")
                val pubKey = parsePublicJwkOrThrow(kObj, "attested_keys JWK", "invalid_proof")
                if (!policy.isPublicKeyAllowed(pubKey)) {
                    throw OpenId4VciException(400, "invalid_proof", "Attested key algorithm is not allowed by proof policy")
                }
                keys.add(pubKey)
            }
        }
        return keys
    }

    private suspend fun verifyAndroidKeystoreProofs(
        proofs: JsonArray,
        config: OpenId4VciCredentialConfiguration,
        policy: ProofPolicy,
        now: Instant,
    ): List<PublicKey> {
        if (!policy.acceptAndroidKeystoreAttestation) {
            throw OpenId4VciException(
                400,
                "invalid_proof",
                "android_keystore_attestation is not accepted for '${config.configurationId}'",
            )
        }
        var expectedNonce: ByteString? = null
        return proofs.map { proof ->
            val chain = try {
                val arr = proof as? JsonArray
                    ?: throw OpenId4VciException(400, "invalid_proof", "Each android_keystore_attestation proof must be an x5c array")
                if (arr.isEmpty() || arr.any { it !is JsonPrimitive || !it.isString }) {
                    throw OpenId4VciException(400, "invalid_proof", "android_keystore_attestation x5c array must contain non-empty base64 strings")
                }
                X509CertChain.fromX5c(arr)
            } catch (e: CancellationException) {
                throw e
            } catch (e: OpenId4VciException) {
                throw e
            } catch (e: Exception) {
                throw OpenId4VciException(400, "invalid_proof", "Malformed Android Key Attestation chain: ${e.message}")
            }
            val (nonce, pubKey) = try {
                val n = validateAndroidKeyAttestation(
                    chain = chain,
                    challenge = null,
                    requireGmsAttestation = policy.androidRequireGmsAttestation,
                    requireVerifiedBootGreen = policy.androidRequireVerifiedBootGreen,
                    requireKeyMintSecurityLevel = policy.androidKeyMintSecurityLevel,
                    requireAppSignatureCertificateDigests = emptySet(),
                    requireAppPackages = emptySet(),
                    validateAt = now,
                )
                n to chain.certificates.first().publicKey
            } catch (e: CancellationException) {
                throw e
            } catch (e: OpenId4VciException) {
                throw e
            } catch (e: Exception) {
                throw OpenId4VciException(400, "invalid_proof", e.message ?: "Invalid Android Key Attestation")
            }
            if (!policy.isPublicKeyAllowed(pubKey)) {
                throw OpenId4VciException(
                    400,
                    "invalid_proof",
                    "Attested Android Keystore key algorithm is not allowed by proof policy",
                )
            }
            if (expectedNonce == null) {
                expectedNonce = nonce
                try {
                    nonceStore.consumeCredentialNonce(nonce.toByteArray().decodeToString())
                } catch (_: ChallengeInvalidException) {
                    throw OpenId4VciException(400, "invalid_nonce", "Invalid or expired c_nonce")
                }
            } else if (nonce != expectedNonce) {
                throw OpenId4VciException(400, "invalid_proof", "Inconsistent c_nonce across batch")
            }
            pubKey
        }
    }

    private suspend fun verifyJwtProofs(
        proofs: JsonArray,
        config: OpenId4VciCredentialConfiguration,
        policy: ProofPolicy,
        expectedAud: String,
        now: Instant,
    ): List<PublicKey> {
        if (!policy.acceptJwt) {
            throw OpenId4VciException(
                400,
                "invalid_proof",
                "jwt proof is not accepted for '${config.configurationId}'",
            )
        }
        var expectedNonce: String? = null
        return proofs.map { proof ->
            val jwt = (proof as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw OpenId4VciException(400, "invalid_proof", "Invalid jwt proof")
            val head = parseAndValidatePinnedJwtHeader(
                jwt = jwt,
                jwtName = "jwt proof",
                rejectKid = true,
                errorCode = "invalid_proof",
            )
            val proofAlg = (head["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw OpenId4VciException(400, "invalid_proof", "Proof JWT missing 'alg'")
            if (proofAlg !in policy.proofSigningAlgorithms) {
                throw OpenId4VciException(
                    400,
                    "invalid_proof",
                    "Proof JWT algorithm '$proofAlg' is not allowed by proof policy",
                )
            }
            val jwk = head["jwk"] as? JsonObject
                ?: throw OpenId4VciException(400, "invalid_proof", "Missing 'jwk' in proof header")
            val pubKey = parsePublicJwkOrThrow(jwk, "proof JWK", "invalid_proof")
            if (!policy.isPublicKeyAllowed(pubKey)) {
                throw OpenId4VciException(400, "invalid_proof", "Proof key algorithm is not allowed by proof policy")
            }
            val body = try {
                validateJwt(
                    jwt = jwt,
                    jwtName = "Proof of Possession",
                    publicKey = pubKey,
                    maxValidity = MAX_PROOF_VALIDITY,
                    checks = mapOf(
                        WebTokenCheck.TYP to "openid4vci-proof+jwt",
                        WebTokenCheck.AUD to expectedAud,
                    ),
                    atTime = now,
                )
            } catch (e: InvalidRequestException) {
                throw OpenId4VciException(400, "invalid_proof", e.message ?: "Invalid proof JWT")
            } catch (e: IllegalArgumentException) {
                throw OpenId4VciException(400, "invalid_proof", e.message ?: "Invalid proof JWT")
            }
            val nonce = (body["nonce"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw OpenId4VciException(400, "invalid_proof", "Proof JWT missing 'nonce'")
            if (expectedNonce == null) {
                expectedNonce = nonce
                try {
                    nonceStore.consumeCredentialNonce(nonce)
                } catch (_: ChallengeInvalidException) {
                    throw OpenId4VciException(400, "invalid_nonce", "Invalid or expired c_nonce")
                }
            } else if (nonce != expectedNonce) {
                throw OpenId4VciException(400, "invalid_proof", "Inconsistent c_nonce across batch")
            }
            pubKey
        }
    }

    private suspend fun validateWalletAttestation(
        request: IssuerHttpRequest,
        clientId: String,
    ): Pair<VerifiedWallet, PublicKey> {
        val jwt = requireSingleHeader(request, "OAuth-Client-Attestation", 400, "invalid_client_attestation")
            ?: throw OpenId4VciException(400, "invalid_client_attestation", "Missing OAuth-Client-Attestation header")
        val attHeader = parseJwtHeader(jwt, "Client Attestation", "invalid_client_attestation")
        val attAlg = (attHeader["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw OpenId4VciException(400, "invalid_client_attestation", "Client Attestation missing 'alg'")
        if (attAlg !in clientAttestationSigningAlgorithms) {
            throw OpenId4VciException(
                400,
                "invalid_client_attestation",
                "Client Attestation algorithm '$attAlg' is not allowed",
            )
        }
        var matchedWallet: VerifiedWallet? = null
        val now = clock.now()
        val body = try {
            validateJwt(
                jwt = jwt,
                jwtName = "Client Attestation",
                publicKey = null,
                maxValidity = Duration.INFINITE,
                checks = mapOf(
                    WebTokenCheck.TYP to "oauth-client-attestation+jwt",
                    WebTokenCheck.SUB to clientId,
                ),
                certificateChainValidator = { chain, atTime ->
                    val found = walletTrustVerifier.verifyWalletAttestation(chain, atTime)
                        ?: throw InvalidRequestException("Wallet attestation certificate is not trusted or invalid")
                    matchedWallet = found
                    true
                },
                atTime = now,
            )
        } catch (e: InvalidRequestException) {
            throw OpenId4VciException(400, "invalid_client_attestation", e.message ?: "Invalid client attestation")
        } catch (e: IllegalArgumentException) {
            val msg = if (e.cause is SignatureVerificationException) {
                "Invalid client attestation signature"
            } else {
                e.message
            }
            throw OpenId4VciException(400, "invalid_client_attestation", msg ?: "Invalid client attestation")
        }
        if (body["exp"] == null) {
            throw OpenId4VciException(400, "invalid_client_attestation", "Client Attestation missing required 'exp' claim")
        }
        val issuerClaim = (body["iss"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.takeIf { it.isNotBlank() }
        if (issuerClaim == null) {
            throw OpenId4VciException(400, "invalid_client_attestation", "Client Attestation missing required 'iss' claim")
        }
        val wallet = matchedWallet
            ?: throw OpenId4VciException(
                400,
                "invalid_client_attestation",
                "Client Attestation must include 'x5c' chained to a trusted wallet certificate",
            )
        val cnfJwk = (body["cnf"] as? JsonObject)?.get("jwk") as? JsonObject
            ?: throw OpenId4VciException(400, "invalid_client_attestation", "Client Attestation missing 'cnf.jwk'")
        return wallet to parsePublicJwkOrThrow(cnfJwk, "client attestation cnf.jwk", "invalid_client_attestation")
    }

    private suspend fun validateWalletAttestationPoP(
        request: IssuerHttpRequest,
        clientId: String,
        attestationKey: PublicKey,
        expectedAud: String,
    ) {
        val popJwt = requireSingleHeader(request, "OAuth-Client-Attestation-PoP", 400, "invalid_client_attestation")
            ?: throw invalidRequest("Missing OAuth-Client-Attestation-PoP header")
        val popHeader = parseAndValidatePinnedJwtHeader(
            jwt = popJwt,
            jwtName = "Client Attestation PoP",
            rejectKid = false,
            errorCode = "invalid_client_attestation",
        )
        val popAlg = (popHeader["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw OpenId4VciException(400, "invalid_client_attestation", "Client Attestation PoP missing 'alg'")
        if (popAlg !in clientAttestationPopSigningAlgorithms) {
            throw OpenId4VciException(
                400,
                "invalid_client_attestation",
                "Client Attestation PoP algorithm '$popAlg' is not allowed",
            )
        }
        val now = clock.now()
        val body = try {
            validateJwt(
                jwt = popJwt,
                jwtName = "Client Attestation PoP",
                publicKey = attestationKey,
                maxValidity = MAX_PROOF_VALIDITY,
                checks = mapOf(
                    WebTokenCheck.TYP to "oauth-client-attestation-pop+jwt",
                    WebTokenCheck.ISS to clientId,
                    WebTokenCheck.AUD to expectedAud,
                    WebTokenCheck.CHALLENGE to "challenge",
                ),
                atTime = now,
                nonceValidator = nonceStore::consumeAttestationChallenge,
            )
        } catch (e: ChallengeInvalidException) {
            throw e
        } catch (e: InvalidRequestException) {
            throw OpenId4VciException(400, "invalid_client_attestation", e.message ?: "Invalid client attestation PoP")
        } catch (e: IllegalArgumentException) {
            throw OpenId4VciException(400, "invalid_client_attestation", e.message ?: "Invalid client attestation PoP")
        }
        val jti = (body["jti"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw invalidRequest("Client Attestation PoP missing 'jti'")
        val exp = (body["exp"] as? JsonPrimitive)?.content?.toLongOrNull()?.let { Instant.fromEpochSeconds(it) }
            ?: (now + MAX_PROOF_VALIDITY)
        try {
            nonceStore.recordJti("client_att_pop:$clientId", jti, exp)
        } catch (e: IllegalArgumentException) {
            throw OpenId4VciException(
                400,
                "invalid_client_attestation",
                e.message ?: "Replayed client attestation PoP jti",
            )
        }
    }

    private suspend fun validateDPoP(
        request: IssuerHttpRequest,
        publicKey: PublicKey,
        clientId: String,
        expectedHtu: String,
        accessToken: String?,
        isResourceServer: Boolean,
        initial: Boolean,
    ) {
        val dpop = requireSingleHeader(request, "DPoP", 400, "invalid_request")
            ?: throw invalidRequest("DPoP header is required")
        val dpopHeader = parseAndValidatePinnedJwtHeader(
            jwt = dpop,
            jwtName = "DPoP JWT",
            rejectKid = false,
            errorCode = "invalid_request",
        )
        val dpopAlg = (dpopHeader["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw invalidRequest("DPoP JWT missing 'alg'")
        if (dpopAlg !in dpopSigningAlgorithms) {
            throw invalidRequest("DPoP JWT algorithm '$dpopAlg' is not allowed")
        }
        val jwkObj = dpopHeader["jwk"] as? JsonObject
            ?: throw invalidRequest("DPoP JWT header missing 'jwk'")
        val headerKey = parsePublicJwkOrThrow(jwkObj, "DPoP JWK", "invalid_request")
        if (headerKey.toJwkThumbprint(Algorithm.SHA256) != publicKey.toJwkThumbprint(Algorithm.SHA256)) {
            throw invalidRequest("DPoP JWT 'jwk' does not match bound key")
        }
        val now = clock.now()
        val nonceValidator: suspend (String) -> Unit = if (isResourceServer) {
            nonceStore::consumeRsDPoPNonce
        } else {
            nonceStore::consumeAsDPoPNonce
        }
        val checks = buildMap {
            put(WebTokenCheck.TYP, "dpop+jwt")
            put(WebTokenCheck.HTM, request.method)
            put(WebTokenCheck.HTU, expectedHtu)
            if (!initial) {
                put(WebTokenCheck.CHALLENGE, "nonce")
            }
            if (accessToken != null) {
                val ath = Crypto.digest(Algorithm.SHA256, ByteString(accessToken.encodeToByteArray())).toBase64Url()
                put(WebTokenCheck.ATH, ath)
            }
        }
        val body = try {
            validateJwt(
                jwt = dpop,
                jwtName = "DPoP JWT",
                publicKey = publicKey,
                maxValidity = MAX_PROOF_VALIDITY,
                checks = checks,
                atTime = now,
                nonceValidator = nonceValidator,
            )
        } catch (e: ChallengeInvalidException) {
            throw e
        } catch (e: InvalidRequestException) {
            throw invalidRequest(e.message ?: "Invalid DPoP JWT")
        } catch (e: IllegalArgumentException) {
            throw invalidRequest(e.message ?: "Invalid DPoP JWT")
        }
        if (accessToken == null && body.containsKey("ath")) {
            throw invalidRequest("DPoP JWT must not include 'ath' without an access token")
        }
        val jti = (body["jti"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw invalidRequest("DPoP JWT missing 'jti'")
        val exp = (body["exp"] as? JsonPrimitive)?.content?.toLongOrNull()?.let { Instant.fromEpochSeconds(it) }
            ?: (now + MAX_PROOF_VALIDITY)
        try {
            nonceStore.recordJti("dpop:$clientId", jti, exp)
        } catch (e: IllegalArgumentException) {
            throw invalidRequest(e.message ?: "Replayed DPoP jti")
        }
    }

    private fun effectiveIssuerUrl(profileSlug: String?): String =
        if (profileSlug == null) normalizedIssuerBaseUrl else "$normalizedIssuerBaseUrl/p/$profileSlug"

    private fun resolveProfileSlugOrThrow(slug: String): ProofPolicy {
        val resolver = proofPolicyResolver
            ?: throw OpenId4VciException(404, "not_found", "Proof profiles are not enabled")
        if (slug.isEmpty() ||
            slug == "." ||
            slug == ".." ||
            slug.any { it == '/' || it == '\\' || it == '?' || it == '#' || it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }
        ) {
            throw invalidRequest("Invalid proof profile slug")
        }
        return try {
            resolver.resolve(slug)
        } catch (e: IllegalArgumentException) {
            throw invalidRequest(e.message ?: "Invalid proof profile slug")
        }
    }

    private fun extractOptionalNonBlankString(obj: JsonObject, key: String): String? {
        if (!obj.containsKey(key)) return null
        val prim = obj[key] as? JsonPrimitive
            ?: throw invalidRequest("Parameter '$key' must be a non-empty string")
        if (!prim.isString || prim.content.isBlank()) {
            throw invalidRequest("Parameter '$key' must be a non-empty string")
        }
        return prim.content
    }

    private fun requireSingleHeader(
        request: IssuerHttpRequest,
        name: String,
        statusCode: Int,
        errorCode: String,
    ): String? {
        val values = request.allHeaders(name)
        if (values.size > 1) {
            throw OpenId4VciException(statusCode, errorCode, "Duplicate '$name' header")
        }
        return values.firstOrNull()
    }

    private fun resolveSessionPolicy(
        config: OpenId4VciCredentialConfiguration,
        session: IssuanceSession,
    ): ProofPolicy {
        val slugPolicy = session.proofProfileSlug?.let { resolveProfileSlugOrThrow(it) }
        val storedPolicy = session.proofPolicy
        if (slugPolicy != null && storedPolicy != null && slugPolicy != storedPolicy) {
            throw invalidRequest("Session proof policy does not match proof profile slug")
        }
        val effective = slugPolicy ?: storedPolicy ?: config.defaultProofPolicy
        if (effective.keyless && !config.supportsKeyless) {
            throw invalidRequest("Keyless proof profile is not supported for '${config.configurationId}'")
        }
        return effective
    }

    private suspend fun resolveParSession(requestUri: String): IssuanceSession {
        if (!requestUri.startsWith(OAUTH_REQUEST_URI_PREFIX)) {
            throw invalidRequest("Invalid 'request_uri' prefix")
        }
        val code = requestUri.removePrefix(OAUTH_REQUEST_URI_PREFIX)
        val sessionId = try {
            tokenCipher.decrypt(OpaqueTokenPurpose.PAR_CODE, code)
        } catch (e: IllegalArgumentException) {
            throw invalidRequest(e.message ?: "Invalid or expired request_uri")
        }
        return sessionStore.getSession(sessionId)
            ?: throw invalidRequest("Authorization session not found or expired")
    }

    private fun resolveScopeAndConfigurationId(
        params: Map<String, String>,
        effectiveUrl: String,
    ): Pair<String, String> {
        val authDetailsRaw = params["authorization_details"]
        val configId = if (authDetailsRaw != null) {
            val arr = try {
                Json.parseToJsonElementBounded(authDetailsRaw) as? JsonArray
                    ?: throw invalidRequest("'authorization_details' must be a JSON array")
            } catch (e: CancellationException) {
                throw e
            } catch (e: OpenId4VciException) {
                throw e
            } catch (_: Exception) {
                throw invalidRequest("Invalid 'authorization_details' JSON")
            }
            if (arr.size != 1) {
                throw invalidRequest("Only single-element 'authorization_details' is supported")
            }
            val item = arr[0] as? JsonObject
                ?: throw invalidRequest("'authorization_details' entry must be a JSON object")
            if ((item["type"] as? JsonPrimitive)?.takeIf { it.isString }?.content != "openid_credential") {
                throw invalidRequest("Only 'openid_credential' authorization_details type is supported")
            }
            val locationsElem = item["locations"]
            if (locationsElem != null) {
                val locArray = locationsElem as? JsonArray
                    ?: throw invalidRequest("'locations' in authorization_details must be a JSON array")
                if (locArray.isEmpty()) {
                    throw invalidRequest("'locations' in authorization_details must not be empty")
                }
                val locStrings = locArray.map { elem ->
                    (elem as? JsonPrimitive)?.takeIf { it.isString && it.content.isNotBlank() }?.content
                        ?: throw invalidRequest("'locations' entries in authorization_details must be non-empty strings")
                }
                if (effectiveUrl !in locStrings) {
                    throw invalidRequest("'locations' in authorization_details does not include '$effectiveUrl'")
                }
            }
            (item["credential_configuration_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw invalidRequest("Missing 'credential_configuration_id' in authorization_details")
        } else {
            val scopeParam = params["scope"]
                ?: throw invalidRequest("Either 'authorization_details' or 'scope' must be supplied")
            val match = configByScope[scopeParam]
                ?: throw invalidRequest("Unsupported scope '$scopeParam'")
            match.configurationId
        }
        val config = configById[configId]
            ?: throw invalidRequest("Unsupported credential_configuration_id '$configId'")
        return config.scope to config.configurationId
    }

    private fun parsePublicJwkOrThrow(
        jwk: JsonObject,
        label: String,
        errorCode: String,
    ): PublicKey {
        val forbidden = jwk.keys.firstOrNull { it in FORBIDDEN_PRIVATE_JWK_MEMBERS }
        if (forbidden != null) {
            throw OpenId4VciException(
                400,
                errorCode,
                "$label must not contain private key parameter '$forbidden'",
            )
        }
        return try {
            PublicKey.fromJwk(jwk)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw OpenId4VciException(400, errorCode, "Invalid $label: ${e.message}")
        }
    }

    private fun parseJwtHeader(
        jwt: String,
        jwtName: String,
        errorCode: String,
    ): JsonObject {
        val parts = jwt.split('.')
        if (parts.size != 3) {
            throw OpenId4VciException(400, errorCode, "Malformed $jwtName")
        }
        return try {
            Json.parseToJsonElementBounded(parts[0].fromBase64Url().toByteArray().decodeToString()).jsonObject
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            throw OpenId4VciException(400, errorCode, "Malformed $jwtName header")
        }
    }

    private fun parseAndValidatePinnedJwtHeader(
        jwt: String,
        jwtName: String,
        rejectKid: Boolean,
        errorCode: String,
    ): JsonObject {
        val header = parseJwtHeader(jwt, jwtName, errorCode)
        // Reject x5c alongside pinned keys so validateJwt() cannot switch verification to an
        // untrusted leaf certificate while binding sessions/credentials to caller-supplied keys.
        if (header.containsKey("x5c")) {
            throw OpenId4VciException(400, errorCode, "$jwtName must not include 'x5c'")
        }
        if (rejectKid && header.containsKey("kid")) {
            throw OpenId4VciException(400, errorCode, "$jwtName must not include 'kid' with 'jwk'")
        }
        return header
    }

    private fun extractClientIdFromAttestationHeader(request: IssuerHttpRequest): String? {
        val jwt = requireSingleHeader(request, "OAuth-Client-Attestation", 400, "invalid_client_attestation")
            ?: return null
        val parts = jwt.split('.')
        if (parts.size != 3) return null
        return try {
            val payload = Json.parseToJsonElementBounded(
                parts[1].fromBase64Url().toByteArray().decodeToString()
            ) as? JsonObject ?: return null
            (payload["sub"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.takeIf { it.isNotEmpty() }
        } catch (_: Exception) {
            null
        }
    }

    private fun extractInitialDPoPKey(request: IssuerHttpRequest): PublicKey? {
        val dpopJwt = requireSingleHeader(request, "DPoP", 400, "invalid_request") ?: return null
        val parts = dpopJwt.split('.')
        if (parts.size != 3) {
            throw invalidRequest("Malformed DPoP JWT")
        }
        val header = try {
            Json.parseToJsonElementBounded(parts[0].fromBase64Url().toByteArray().decodeToString()).jsonObject
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            throw invalidRequest("Malformed DPoP JWT header")
        }
        val jwk = header["jwk"] as? JsonObject
            ?: throw invalidRequest("DPoP JWT header missing 'jwk'")
        return parsePublicJwkOrThrow(jwk, "DPoP JWK", "invalid_request")
    }

    private fun extractDPoPAccessToken(request: IssuerHttpRequest): String {
        val auth = requireSingleHeader(request, "Authorization", 401, "invalid_token")
            ?: throw OpenId4VciException(401, "invalid_token", "Missing Authorization header")
        if (!auth.startsWith("DPoP ", ignoreCase = true)) {
            throw OpenId4VciException(401, "invalid_token", "DPoP Authorization header required")
        }
        return auth.substring(5).trim().takeIf { it.isNotEmpty() }
            ?: throw OpenId4VciException(401, "invalid_token", "Empty DPoP access token")
    }

    private suspend fun respondNewAttestationChallenge(): IssuerHttpResponse {
        val dpopNonce = nonceStore.issueAsDPoPNonce()
        val challenge = nonceStore.issueAttestationChallenge()
        return IssuerHttpResponse.json(
            statusCode = 400,
            body = buildJsonObject {
                put("error", "use_attestation_challenge")
            }.toString(),
            headers = mapOf(
                "DPoP-Nonce" to dpopNonce,
                "OAuth-Client-Attestation-Challenge" to challenge,
            ),
        )
    }

    private suspend fun respondNewDPoPNonce(isResourceServer: Boolean): IssuerHttpResponse {
        val dpopNonce = if (isResourceServer) nonceStore.issueRsDPoPNonce() else nonceStore.issueAsDPoPNonce()
        val headers = mutableMapOf(
            "DPoP-Nonce" to dpopNonce,
            "WWW-Authenticate" to "DPoP error=\"use_dpop_nonce\"",
        )
        if (!isResourceServer) {
            headers["OAuth-Client-Attestation-Challenge"] = nonceStore.issueAttestationChallenge()
        }
        return IssuerHttpResponse.json(
            statusCode = 401,
            body = buildJsonObject {
                put("error", "use_dpop_nonce")
                put("error_description", "Use fresh DPoP nonce")
            }.toString(),
            headers = headers,
        )
    }

    companion object {
        /** Standard RFC 9126 prefix for pushed authorization `request_uri` values. */
        const val OAUTH_REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:"

        /** Standard OpenID4VCI grant type URI for pre-authorized credential offers. */
        const val PRE_AUTHORIZED_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:pre-authorized_code"

        /** Default maximum number of credentials issued in one batch request. */
        const val DEFAULT_BATCH_SIZE = 12

        private const val SHA256_DIGEST_BYTES = 32
        private const val MAX_REDIRECT_URI_LENGTH = 2048
        private val MAX_PROOF_VALIDITY = 10.minutes
        private val SCHEME_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9+.-]{1,63}$")
        private val FORBIDDEN_REDIRECT_SCHEMES = setOf("javascript", "data", "vbscript", "file", "blob")
        private val FORBIDDEN_PRIVATE_JWK_MEMBERS = setOf(
            "d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv", "seed",
        )
        private const val NUMERIC_ALPHABET = "0123456789"
        private const val ALPHANUMERIC_ALPHABET = "23456789ABCDEFGHJKLMNPRSTUVWXYZ"

        private fun invalidRequest(message: String): OpenId4VciException =
            OpenId4VciException(400, "invalid_request", message)

        private fun validateAllowedSigningAlgs(algs: List<String>, paramName: String) {
            require(algs.isNotEmpty()) { "$paramName must not be empty" }
            val allowed = ProofPolicy.ALLOWED_PROOF_SIGNING_ALGORITHMS.toSet()
            for (alg in algs) {
                require(alg in allowed) {
                    "Unsupported signing algorithm '$alg' in $paramName"
                }
            }
        }

        internal fun validateRedirectUri(raw: String): String {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > MAX_REDIRECT_URI_LENGTH || '#' in trimmed ||
                trimmed.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }
            ) {
                throw invalidRequest("Invalid 'redirect_uri'")
            }
            val uri = try {
                URI(trimmed)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                throw invalidRequest("Malformed 'redirect_uri'")
            }
            val scheme = uri.scheme?.lowercase()
                ?: throw invalidRequest("'redirect_uri' must include a scheme")
            if (scheme in FORBIDDEN_REDIRECT_SCHEMES) {
                throw invalidRequest("Forbidden 'redirect_uri' scheme '$scheme'")
            }
            return trimmed
        }

        private fun validateOfferScheme(raw: String): String {
            val cleaned = raw.trim().removeSuffix("://").removeSuffix(":")
            if (!SCHEME_REGEX.matches(cleaned) || cleaned.lowercase() in FORBIDDEN_REDIRECT_SCHEMES) {
                throw invalidRequest("Invalid offer URI scheme '$raw'")
            }
            return cleaned
        }

        private fun generateTxCode(isNumeric: Boolean, length: Int, random: Random): String {
            val alphabet = if (isNumeric) NUMERIC_ALPHABET else ALPHANUMERIC_ALPHABET
            return buildString(length) {
                repeat(length) {
                    append(alphabet[random.nextInt(alphabet.length)])
                }
            }
        }

        private fun buildRedirectUrl(redirectUri: String, params: Map<String, String>): String {
            val sep = if ('?' in redirectUri) "&" else "?"
            val query = params.entries.joinToString("&") { (k, v) ->
                "${encodeUrlComponent(k)}=${encodeUrlComponent(v)}"
            }
            return "$redirectUri$sep$query"
        }
    }
}
