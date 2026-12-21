@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.encodeURLParameter
import io.ktor.server.request.ApplicationRequest
import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.secureZero
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cose.CoseSign1
import org.multipaz.mdoc.issuersigned.IssuerNamespaces
import org.multipaz.mpzpass.MpzPass
import org.multipaz.mpzpass.MpzPassIsoMdoc
import org.multipaz.mpzpass.MpzPassSdJwtVc
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.revocation.RevocationStatus
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import org.multipaz.util.validateAndroidKeyAttestation
import org.multipaz.webtoken.ChallengeInvalidException
import org.multipaz.webtoken.WebTokenCheck
import org.multipaz.webtoken.validateJwt
import org.slf4j.LoggerFactory
import java.net.URI
import java.security.MessageDigest
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant
import kotlin.uuid.Uuid

/**
 * Structured OAuth / OpenID4VCI error carrying HTTP status and RFC error code.
 */
class OpenId4VciProtocolException(
    val status: HttpStatusCode,
    val error: String,
    val description: String,
) : RuntimeException(description)

/**
 * HTTP response descriptor returned by [OpenId4VciService] handlers.
 */
data class ProtocolHttpResponse(
    val status: HttpStatusCode,
    val contentType: ContentType = ContentType.Application.Json,
    val body: String,
    val headers: Map<String, String> = emptyMap(),
)

/**
 * Public catalog entry DTO exposed by `GET /api/issuer/info`.
 */
@Serializable
data class CredentialConfigSummaryDto(
    @SerialName("configuration_id") val configurationId: String,
    val scope: String,
    val name: String,
    val format: String,
    @SerialName("doc_type_or_vct") val docTypeOrVct: String,
    @SerialName("logo_url") val logoUrl: String,
    val keyless: Boolean,
    @SerialName("requires_identity") val requiresIdentity: Boolean = true,
    @SerialName("supports_keyless") val supportsKeyless: Boolean = true,
    @SerialName("default_proof_policy") val defaultProofPolicy: ProofPolicyDto = ProofPolicyDto(),
    @SerialName("proof_types") val proofTypes: List<String>,
    @SerialName("proof_signing_algorithms") val proofSigningAlgorithms: List<String>,
    @SerialName("cryptographic_binding_methods") val cryptographicBindingMethods: List<String>,
)

/**
 * Public issuer overview DTO returned by `GET /api/issuer/info`.
 */
@Serializable
data class IssuerInfoDto(
    @SerialName("issuer_url") val issuerUrl: String,
    @SerialName("credential_issuer_metadata_url") val credentialIssuerMetadataUrl: String,
    @SerialName("oauth_authorization_server_metadata_url") val oauthAuthorizationServerMetadataUrl: String,
    @SerialName("iaca_pem_url") val iacaPemUrl: String,
    @SerialName("iaca_der_url") val iacaDerUrl: String,
    val iaca: IssuerCertSummaryDto,
    val ds: IssuerCertSummaryDto,
    @SerialName("iaca_roots") val iacaRoots: List<IacaRootSummaryDto> = emptyList(),
    @SerialName("supported_issuer_signing_algorithms") val supportedIssuerSigningAlgorithms: List<SigningAlgorithmOptionDto> = emptyList(),
    @SerialName("supported_digest_algorithms") val supportedDigestAlgorithms: List<DigestAlgorithmOptionDto> = emptyList(),
    @SerialName("known_mdoc_transactions") val knownMdocTransactions: List<KnownMdocTransactionDto> = emptyList(),
    val wallets: List<TrustedWalletDto>,
    @SerialName("wallet_onboarding_issue_url") val walletOnboardingIssueUrl: String,
    val credentials: List<CredentialConfigSummaryDto>,
)

/**
 * Request body for `POST /api/issuer/preauthorized-offer`.
 */
@Serializable
data class PreauthorizedOfferRequestDto(
    @SerialName("configuration_id") val configurationId: String,
    @SerialName("identity_id") val identityId: String? = null,
    @SerialName("tx_kind") val txKind: String = "none", // none, n4, a4, n6, a6
    @SerialName("tx_prompt") val txPrompt: String? = null,
    @SerialName("url_scheme") val urlScheme: String = "openid-credential-offer",
    val draft: CredentialClaimsDraft? = null,
    @SerialName("proof_policy") val proofPolicy: ProofPolicyDto? = null,
)

/**
 * Response body for `POST /api/issuer/preauthorized-offer`.
 */
@Serializable
data class PreauthorizedOfferResponseDto(
    @SerialName("configuration_id") val configurationId: String,
    @SerialName("offer_uri") val offerUri: String,
    @SerialName("offer_json") val offerJson: String,
    @SerialName("tx_code") val txCode: String? = null,
    @SerialName("tx_prompt") val txPrompt: String? = null,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long,
)

/**
 * Authorization session details returned by `GET /api/issuer/authorize-session`.
 */
@Serializable
data class AuthorizeSessionInfoDto(
    @SerialName("request_uri") val requestUri: String,
    @SerialName("configuration_id") val configurationId: String,
    @SerialName("credential_name") val credentialName: String,
    val format: String,
    @SerialName("doc_type_or_vct") val docTypeOrVct: String,
    val scope: String,
    @SerialName("client_id") val clientId: String,
    @SerialName("wallet_name") val walletName: String,
    @SerialName("redirect_host") val redirectHost: String,
    @SerialName("requires_identity") val requiresIdentity: Boolean = true,
    @SerialName("proof_policy") val proofPolicy: ProofPolicyDto = ProofPolicyDto(),
    @SerialName("proof_profile_slug") val proofProfileSlug: String? = null,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long,
)

/**
 * Request body for `POST /api/issuer/authorize-decision`.
 */
@Serializable
data class AuthorizeDecisionRequestDto(
    @SerialName("request_uri") val requestUri: String,
    val approved: Boolean,
    @SerialName("identity_id") val identityId: String? = null,
    val draft: CredentialClaimsDraft? = null,
)

/**
 * Response body for `POST /api/issuer/authorize-decision`.
 */
@Serializable
data class AuthorizeDecisionResponseDto(
    @SerialName("redirect_url") val redirectUrl: String,
)

/**
 * Request body for `POST /api/issuer/card-art-preview`.
 */
@Serializable
data class CardArtPreviewRequestDto(
    @SerialName("configuration_id") val configurationId: String,
    @SerialName("identity_id") val identityId: String? = null,
    val draft: CredentialClaimsDraft? = null,
)

/**
 * Response body for `POST /api/issuer/card-art-preview`.
 */
@Serializable
data class CardArtPreviewResponseDto(
    val title: String,
    @SerialName("data_url") val dataUrl: String,
)

/**
 * Core OpenID4VCI 1.0 issuer service supporting Authorization Code Flow (PAR + browser auth) and
 * Pre-authorized Offer Flow, backed by [IssuerKeyService], [TrustedWalletStore],
 * [SystemOfRecordStore], [IssuanceSessionStore], and [IssuerNonceStore].
 */
class OpenId4VciService(
    val issuerBaseUrl: String,
    val keyService: IssuerKeyService,
    val walletStore: TrustedWalletStore,
    val systemOfRecordStore: SystemOfRecordStore,
    val sessionStore: IssuanceSessionStore,
    val nonceStore: IssuerNonceStore,
    val registry: ToolsCredentialFactoryRegistry = ToolsCredentialFactoryRegistry(),
    val issuedCredentialStore: IssuedCredentialStore? = null,
    private val clock: Clock = Clock.System,
    internal val random: Random = Crypto.secureRandom,
    val mpzPassArtifactStore: MpzPassArtifactStore = MpzPassArtifactStore(clock = clock, random = random),
) {
    private val normalizedBaseUrl = issuerBaseUrl.trimEnd('/')

    /** Status-list token service backing `GET /issuer/status-list/{listId}`, or `null` when tracking is disabled. */
    val statusListService: StatusListService? = issuedCredentialStore?.let {
        StatusListService(
            issuerBaseUrl = normalizedBaseUrl,
            keyService = keyService,
            store = it,
            clock = clock,
        )
    }

    private val wellKnownIssuerMetadataUrl: String
    private val wellKnownOauthMetadataUrl: String

    init {
        val uri = URI(normalizedBaseUrl)
        val origin = buildString {
            append(uri.scheme)
            append("://")
            append(uri.authority)
        }
        val path = uri.rawPath.orEmpty().trimEnd('/')
        wellKnownIssuerMetadataUrl = "$origin/.well-known/openid-credential-issuer$path"
        wellKnownOauthMetadataUrl = "$origin/.well-known/oauth-authorization-server$path"
    }

    /**
     * Builds public overview info for `/issuer`.
     */
    suspend fun getIssuerInfo(): IssuerInfoDto {
        val dsSummary = keyService.getDsCertSummary()
        val wallets = walletStore.listWallets()
        val creds = registry.factories.map { f ->
            val policy = f.defaultProofPolicy
            val bindingMethods = if (policy.keyless) emptyList() else listOf(f.keyBoundBindingMethod)
            CredentialConfigSummaryDto(
                configurationId = f.configurationId,
                scope = f.scope,
                name = f.name,
                format = f.format.formatId,
                docTypeOrVct = f.docTypeOrVct,
                logoUrl = "$normalizedBaseUrl/assets/${f.logoAsset}",
                keyless = policy.keyless,
                requiresIdentity = f.requiresIdentity,
                supportsKeyless = f.supportsKeyless,
                defaultProofPolicy = policy.toDto(),
                proofTypes = policy.enabledProofTypes(),
                proofSigningAlgorithms = policy.proofSigningAlgorithms,
                cryptographicBindingMethods = bindingMethods,
            )
        }
        return IssuerInfoDto(
            issuerUrl = normalizedBaseUrl,
            credentialIssuerMetadataUrl = wellKnownIssuerMetadataUrl,
            oauthAuthorizationServerMetadataUrl = wellKnownOauthMetadataUrl,
            iacaPemUrl = "$normalizedBaseUrl/iaca.pem",
            iacaDerUrl = "$normalizedBaseUrl/iaca.der",
            iaca = keyService.iacaSummary,
            ds = dsSummary,
            iacaRoots = keyService.getIacaSummaries(),
            supportedIssuerSigningAlgorithms = IssuerCryptoCatalog.supportedSigningAlgorithms(),
            supportedDigestAlgorithms = IssuerCryptoCatalog.supportedDigestAlgorithms(),
            knownMdocTransactions = KnownMdocTransactions.all,
            wallets = wallets,
            walletOnboardingIssueUrl = WALLET_ONBOARDING_ISSUE_URL,
            credentials = creds,
        )
    }

    /**
     * Builds `/.well-known/openid-credential-issuer/issuer` or the scoped variant under
     * `/issuer/p/{profileSlug}`.
     */
    suspend fun buildCredentialIssuerMetadata(profileSlug: String? = null): JsonObject {
        val profilePolicy = profileSlug?.let { decodeProfileSlugOrThrow(it) }
        val issuerUrl = effectiveIssuerUrl(profileSlug)
        val mdocCoseAlgs = IssuerCryptoCatalog.supportedMdocCoseAlgIds()
        val sdJwtJoseAlgs = IssuerCryptoCatalog.supportedSdJwtJoseAlgs()
        return buildJsonObject {
            put("credential_issuer", issuerUrl)
            put("credential_endpoint", "$issuerUrl/credential")
            put("nonce_endpoint", "$normalizedBaseUrl/nonce")
            putJsonArray("authorization_servers") {
                add(issuerUrl)
            }
            putJsonArray("display") {
                addJsonObject {
                    put("name", "Multipaz Tools OpenID4VCI Issuer")
                    put("locale", "en-US")
                    putJsonObject("logo") {
                        put("uri", "$normalizedBaseUrl/assets/logo.png")
                    }
                }
            }
            putJsonObject("batch_credential_issuance") {
                put("batch_size", BATCH_SIZE)
            }
            putJsonObject("credential_configurations_supported") {
                for (factory in registry.factories) {
                    if (profilePolicy != null && profilePolicy.keyless && !factory.supportsKeyless) {
                        continue
                    }
                    val policy = profilePolicy ?: factory.defaultProofPolicy
                    putJsonObject(factory.configurationId) {
                        put("scope", factory.scope)
                        put("format", factory.format.formatId)
                        when (val fmt = factory.format) {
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
                                            put("key_mint_security_level", policy.androidKeyMintSecurityLevel.toWireName())
                                        }
                                        putJsonArray("proof_signing_alg_values_supported") {
                                            policy.proofSigningAlgorithms.forEach { add(it) }
                                        }
                                    }
                                }
                            }
                            putJsonArray("cryptographic_binding_methods_supported") {
                                add(factory.keyBoundBindingMethod)
                            }
                        }
                        putJsonArray("credential_signing_alg_values_supported") {
                            if (factory.format is CredentialFormat.Mdoc) {
                                mdocCoseAlgs.forEach { add(it) }
                            } else {
                                sdJwtJoseAlgs.forEach { add(it) }
                            }
                        }
                        putJsonObject("credential_metadata") {
                            putJsonArray("display") {
                                addJsonObject {
                                    put("name", factory.name)
                                    put("locale", "en-US")
                                    putJsonObject("logo") {
                                        put("uri", "$normalizedBaseUrl/assets/${factory.logoAsset}")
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
     * Builds `/.well-known/oauth-authorization-server/issuer` or the scoped variant under
     * `/issuer/p/{profileSlug}`.
     */
    fun buildOauthAuthorizationServerMetadata(profileSlug: String? = null): JsonObject {
        if (profileSlug != null) {
            decodeProfileSlugOrThrow(profileSlug)
        }
        val issuerUrl = effectiveIssuerUrl(profileSlug)
        return buildJsonObject {
            put("issuer", issuerUrl)
            put("challenge_endpoint", "$normalizedBaseUrl/challenge")
            put("authorization_endpoint", "$normalizedBaseUrl/authorize")
            put("token_endpoint", "$issuerUrl/token")
            put("pushed_authorization_request_endpoint", "$issuerUrl/par")
            put("require_pushed_authorization_requests", true)
            put("authorization_response_iss_parameter_supported", true)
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
                ToolsCredentialFactory.DEFAULT_PROOF_SIGNING_ALGORITHMS.forEach { add(it) }
            }
            putJsonArray("client_attestation_signing_alg_values_supported") {
                ToolsCredentialFactory.DEFAULT_PROOF_SIGNING_ALGORITHMS.forEach { add(it) }
            }
            putJsonArray("client_attestation_pop_signing_alg_values_supported") {
                ToolsCredentialFactory.DEFAULT_PROOF_SIGNING_ALGORITHMS.forEach { add(it) }
            }
        }
    }

    /**
     * Handles `POST /issuer/challenge`.
     */
    suspend fun handleChallenge(): ProtocolHttpResponse {
        val attestationChallenge = nonceStore.issueAttestationChallenge()
        val dpopNonce = nonceStore.issueAsDPoPNonce()
        return ProtocolHttpResponse(
            status = HttpStatusCode.OK,
            body = buildJsonObject {
                put("attestation_challenge", attestationChallenge)
            }.toString(),
            headers = mapOf("DPoP-Nonce" to dpopNonce),
        )
    }

    /**
     * Handles `POST /issuer/nonce`.
     */
    suspend fun handleNonce(): ProtocolHttpResponse {
        val cNonce = nonceStore.issueCredentialNonce()
        val dpopNonce = nonceStore.issueRsDPoPNonce()
        return ProtocolHttpResponse(
            status = HttpStatusCode.OK,
            body = buildJsonObject {
                put("c_nonce", cNonce)
            }.toString(),
            headers = mapOf("DPoP-Nonce" to dpopNonce),
        )
    }

    /**
     * Handles `POST /issuer/par` (or `POST /issuer/p/{profileSlug}/par`).
     */
    suspend fun handlePar(
        request: ApplicationRequest,
        parameters: Parameters,
        profileSlug: String? = null,
    ): ProtocolHttpResponse {
        val profilePolicy = profileSlug?.let { decodeProfileSlugOrThrow(it) }
        val issuerUrl = effectiveIssuerUrl(profileSlug)
        val clientId = parameters["client_id"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw invalidRequest("Missing parameter 'client_id'")
        val (scope, configurationId) = resolveScopeAndConfigurationId(parameters)
        val factory = registry.byId[configurationId]
            ?: throw invalidRequest("Unsupported credential_configuration_id '$configurationId'")
        if (profilePolicy != null && profilePolicy.keyless && !factory.supportsKeyless) {
            throw invalidRequest("Keyless proof profile is not supported for '${factory.configurationId}'")
        }
        if (parameters["response_type"] != "code") {
            throw invalidRequest("Invalid parameter 'response_type' (expected 'code')")
        }
        if (parameters["code_challenge_method"] != "S256") {
            throw invalidRequest("Invalid parameter 'code_challenge_method' (expected 'S256')")
        }
        val codeChallengeStr = parameters["code_challenge"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw invalidRequest("Missing parameter 'code_challenge'")
        val codeChallengeBytes = try {
            codeChallengeStr.fromBase64Url()
        } catch (e: IllegalArgumentException) {
            throw invalidRequest("Invalid parameter 'code_challenge'")
        }
        if (codeChallengeBytes.size != 32) {
            throw invalidRequest("Invalid parameter 'code_challenge' (expected SHA-256 digest)")
        }
        val redirectUri = validateRedirectUri(
            parameters["redirect_uri"] ?: throw invalidRequest("Missing parameter 'redirect_uri'")
        )
        val clientState = parameters["state"]

        // Authenticate wallet using registered wallet_attestation_cert + PoP.
        val (wallet, attestationKey) = validateWalletAttestation(request, clientId)
        try {
            validateWalletAttestationPoP(request, clientId, attestationKey, expectedAud = issuerUrl)
        } catch (_: ChallengeInvalidException) {
            return respondNewAttestationChallenge()
        }

        // Validate initial DPoP proof (if provided; otherwise established at /token).
        val dpopKey = extractInitialDPoPKey(request)
        if (dpopKey != null) {
            validateDPoP(
                request = request,
                publicKey = dpopKey,
                clientId = clientId,
                expectedHtu = "$issuerUrl/par",
                accessToken = null,
                isResourceServer = false,
                initial = true,
            )
        }

        val now = clock.now()
        val expiresAt = now + PAR_TIMEOUT
        val attestationJwkStr = attestationKey.toJwk().toString()
        val dpopJwkStr = dpopKey?.toJwk()?.toString()
        val session = sessionStore.createSession { id ->
            IssuanceSession(
                id = id,
                flowType = IssuanceSession.FLOW_AUTH_CODE,
                configurationId = configurationId,
                scope = scope,
                clientId = clientId,
                walletName = wallet.displayName,
                clientAttestationJwk = attestationJwkStr,
                dpopJwk = dpopJwkStr,
                redirectUri = redirectUri,
                codeChallengeBase64Url = codeChallengeStr,
                clientState = clientState,
                proofProfileSlug = profileSlug,
                proofPolicy = profilePolicy?.toDto(),
                expiresAtEpochSeconds = expiresAt.epochSeconds,
            )
        }
        val parCode = keyService.encryptOpaque(OpaqueCodeType.PAR_CODE, session.id, PAR_TIMEOUT)
        val dpopNonce = nonceStore.issueAsDPoPNonce()
        val nextChallenge = nonceStore.issueAttestationChallenge()
        return ProtocolHttpResponse(
            status = HttpStatusCode.Created,
            body = buildJsonObject {
                put("request_uri", "$OAUTH_REQUEST_URI_PREFIX$parCode")
                put("expires_in", PAR_TIMEOUT.inWholeSeconds)
            }.toString(),
            headers = mapOf(
                "DPoP-Nonce" to dpopNonce,
                "OAuth-Client-Attestation-Challenge" to nextChallenge,
            ),
        )
    }

    /**
     * Resolves an active Authorization Code session for `/issuer/authorize`.
     */
    suspend fun getAuthorizeSessionInfo(requestUri: String): AuthorizeSessionInfoDto {
        val session = resolveParSession(requestUri)
        val factory = registry.byId[session.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${session.configurationId}'")
        val redirectHost = try {
            val u = URI(session.redirectUri.orEmpty())
            u.host ?: u.scheme ?: "app"
        } catch (_: IllegalArgumentException) {
            "app"
        }
        val effectivePolicy = resolveSessionPolicy(factory, session)
        return AuthorizeSessionInfoDto(
            requestUri = requestUri,
            configurationId = session.configurationId,
            credentialName = factory.name,
            format = factory.format.formatId,
            docTypeOrVct = factory.docTypeOrVct,
            scope = session.scope,
            clientId = session.clientId.orEmpty(),
            walletName = session.walletName.orEmpty(),
            redirectHost = redirectHost,
            requiresIdentity = factory.requiresIdentity,
            proofPolicy = effectivePolicy.toDto(),
            proofProfileSlug = session.proofProfileSlug,
            expiresAtEpochSeconds = session.expiresAtEpochSeconds,
        )
    }

    /**
     * Records user approval (with optional customized draft) or denial on `/issuer/authorize`
     * and returns the OAuth `redirect_uri` with RFC 9207 `iss` parameter.
     */
    suspend fun submitAuthorizeDecision(req: AuthorizeDecisionRequestDto): AuthorizeDecisionResponseDto {
        val session = resolveParSession(req.requestUri)
        val redirectUri = session.redirectUri
            ?: throw invalidRequest("Authorization session has no redirect_uri")
        if (session.authorizedAtEpochSeconds != null) {
            throw invalidRequest("Authorization session has already been completed")
        }
        val issuerUrl = effectiveIssuerUrl(session.proofProfileSlug)
        if (!req.approved) {
            // Invalidate session on denial.
            sessionStore.updateSession(session.id) {
                it.copy(expiresAtEpochSeconds = clock.now().epochSeconds)
            }
            return AuthorizeDecisionResponseDto(
                redirectUrl = buildRedirectUrl(
                    redirectUri = redirectUri,
                    params = buildMap {
                        put("error", "access_denied")
                        put("error_description", "User declined authorization")
                        put("iss", issuerUrl)
                        session.clientState?.let { put("state", it) }
                    },
                )
            )
        }
        val factory = registry.byId[session.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${session.configurationId}'")
        val sessionPolicy = resolveSessionPolicy(factory, session)
        val identity = resolveIdentityForFactory(factory, req.identityId)
        val now = clock.now()
        val baseDraft = factory.buildDraft(
            identity = identity,
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            random = random,
            proofPolicyOverride = sessionPolicy,
        )
        val submittedDraft = req.draft?.let { d ->
            if (d.proofPolicy != null) {
                val submittedPolicy = validateAndResolveProofPolicy(
                    supportsKeyless = factory.supportsKeyless,
                    defaultKeyless = factory.defaultKeyless,
                    submitted = d.proofPolicy,
                )
                require(submittedPolicy == sessionPolicy) {
                    "Cannot modify proof policy during authorization"
                }
            }
            d.copy(proofPolicy = sessionPolicy.toDto())
        }
        val resolvedDraft = validateAndResolveDraft(
            baseDraft = baseDraft,
            submittedDraft = submittedDraft,
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            recomputeDerivedAge = factory::recomputeDerivedAge,
        )
        // Re-check expiration & single-use atomically via updateSession.
        val codeTtl = 2.minutes
        val updated = sessionStore.updateSession(session.id) { current ->
            if (current.authorizedAtEpochSeconds != null) {
                throw invalidRequest("Authorization session already completed")
            }
            current.copy(
                identityId = identity?.id,
                customDraft = sanitizeDraftForStorage(resolvedDraft, identity?.id),
                proofPolicy = sessionPolicy.toDto(),
                authorizedAtEpochSeconds = now.epochSeconds,
                expiresAtEpochSeconds = maxOf(current.expiresAtEpochSeconds, (now + codeTtl).epochSeconds),
            )
        } ?: throw invalidRequest("Authorization session expired")

        val authCode = keyService.encryptOpaque(OpaqueCodeType.AUTHORIZATION_CODE, updated.id, codeTtl)
        return AuthorizeDecisionResponseDto(
            redirectUrl = buildRedirectUrl(
                redirectUri = redirectUri,
                params = buildMap {
                    put("code", authCode)
                    put("iss", issuerUrl)
                    updated.clientState?.let { put("state", it) }
                },
            )
        )
    }

    /**
     * Generates a pre-authorized credential offer inline for `/issuer`.
     */
    suspend fun createPreauthorizedOffer(req: PreauthorizedOfferRequestDto): PreauthorizedOfferResponseDto {
        val factory = registry.byId[req.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${req.configurationId}'")
        val reqPolicy = req.proofPolicy?.let {
            validateAndResolveProofPolicy(factory.supportsKeyless, factory.defaultKeyless, it)
        }
        val draftPolicy = req.draft?.proofPolicy?.let {
            validateAndResolveProofPolicy(factory.supportsKeyless, factory.defaultKeyless, it)
        }
        if (reqPolicy != null && draftPolicy != null) {
            require(reqPolicy == draftPolicy) {
                "Conflicting proof_policy values in offer request and draft"
            }
        }
        val resolvedPolicy = reqPolicy ?: draftPolicy ?: factory.defaultProofPolicy
        val profileSlug = if (resolvedPolicy.isDefaultFor(factory.defaultKeyless)) {
            null
        } else {
            resolvedPolicy.toCanonicalSlug()
        }
        val issuerUrl = effectiveIssuerUrl(profileSlug)
        val identity = resolveIdentityForFactory(factory, req.identityId)
        val scheme = validateOfferScheme(req.urlScheme)
        val txSpec = parseTxKind(req.txKind, req.txPrompt)
        val txCode = txSpec?.let { generateTxCode(it.first, it.second, random) }
        val txCodeHash = txCode?.let {
            val txBytes = it.encodeToByteArray()
            try {
                Crypto.digest(Algorithm.SHA256, ByteString(txBytes)).toBase64Url()
            } finally {
                txBytes.secureZero()
            }
        }

        val now = clock.now()
        val baseDraft = factory.buildDraft(
            identity = identity,
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            random = random,
            proofPolicyOverride = resolvedPolicy,
        )
        val resolvedDraft = validateAndResolveDraft(
            baseDraft = baseDraft,
            submittedDraft = req.draft?.copy(proofPolicy = resolvedPolicy.toDto()),
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            recomputeDerivedAge = factory::recomputeDerivedAge,
        )

        val expiresIn = PREAUTH_OFFER_TTL
        val expiresAt = now + expiresIn
        val session = sessionStore.createSession { id ->
            IssuanceSession(
                id = id,
                flowType = IssuanceSession.FLOW_PRE_AUTHORIZED,
                configurationId = factory.configurationId,
                scope = factory.scope,
                identityId = identity?.id,
                authorizedAtEpochSeconds = now.epochSeconds,
                txCodeNumeric = txSpec?.first,
                txCodeLength = txSpec?.second,
                txCodeDescription = txSpec?.third,
                txCodeHashBase64Url = txCodeHash,
                customDraft = sanitizeDraftForStorage(resolvedDraft, identity?.id),
                proofProfileSlug = profileSlug,
                proofPolicy = resolvedPolicy.toDto(),
                expiresAtEpochSeconds = expiresAt.epochSeconds,
            )
        }
        val preAuthCode = keyService.encryptOpaque(OpaqueCodeType.PRE_AUTHORIZED_CODE, session.id, expiresIn)
        val offerObj = buildJsonObject {
            put("credential_issuer", issuerUrl)
            putJsonArray("credential_configuration_ids") {
                add(factory.configurationId)
            }
            putJsonObject("grants") {
                putJsonObject(PRE_AUTHORIZED_GRANT_TYPE) {
                    put("pre-authorized_code", preAuthCode)
                    if (txSpec != null) {
                        putJsonObject("tx_code") {
                            put("input_mode", if (txSpec.first) "numeric" else "text")
                            put("length", txSpec.second)
                            put("description", txSpec.third)
                        }
                    }
                }
            }
        }
        val offerJsonStr = offerObj.toString()
        val offerUri = "$scheme://?credential_offer=${offerJsonStr.encodeURLParameter()}"
        return PreauthorizedOfferResponseDto(
            configurationId = factory.configurationId,
            offerUri = offerUri,
            offerJson = offerJsonStr,
            txCode = txCode,
            txPrompt = txSpec?.third,
            expiresAtEpochSeconds = expiresAt.epochSeconds,
        )
    }

    /**
     * Handles `POST /issuer/token` (or `POST /issuer/p/{profileSlug}/token`) for
     * `authorization_code`, `pre-authorized_code`, and `refresh_token`.
     */
    suspend fun handleToken(
        request: ApplicationRequest,
        parameters: Parameters,
        profileSlug: String? = null,
    ): ProtocolHttpResponse {
        if (profileSlug != null) {
            decodeProfileSlugOrThrow(profileSlug)
        }
        val issuerUrl = effectiveIssuerUrl(profileSlug)
        val grantType = parameters["grant_type"]
            ?: throw invalidRequest("Missing parameter 'grant_type'")
        val now = clock.now()

        val (sessionId, pkceVerifier, txCodeParam) = when (grantType) {
            "authorization_code" -> {
                val code = parameters["code"] ?: throw invalidRequest("Missing parameter 'code'")
                val verifier = parameters["code_verifier"]
                    ?: throw OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_grant",
                        "Missing parameter 'code_verifier'",
                    )
                val id = try {
                    keyService.decryptOpaque(OpaqueCodeType.AUTHORIZATION_CODE, code)
                } catch (e: IllegalArgumentException) {
                    throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_grant", e.message ?: "Invalid code")
                }
                Triple(id, verifier, null)
            }
            PRE_AUTHORIZED_GRANT_TYPE -> {
                val code = parameters["pre-authorized_code"]
                    ?: throw invalidRequest("Missing parameter 'pre-authorized_code'")
                val id = try {
                    keyService.decryptOpaque(OpaqueCodeType.PRE_AUTHORIZED_CODE, code)
                } catch (e: IllegalArgumentException) {
                    throw OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_grant",
                        e.message ?: "Invalid pre-authorized_code",
                    )
                }
                Triple(id, null, parameters["tx_code"])
            }
            "refresh_token" -> {
                val refreshToken = parameters["refresh_token"]
                    ?: throw invalidRequest("Missing parameter 'refresh_token'")
                val id = try {
                    keyService.decryptOpaque(OpaqueCodeType.REFRESH_TOKEN, refreshToken)
                } catch (e: IllegalArgumentException) {
                    throw OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_grant",
                        e.message ?: "Invalid refresh_token",
                    )
                }
                Triple(id, null, null)
            }
            else -> throw invalidRequest("Unsupported grant_type '$grantType'")
        }

        val state = sessionStore.getSession(sessionId)
            ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_grant", "Unknown or expired session")
        if (state.revoked) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_grant",
                "Issuance session has been revoked",
            )
        }
        if (state.proofProfileSlug != profileSlug) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_grant",
                "Token endpoint does not match session proof profile",
            )
        }

        val isInitialPreAuth = grantType == PRE_AUTHORIZED_GRANT_TYPE && state.clientId == null
        val explicitClientId = parameters["client_id"]?.trim()?.takeIf { it.isNotEmpty() }
        val clientId = if (isInitialPreAuth) {
            explicitClientId
                ?: extractClientIdFromAttestationHeader(request)
                ?: throw invalidRequest("Missing parameter 'client_id'")
        } else {
            val boundClientId = state.clientId
                ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_grant", "Session missing client_id")
            if (explicitClientId != null && explicitClientId != boundClientId) {
                throw OpenId4VciProtocolException(
                    HttpStatusCode.BadRequest,
                    "invalid_grant",
                    "Parameter 'client_id' does not match session client",
                )
            }
            boundClientId
        }

        // Authenticate wallet first so unauthenticated callers cannot probe/lock out tx_code or burn codes.
        val (wallet, attestationKey) = validateWalletAttestation(request, clientId)
        if (!isInitialPreAuth) {
            if (state.walletName != wallet.displayName) {
                throw OpenId4VciProtocolException(
                    HttpStatusCode.BadRequest,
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
            validateWalletAttestationPoP(request, clientId, attestationKey, expectedAud = issuerUrl)
        } catch (_: ChallengeInvalidException) {
            return respondNewAttestationChallenge()
        }

        // Validate DPoP header before consuming single-use codes.
        val existingDpopKey = state.dpopJwk?.let {
            PublicKey.fromJwk(Json.parseToJsonElementBounded(it).jsonObject)
        }
        if (grantType == "refresh_token" && existingDpopKey == null) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_grant",
                "Refresh session missing bound DPoP key",
            )
        }
        val dpopKey = if (existingDpopKey != null) {
            try {
                validateDPoP(
                    request = request,
                    publicKey = existingDpopKey,
                    clientId = clientId,
                    expectedHtu = "$issuerUrl/token",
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
                expectedHtu = "$issuerUrl/token",
                accessToken = null,
                isResourceServer = false,
                initial = true,
            )
            initialKey
        }

        // Pre-compute digests and JWKs outside the non-suspend updateSession mutex lambda.
        val attestationJwkStr = attestationKey.toJwk().toString()
        val dpopJwkStr = dpopKey.toJwk().toString()
        val redirectUriParam = parameters["redirect_uri"]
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

        // Validate grant-specific single-use code, PKCE, and tx_code atomically.
        val accessTokenTtl = 60.minutes
        val refreshExpiration = now + REFRESH_TOKEN_TTL
        var tokenError: OpenId4VciProtocolException? = null
        val updated = try {
            sessionStore.updateSession(sessionId) { cur ->
                if (cur.revoked) {
                    tokenError = OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_grant",
                        "Issuance session has been revoked",
                    )
                    return@updateSession cur
                }
                when (grantType) {
                    "authorization_code" -> {
                        if (cur.flowType != IssuanceSession.FLOW_AUTH_CODE || cur.authorizedAtEpochSeconds == null) {
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Session not authorized",
                            )
                            return@updateSession cur
                        }
                        if (cur.authorizationCodeUsed) {
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Authorization code already used",
                            )
                            return@updateSession cur
                        }
                        if (cur.redirectUri != null) {
                            if (redirectUriParam == null || redirectUriParam != cur.redirectUri) {
                                tokenError = OpenId4VciProtocolException(
                                    HttpStatusCode.BadRequest,
                                    "invalid_grant",
                                    "Missing or mismatched 'redirect_uri'",
                                )
                                return@updateSession cur
                            }
                        }
                        val expectedChallenge = cur.codeChallengeBase64Url
                        if (expectedChallenge == null) {
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Missing code_challenge",
                            )
                            return@updateSession cur
                        }
                        val expectedBytes = try {
                            expectedChallenge.fromBase64Url().toByteArray()
                        } catch (_: IllegalArgumentException) {
                            null
                        }
                        if (expectedBytes == null || !MessageDigest.isEqual(pkceActualDigest, expectedBytes)) {
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Invalid code_verifier",
                            )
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
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Invalid flow for pre-authorized_code",
                            )
                            return@updateSession cur
                        }
                        if (cur.preAuthorizedCodeUsed) {
                            tokenError = OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_grant",
                                "Pre-authorized code already used",
                            )
                            return@updateSession cur
                        }
                        val expectedHash = cur.txCodeHashBase64Url
                        if (expectedHash != null) {
                            if (cur.txCodeFailedAttempts >= IssuanceSession.MAX_TX_CODE_ATTEMPTS) {
                                tokenError = OpenId4VciProtocolException(
                                    HttpStatusCode.BadRequest,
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
                                tokenError = OpenId4VciProtocolException(
                                    HttpStatusCode.BadRequest,
                                    "invalid_grant",
                                    "Incorrect 'tx_code' parameter value",
                                )
                                // Return incremented attempt count so updateSession persists it atomically.
                                return@updateSession cur.copy(txCodeFailedAttempts = cur.txCodeFailedAttempts + 1)
                            }
                        } else if (txCodeParam != null) {
                            tokenError = invalidRequest("'tx_code' parameter must not be supplied")
                            return@updateSession cur
                        }
                        cur.copy(
                            preAuthorizedCodeUsed = true,
                            clientId = clientId,
                            walletName = wallet.displayName,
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
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_grant", "Session expired")
        }

        val accessToken = keyService.encryptOpaque(OpaqueCodeType.ACCESS_TOKEN, updated.id, accessTokenTtl)
        val refreshToken = keyService.encryptOpaque(OpaqueCodeType.REFRESH_TOKEN, updated.id, REFRESH_TOKEN_TTL)
        val nextDpopNonce = nonceStore.issueAsDPoPNonce()
        val nextChallenge = nonceStore.issueAttestationChallenge()
        return ProtocolHttpResponse(
            status = HttpStatusCode.OK,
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
     * Handles `POST /issuer/credential` (or `POST /issuer/p/{profileSlug}/credential`).
     */
    suspend fun handleCredential(
        request: ApplicationRequest,
        bodyText: String,
        clientIp: String = "unknown",
        profileSlug: String? = null,
    ): ProtocolHttpResponse {
        if (profileSlug != null) {
            decodeProfileSlugOrThrow(profileSlug)
        }
        val issuerUrl = effectiveIssuerUrl(profileSlug)
        val accessToken = extractDPoPAccessToken(request)
        val sessionId = try {
            keyService.decryptOpaque(OpaqueCodeType.ACCESS_TOKEN, accessToken)
        } catch (e: IllegalArgumentException) {
            throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", e.message ?: "Invalid access token")
        }
        val state = sessionStore.getSession(sessionId)
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Session not found or expired")
        if (state.revoked) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.Unauthorized,
                "invalid_token",
                "Issuance session has been revoked",
            )
        }
        if (state.proofProfileSlug != profileSlug) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.Unauthorized,
                "invalid_token",
                "Credential endpoint does not match session proof profile",
            )
        }
        val dpopKey = state.dpopJwk?.let { PublicKey.fromJwk(Json.parseToJsonElementBounded(it).jsonObject) }
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Session missing DPoP key")
        val clientId = state.clientId
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Session missing client_id")
        val sessionWalletName = state.walletName
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Session missing wallet binding")
        if (walletStore.getWallet(sessionWalletName) == null) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.Unauthorized,
                "invalid_token",
                "Wallet is no longer registered",
            )
        }

        try {
            validateDPoP(
                request = request,
                publicKey = dpopKey,
                clientId = clientId,
                expectedHtu = "$issuerUrl/credential",
                accessToken = accessToken,
                isResourceServer = true,
                initial = false,
            )
        } catch (_: ChallengeInvalidException) {
            return respondNewDPoPNonce(isResourceServer = true)
        }

        val json = try {
            Json.parseToJsonElementBounded(bodyText) as? JsonObject
                ?: throw invalidRequest("Credential request body must be a JSON object")
        } catch (e: CancellationException) {
            throw e
        } catch (e: OpenId4VciProtocolException) {
            throw e
        } catch (e: Exception) {
            throw invalidRequest("Malformed JSON in credential request: ${e.message}")
        }

        val requestedConfigId = (json["credential_configuration_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        val requestedCredIdentifier = (json["credential_identifier"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (requestedConfigId != null && requestedCredIdentifier != null) {
            throw invalidRequest("Specify only one of 'credential_configuration_id' or 'credential_identifier'")
        }
        val configId = requestedConfigId ?: requestedCredIdentifier ?: state.configurationId
        if (configId != state.configurationId) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_credential_request",
                "Requested credential '$configId' does not match authorized configuration '${state.configurationId}'",
            )
        }
        val factory = registry.byId[configId]
            ?: throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "unsupported_credential_type",
                "Unsupported credential configuration '$configId'",
            )
        val effectivePolicy = resolveSessionPolicy(factory, state)
        val now = clock.now()
        val authKeys: List<PublicKey?> = if (effectivePolicy.keyless) {
            if (json.containsKey("proofs") || json.containsKey("proof")) {
                throw invalidRequest("Keyless credential '$configId' must not include proofs")
            }
            listOf(null)
        } else {
            val keys = extractAndVerifyProofKeys(
                json = json,
                factory = factory,
                policy = effectivePolicy,
                expectedAud = issuerUrl,
                sessionWalletName = sessionWalletName,
                now = now,
            )
            if (keys.size > BATCH_SIZE) {
                throw invalidRequest("Batch size ${keys.size} exceeds maximum of $BATCH_SIZE")
            }
            keys
        }

        val identity = resolveIdentityForFactory(factory, state.identityId)
        val baseDraft = factory.buildDraft(
            identity = identity,
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            random = random,
            proofPolicyOverride = effectivePolicy,
        )
        val resolvedDraft = validateAndResolveDraft(
            baseDraft = baseDraft,
            submittedDraft = state.customDraft?.copy(proofPolicy = effectivePolicy.toDto()),
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            recomputeDerivedAge = factory::recomputeDerivedAge,
        )
        var startOffset = 0L
        var sessionRevoked = false
        sessionStore.updateSession(sessionId) { cur ->
            if (cur.revoked) {
                sessionRevoked = true
                return@updateSession cur
            }
            startOffset = cur.issuedCredentialCount
            cur.copy(issuedCredentialCount = cur.issuedCredentialCount + authKeys.size.toLong())
        } ?: throw OpenId4VciProtocolException(
            HttpStatusCode.Unauthorized,
            "invalid_token",
            "Session not found or expired",
        )
        if (sessionRevoked) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.Unauthorized,
                "invalid_token",
                "Issuance session has been revoked",
            )
        }
        val isRefresh = startOffset > 0L
        val formatKind = if (factory.format is CredentialFormat.Mdoc) {
            IssuedCredentialStore.FORMAT_MDOC
        } else {
            IssuedCredentialStore.FORMAT_SDJWT
        }
        val profiles = authKeys.indices.map { idx ->
            resolvedDraft.cryptoOptions.profileForIndex(startOffset + idx.toLong())
        }
        val trackingStore = issuedCredentialStore
        val statusSvc = statusListService
        val allocatedSlots: List<AllocatedStatusSlot?> = if (trackingStore != null && statusSvc != null) {
            trackingStore.allocateSlots(profiles.map { it.iacaRoot to formatKind })
        } else {
            List(authKeys.size) { null }
        }
        val mintedList = authKeys.mapIndexed { idx, key ->
            val profile = profiles[idx]
            val slot = allocatedSlots[idx]
            val revocationStatus = if (slot != null && statusSvc != null) {
                RevocationStatus.StatusList(
                    idx = slot.index,
                    uri = statusSvc.statusListUri(slot.listId),
                    certificate = null,
                )
            } else {
                null
            }
            val signingKey = keyService.getDsSigningKey(
                iacaProfile = profile.iacaRoot,
                dsAlgorithm = profile.issuerSigningAlgorithm,
            )
            factory.mint(
                resolvedDraft = resolvedDraft,
                signingKey = signingKey,
                issuerBaseUrl = normalizedBaseUrl,
                authenticationKey = key,
                now = now,
                signingProfile = profile,
                revocationStatus = revocationStatus,
            )
        }
        val renderedDisplay = try {
            CardArtRenderer.render(configId, resolvedDraft, identity)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            logger.warn("Failed to render custom card art for '$configId'", e)
            null
        }
        if (trackingStore != null && statusSvc != null) {
            val clientKeyThumbprint = state.clientAttestationJwk?.let { jwkStr ->
                PublicKey.fromJwk(Json.parseToJsonElementBounded(jwkStr).jsonObject)
                    .toJwkThumbprint(Algorithm.SHA256)
                    .toBase64Url()
            }.orEmpty()
            val sanitizedIp = IssuedCredentialStore.sanitizeClientIp(clientIp)
            val entries = mintedList.mapIndexed { idx, minted ->
                val profile = profiles[idx]
                val slot = allocatedSlots[idx]!!
                NewIssuedCredentialEntry(
                    iacaRoot = profile.iacaRoot,
                    issuerSigningAlg = profile.issuerSigningAlgorithm.name,
                    useLegacyCoseAlg = formatKind == IssuedCredentialStore.FORMAT_MDOC &&
                        profile.useLegacyCoseAlg &&
                        profile.issuerSigningAlgorithm.curve != null,
                    digestAlg = profile.digestAlgorithm.name,
                    clientIp = sanitizedIp,
                    issuedAtEpochSeconds = minted.creation.epochSeconds,
                    expiresAtEpochSeconds = minted.expiration.epochSeconds,
                    isRefresh = isRefresh,
                    statusListId = slot.listId,
                    statusListIndex = slot.index,
                )
            }
            try {
                trackingStore.recordIssuedBatch(
                    instanceId = sessionId,
                    configurationId = configId,
                    format = factory.format.formatId,
                    walletName = sessionWalletName,
                    clientId = clientId,
                    clientKeyThumbprint = clientKeyThumbprint,
                    flowType = state.flowType,
                    identityId = identity?.id.orEmpty(),
                    holderName = identity?.displayName.orEmpty(),
                    cardTitle = renderedDisplay?.title ?: factory.name,
                    clientIp = sanitizedIp,
                    issuedCredentials = entries,
                    isSessionRevoked = { sessionStore.getSession(sessionId)?.revoked == true },
                )
            } catch (_: WalletInstanceRevokedException) {
                throw OpenId4VciProtocolException(
                    HttpStatusCode.Unauthorized,
                    "invalid_token",
                    "Issuance session has been revoked",
                )
            }
        } else if (sessionStore.getSession(sessionId)?.revoked == true) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.Unauthorized,
                "invalid_token",
                "Issuance session has been revoked",
            )
        }
        val nextDpopNonce = nonceStore.issueRsDPoPNonce()
        val body = buildJsonObject {
            putJsonArray("credentials") {
                for (minted in mintedList) {
                    addJsonObject {
                        put("credential", minted.credential)
                    }
                }
            }
            if (renderedDisplay != null) {
                putJsonArray("display") {
                    addJsonObject {
                        put("name", renderedDisplay.title)
                        put("locale", "en-US")
                        putJsonObject("logo") {
                            put("uri", renderedDisplay.dataUrl)
                        }
                    }
                }
            }
        }.toString()
        return ProtocolHttpResponse(
            status = HttpStatusCode.OK,
            body = body,
            headers = mapOf("DPoP-Nonce" to nextDpopNonce),
        )
    }

    /**
     * Generates a `.mpzpass` bundle (ISO mdoc or SD-JWT VC) directly from the validated draft,
     * records its issued credentials in [issuedCredentialStore] (when enabled) so `/admin` can
     * revoke them, and caches the encoded bytes strictly in RAM via [mpzPassArtifactStore] for
     * direct or QR-code download.
     */
    suspend fun generateMpzPass(
        req: MpzPassGenerateRequestDto,
        clientIp: String = "unknown",
    ): MpzPassGenerateResponseDto {
        val factory = registry.byId[req.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${req.configurationId}'")
        if (req.credentialCount !in 1..BATCH_SIZE) {
            throw invalidRequest("credential_count must be between 1 and $BATCH_SIZE")
        }
        val effectiveKeyless = req.keyless ?: factory.defaultKeyless
        if (effectiveKeyless && !factory.supportsKeyless) {
            throw invalidRequest("Keyless mode is not supported for '${factory.configurationId}'")
        }
        val deviceKeyAlg = req.deviceKeyAlgorithm.trim()
        if (!effectiveKeyless && deviceKeyAlg !in ALLOWED_MPZPASS_DEVICE_KEY_ALGORITHMS) {
            throw invalidRequest(
                "Unsupported device_key_algorithm '${req.deviceKeyAlgorithm}' " +
                    "(expected one of $ALLOWED_MPZPASS_DEVICE_KEY_ALGORITHMS)"
            )
        }
        val identity = resolveIdentityForFactory(factory, req.identityId)
        val now = clock.now()
        val effectiveProofPolicy = ResolvedProofPolicy.defaultResolvedFor(effectiveKeyless)
        val baseDraft = factory.buildDraft(
            identity = identity,
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            random = random,
            proofPolicyOverride = effectiveProofPolicy,
        )
        val resolvedDraft = validateAndResolveDraft(
            baseDraft = baseDraft,
            submittedDraft = req.draft?.copy(proofPolicy = effectiveProofPolicy.toDto()),
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            recomputeDerivedAge = factory::recomputeDerivedAge,
        )

        val passUniqueId = Uuid.random().toString()
        val instanceId = "mpzpass-$passUniqueId"
        val formatKind = if (factory.format is CredentialFormat.Mdoc) {
            IssuedCredentialStore.FORMAT_MDOC
        } else {
            IssuedCredentialStore.FORMAT_SDJWT
        }
        val profiles = (0 until req.credentialCount).map { idx ->
            resolvedDraft.cryptoOptions.profileForIndex(idx.toLong())
        }
        val trackingStore = issuedCredentialStore
        val statusSvc = statusListService
        val allocatedSlots: List<AllocatedStatusSlot?> = if (trackingStore != null && statusSvc != null) {
            trackingStore.allocateSlots(profiles.map { it.iacaRoot to formatKind })
        } else {
            List(req.credentialCount) { null }
        }

        val ephemeralPrivateKeys = mutableListOf<PrivateKey>()
        val isoMdocList = mutableListOf<MpzPassIsoMdoc>()
        val sdJwtVcList = mutableListOf<MpzPassSdJwtVc>()
        val mintedList = mutableListOf<MintedCredentialResult>()
        val renderedDisplay: RenderedCardDisplay
        val passBytes: ByteArray
        try {
            for (idx in 0 until req.credentialCount) {
                val profile = profiles[idx]
                val slot = allocatedSlots[idx]
                val revocationStatus = if (slot != null && statusSvc != null) {
                    RevocationStatus.StatusList(
                        idx = slot.index,
                        uri = statusSvc.statusListUri(slot.listId),
                        certificate = null,
                    )
                } else {
                    null
                }
                val devicePrivKey = if (effectiveKeyless) {
                    null
                } else {
                    createMpzPassDeviceKey(deviceKeyAlg).also { ephemeralPrivateKeys.add(it) }
                }
                val signingKey = keyService.getDsSigningKey(
                    iacaProfile = profile.iacaRoot,
                    dsAlgorithm = profile.issuerSigningAlgorithm,
                )
                val minted = factory.mint(
                    resolvedDraft = resolvedDraft,
                    signingKey = signingKey,
                    issuerBaseUrl = normalizedBaseUrl,
                    authenticationKey = devicePrivKey?.publicKey,
                    now = now,
                    signingProfile = profile,
                    revocationStatus = revocationStatus,
                )
                mintedList.add(minted)
                when (factory.format) {
                    is CredentialFormat.Mdoc -> {
                        val issuerSigned = Cbor.decode(minted.credential.fromBase64Url()) as CborMap
                        isoMdocList.add(
                            MpzPassIsoMdoc(
                                docType = factory.docTypeOrVct,
                                deviceKeyPrivate = devicePrivKey,
                                issuerNamespaces = IssuerNamespaces.fromDataItem(issuerSigned["nameSpaces"]),
                                issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"]),
                            )
                        )
                    }
                    is CredentialFormat.SdJwt -> {
                        sdJwtVcList.add(
                            MpzPassSdJwtVc(
                                vct = factory.docTypeOrVct,
                                deviceKeyPrivate = devicePrivKey,
                                compactSerialization = minted.credential,
                            )
                        )
                    }
                }
            }
            renderedDisplay = CardArtRenderer.render(
                configurationId = factory.configurationId,
                resolvedDraft = resolvedDraft,
                identity = identity,
                includePng = true,
            )
            val metadata = buildMpzPassMetadata(
                factory = factory,
                resolvedDraft = resolvedDraft,
                includeClaimGroups = req.includeClaimGroupsMetadata,
                includeIsoMdocClaims = req.includeIsoMdocClaimsMetadata,
                includeSdJwtVcClaims = req.includeSdJwtVcClaimsMetadata,
            )
            val mpzPass = MpzPass(
                uniqueId = passUniqueId,
                version = 0L,
                updateUrl = null,
                userAuthenticationRequired = req.userAuthenticationRequired,
                shareable = req.shareable,
                name = renderedDisplay.title,
                typeName = factory.name,
                cardArt = renderedDisplay.pngBytes?.let { ByteString(it) },
                metadata = metadata,
                isoMdoc = isoMdocList,
                sdJwtVc = sdJwtVcList,
            )
            val primaryProfile = profiles.first()
            val primaryDsKey = if (req.signPassEnvelope) {
                keyService.getDsSigningKey(
                    iacaProfile = primaryProfile.iacaRoot,
                    dsAlgorithm = primaryProfile.issuerSigningAlgorithm,
                )
            } else {
                null
            }
            val dataItem = mpzPass.toDataItem(
                signingKey = primaryDsKey,
                issuerCertificateChain = primaryDsKey?.certChain,
            )
            passBytes = Cbor.encode(dataItem).toByteArray()
        } finally {
            ephemeralPrivateKeys.forEach { key ->
                try {
                    key.close()
                } catch (_: Exception) {
                }
            }
        }

        val byteSize = passBytes.size
        val filename = buildSafeMpzPassFilename(factory.configurationId, identity?.id)
        val (token, expiresAt) = try {
            mpzPassArtifactStore.put(instanceId, filename, passBytes)
        } finally {
            passBytes.fill(0)
        }

        if (trackingStore != null && statusSvc != null) {
            val sanitizedIp = IssuedCredentialStore.sanitizeClientIp(clientIp)
            val entries = mintedList.mapIndexed { idx, minted ->
                val profile = profiles[idx]
                val slot = allocatedSlots[idx]!!
                NewIssuedCredentialEntry(
                    iacaRoot = profile.iacaRoot,
                    issuerSigningAlg = profile.issuerSigningAlgorithm.name,
                    useLegacyCoseAlg = formatKind == IssuedCredentialStore.FORMAT_MDOC &&
                        profile.useLegacyCoseAlg &&
                        profile.issuerSigningAlgorithm.curve != null,
                    digestAlg = profile.digestAlgorithm.name,
                    clientIp = sanitizedIp,
                    issuedAtEpochSeconds = minted.creation.epochSeconds,
                    expiresAtEpochSeconds = minted.expiration.epochSeconds,
                    isRefresh = false,
                    statusListId = slot.listId,
                    statusListIndex = slot.index,
                )
            }
            try {
                trackingStore.recordIssuedBatch(
                    instanceId = instanceId,
                    configurationId = factory.configurationId,
                    format = factory.format.formatId,
                    walletName = "MpzPass Download",
                    clientId = passUniqueId,
                    clientKeyThumbprint = "",
                    flowType = IssuanceSession.FLOW_MPZPASS,
                    identityId = identity?.id.orEmpty(),
                    holderName = identity?.displayName.orEmpty(),
                    cardTitle = renderedDisplay.title,
                    clientIp = sanitizedIp,
                    issuedCredentials = entries,
                    isSessionRevoked = { false },
                )
            } catch (e: CancellationException) {
                mpzPassArtifactStore.deleteByInstanceId(instanceId)
                throw e
            } catch (e: Exception) {
                mpzPassArtifactStore.deleteByInstanceId(instanceId)
                throw e
            }
        }

        return MpzPassGenerateResponseDto(
            configurationId = factory.configurationId,
            token = token,
            filename = filename,
            downloadUrl = "$normalizedBaseUrl/mpzpass/$token.mpzpass",
            byteSize = byteSize,
            credentialCount = req.credentialCount,
            keyless = effectiveKeyless,
            signedEnvelope = req.signPassEnvelope,
            expiresAtEpochSeconds = expiresAt,
        )
    }

    private fun buildSafeMpzPassFilename(configurationId: String, identityId: String?): String {
        val configSlug = configurationId.lowercase().replace(Regex("[^a-z0-9_-]"), "-").trim('-').ifEmpty { "pass" }
        val idSlug = identityId?.lowercase()?.replace(Regex("[^a-z0-9_-]"), "-")?.trim('-')?.takeIf { it.isNotEmpty() }
        val base = if (idSlug != null) "$configSlug-$idSlug" else configSlug
        return "${base.take(56)}.mpzpass"
    }

    /**
     * Renders a live personalized card art preview for `/issuer` and `/issuer/authorize` using the
     * exact same draft validation and rendering pipeline as `POST /issuer/credential`.
     */
    suspend fun renderCardArtPreview(req: CardArtPreviewRequestDto): CardArtPreviewResponseDto {
        val factory = registry.byId[req.configurationId]
            ?: throw invalidRequest("Unknown configurationId '${req.configurationId}'")
        val identity = resolveIdentityForFactory(factory, req.identityId, notFoundError = true)
        val now = clock.now()
        val baseDraft = factory.buildDraft(identity, systemOfRecordStore, now, random)
        val resolvedDraft = validateAndResolveDraft(
            baseDraft = baseDraft,
            submittedDraft = req.draft,
            systemOfRecordStore = systemOfRecordStore,
            now = now,
            recomputeDerivedAge = factory::recomputeDerivedAge,
        )
        val rendered = CardArtRenderer.render(factory.configurationId, resolvedDraft, identity)
        return CardArtPreviewResponseDto(
            title = rendered.title,
            dataUrl = rendered.dataUrl,
        )
    }

    private suspend fun extractAndVerifyProofKeys(
        json: JsonObject,
        factory: ToolsCredentialFactory,
        policy: ResolvedProofPolicy,
        expectedAud: String,
        sessionWalletName: String,
        now: Instant,
    ): List<PublicKey> {
        val proofsObj = json["proofs"] as? JsonObject
            ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Missing 'proofs' object")
        val proofType = when {
            proofsObj.containsKey("attestation") -> "attestation"
            proofsObj.containsKey("android_keystore_attestation") -> "android_keystore_attestation"
            proofsObj.containsKey("jwt") -> "jwt"
            else -> throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Unsupported proof type")
        }
        if (proofsObj.size != 1) {
            throw invalidRequest("Only a single proof type may be provided per credential request")
        }
        val proofs = proofsObj[proofType] as? JsonArray
            ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "'proofs.$proofType' must be an array")
        if (proofs.isEmpty()) {
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "'proofs.$proofType' is empty")
        }
        if (proofs.size > BATCH_SIZE) {
            throw invalidRequest("Batch size ${proofs.size} exceeds maximum of $BATCH_SIZE")
        }
        return when (proofType) {
            "attestation" -> {
                if (!policy.acceptAttestation) {
                    throw OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_proof",
                        "attestation proof is not accepted for '${factory.configurationId}'",
                    )
                }
                val keys = mutableListOf<PublicKey>()
                var expectedNonce: String? = null
                for (entry in proofs) {
                    val jwtStr = (entry as? JsonPrimitive)?.content
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Invalid attestation proof")
                    val head = parseJwtHeader(jwtStr, "Key attestation", "invalid_proof")
                    val proofAlg = (head["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Key attestation missing 'alg'")
                    if (proofAlg !in policy.proofSigningAlgorithms) {
                        throw OpenId4VciProtocolException(
                            HttpStatusCode.BadRequest,
                            "invalid_proof",
                            "Key attestation algorithm '$proofAlg' is not allowed by proof policy",
                        )
                    }
                    val body = try {
                        validateJwt(
                            jwt = jwtStr,
                            jwtName = "Key attestation",
                            publicKey = null,
                            maxValidity = 10.minutes,
                            checks = mapOf(WebTokenCheck.TYP to "key-attestation+jwt"),
                            certificateChainValidator = { chain, atTime ->
                                // Enforce same-wallet binding: key attestation cert MUST belong to sessionWalletName!
                                val matched = walletStore.verifyKeyAttestationChain(chain, sessionWalletName, atTime)
                                    ?: throw InvalidRequestException(
                                        "Key attestation certificate does not match wallet '$sessionWalletName'"
                                    )
                                matched.displayName == sessionWalletName
                            },
                            atTime = now,
                        )
                    } catch (e: InvalidRequestException) {
                        throw OpenId4VciProtocolException(
                            HttpStatusCode.BadRequest,
                            "invalid_proof",
                            e.message ?: "Invalid key attestation",
                        )
                    } catch (e: IllegalArgumentException) {
                        throw OpenId4VciProtocolException(
                            HttpStatusCode.BadRequest,
                            "invalid_proof",
                            e.message ?: "Invalid key attestation",
                        )
                    }
                    if (policy.keyAttestationKeyStorage.isNotEmpty()) {
                        val claimed = (body["key_storage"] as? JsonArray)
                            ?.mapNotNull { (it as? JsonPrimitive)?.takeIf { p -> p.isString }?.content }
                            ?.toSet()
                            .orEmpty()
                        if (claimed.intersect(policy.keyAttestationKeyStorage.toSet()).isEmpty()) {
                            throw OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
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
                            throw OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_proof",
                                "Key attestation 'user_authentication' does not meet policy requirements",
                            )
                        }
                    }
                    val nonce = (body["nonce"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Key attestation missing 'nonce'")
                    if (expectedNonce == null) {
                        expectedNonce = nonce
                        try {
                            nonceStore.consumeCredentialNonce(nonce)
                        } catch (_: ChallengeInvalidException) {
                            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_nonce", "Invalid or expired c_nonce")
                        }
                    } else if (nonce != expectedNonce) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Inconsistent c_nonce across batch")
                    }
                    val attestedKeys = body["attested_keys"] as? JsonArray
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Missing 'attested_keys'")
                    if (attestedKeys.isEmpty()) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "'attested_keys' is empty")
                    }
                    if (keys.size + attestedKeys.size > BATCH_SIZE) {
                        throw invalidRequest("Batch size ${keys.size + attestedKeys.size} exceeds maximum of $BATCH_SIZE")
                    }
                    for (k in attestedKeys) {
                        val kObj = k as? JsonObject
                            ?: throw OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_proof",
                                "Each entry in 'attested_keys' must be a JWK object",
                            )
                        val pubKey = parsePublicJwkOrThrow(kObj, "attested_keys JWK", "invalid_proof")
                        if (!isLeafKeyAllowedByProofAlgorithms(pubKey, policy.proofSigningAlgorithms)) {
                            throw OpenId4VciProtocolException(
                                HttpStatusCode.BadRequest,
                                "invalid_proof",
                                "Attested key algorithm is not allowed by proof policy",
                            )
                        }
                        keys.add(pubKey)
                    }
                }
                keys
            }
            "android_keystore_attestation" -> {
                if (!policy.acceptAndroidKeystoreAttestation) {
                    throw OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_proof",
                        "android_keystore_attestation is not accepted for '${factory.configurationId}'",
                    )
                }
                var expectedNonce: ByteString? = null
                proofs.map { proof ->
                    val chain = X509CertChain.fromX5c(proof)
                    val nonce = try {
                        validateAndroidKeyAttestation(
                            chain = chain,
                            challenge = null,
                            requireGmsAttestation = policy.androidRequireGmsAttestation,
                            requireVerifiedBootGreen = policy.androidRequireVerifiedBootGreen,
                            requireKeyMintSecurityLevel = policy.androidKeyMintSecurityLevel,
                            requireAppSignatureCertificateDigests = emptySet(),
                            requireAppPackages = emptySet(),
                            validateAt = now,
                        )
                    } catch (e: IllegalStateException) {
                        throw OpenId4VciProtocolException(
                            HttpStatusCode.BadRequest,
                            "invalid_proof",
                            e.message ?: "Invalid Android Key Attestation",
                        )
                    }
                    val pubKey = chain.certificates.first().publicKey
                    if (!isLeafKeyAllowedByProofAlgorithms(pubKey, policy.proofSigningAlgorithms)) {
                        throw OpenId4VciProtocolException(
                            HttpStatusCode.BadRequest,
                            "invalid_proof",
                            "Attested Android Keystore key algorithm is not allowed by proof policy",
                        )
                    }
                    if (expectedNonce == null) {
                        expectedNonce = nonce
                        try {
                            nonceStore.consumeCredentialNonce(nonce.toByteArray().decodeToString())
                        } catch (_: ChallengeInvalidException) {
                            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_nonce", "Invalid or expired c_nonce")
                        }
                    } else if (nonce != expectedNonce) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Inconsistent c_nonce across batch")
                    }
                    pubKey
                }
            }
            "jwt" -> {
                if (!policy.acceptJwt) {
                    throw OpenId4VciProtocolException(
                        HttpStatusCode.BadRequest,
                        "invalid_proof",
                        "jwt proof is not accepted for '${factory.configurationId}'",
                    )
                }
                var expectedNonce: String? = null
                proofs.map { proof ->
                    val jwt = (proof as? JsonPrimitive)?.content
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Invalid jwt proof")
                    val head = parseAndValidatePinnedJwtHeader(
                        jwt = jwt,
                        jwtName = "jwt proof",
                        rejectKid = true,
                        errorCode = "invalid_proof",
                    )
                    val proofAlg = (head["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Proof JWT missing 'alg'")
                    if (proofAlg !in policy.proofSigningAlgorithms) {
                        throw OpenId4VciProtocolException(
                            HttpStatusCode.BadRequest,
                            "invalid_proof",
                            "Proof JWT algorithm '$proofAlg' is not allowed by proof policy",
                        )
                    }
                    val jwk = head["jwk"] as? JsonObject
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Missing 'jwk' in proof header")
                    val pubKey = parsePublicJwkOrThrow(jwk, "proof JWK", "invalid_proof")
                    if (!isLeafKeyAllowedByProofAlgorithms(pubKey, policy.proofSigningAlgorithms)) {
                        throw OpenId4VciProtocolException(
                            HttpStatusCode.BadRequest,
                            "invalid_proof",
                            "Proof key algorithm is not allowed by proof policy",
                        )
                    }
                    val body = try {
                        validateJwt(
                            jwt = jwt,
                            jwtName = "Proof of Possession",
                            publicKey = pubKey,
                            maxValidity = 10.minutes,
                            checks = mapOf(
                                WebTokenCheck.TYP to "openid4vci-proof+jwt",
                                WebTokenCheck.AUD to expectedAud,
                            ),
                            atTime = now,
                        )
                    } catch (e: InvalidRequestException) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", e.message ?: "Invalid proof JWT")
                    } catch (e: IllegalArgumentException) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", e.message ?: "Invalid proof JWT")
                    }
                    val nonce = (body["nonce"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                        ?: throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Proof JWT missing 'nonce'")
                    if (expectedNonce == null) {
                        expectedNonce = nonce
                        try {
                            nonceStore.consumeCredentialNonce(nonce)
                        } catch (_: ChallengeInvalidException) {
                            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_nonce", "Invalid or expired c_nonce")
                        }
                    } else if (nonce != expectedNonce) {
                        throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Inconsistent c_nonce across batch")
                    }
                    pubKey
                }
            }
            else -> throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_proof", "Unsupported proof type")
        }
    }

    private suspend fun validateWalletAttestation(
        request: ApplicationRequest,
        clientId: String,
    ): Pair<TrustedWalletRecord, PublicKey> {
        val jwt = request.headers["OAuth-Client-Attestation"]
            ?: throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                "Missing OAuth-Client-Attestation header",
            )
        var matchedWallet: TrustedWalletRecord? = null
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
                    val found = walletStore.verifyWalletAttestationChain(chain, atTime)
                        ?: throw InvalidRequestException("Wallet attestation certificate is not registered or invalid")
                    matchedWallet = found
                    true
                },
                atTime = now,
            )
        } catch (e: InvalidRequestException) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                e.message ?: "Invalid client attestation",
            )
        } catch (e: IllegalArgumentException) {
            val msg = if (e.cause is SignatureVerificationException) "Invalid client attestation signature" else e.message
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                msg ?: "Invalid client attestation",
            )
        }
        val wallet = matchedWallet
            ?: throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                "Client Attestation must include 'x5c' chained to a registered wallet certificate",
            )
        val cnfJwk = (body["cnf"] as? JsonObject)?.get("jwk") as? JsonObject
            ?: throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                "Client Attestation missing 'cnf.jwk'",
            )
        return wallet to parsePublicJwkOrThrow(cnfJwk, "client attestation cnf.jwk", "invalid_client_attestation")
    }

    private suspend fun validateWalletAttestationPoP(
        request: ApplicationRequest,
        clientId: String,
        attestationKey: PublicKey,
        expectedAud: String = normalizedBaseUrl,
    ) {
        val popJwt = request.headers["OAuth-Client-Attestation-PoP"]
            ?: throw invalidRequest("Missing OAuth-Client-Attestation-PoP header")
        parseAndValidatePinnedJwtHeader(
            jwt = popJwt,
            jwtName = "Client Attestation PoP",
            rejectKid = false,
            errorCode = "invalid_client_attestation",
        )
        val now = clock.now()
        val body = try {
            validateJwt(
                jwt = popJwt,
                jwtName = "Client Attestation PoP",
                publicKey = attestationKey,
                maxValidity = 10.minutes,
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
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                e.message ?: "Invalid client attestation PoP",
            )
        } catch (e: IllegalArgumentException) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                e.message ?: "Invalid client attestation PoP",
            )
        }
        val jti = (body["jti"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw invalidRequest("Client Attestation PoP missing 'jti'")
        val exp = (body["exp"] as? JsonPrimitive)?.content?.toLongOrNull()?.let { Instant.fromEpochSeconds(it) }
            ?: (now + 10.minutes)
        try {
            nonceStore.recordJti("client_att_pop:$clientId", jti, exp)
        } catch (e: IllegalArgumentException) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                "invalid_client_attestation",
                e.message ?: "Replayed client attestation PoP jti",
            )
        }
    }

    private suspend fun validateDPoP(
        request: ApplicationRequest,
        publicKey: PublicKey,
        clientId: String,
        expectedHtu: String,
        accessToken: String?,
        isResourceServer: Boolean,
        initial: Boolean,
    ) {
        val dpop = request.headers["DPoP"]
            ?: throw invalidRequest("DPoP header is required")
        val dpopHeader = parseAndValidatePinnedJwtHeader(
            jwt = dpop,
            jwtName = "DPoP JWT",
            rejectKid = false,
            errorCode = "invalid_request",
        )
        if (dpopHeader.containsKey("jwk")) {
            val jwkObj = dpopHeader["jwk"] as? JsonObject
                ?: throw invalidRequest("DPoP JWT header 'jwk' must be a JSON object")
            parsePublicJwkOrThrow(jwkObj, "DPoP JWK", "invalid_request")
        }
        val now = clock.now()
        val nonceValidator: suspend (String) -> Unit = if (isResourceServer) {
            nonceStore::consumeRsDPoPNonce
        } else {
            nonceStore::consumeAsDPoPNonce
        }
        val checks = buildMap {
            put(WebTokenCheck.TYP, "dpop+jwt")
            put(WebTokenCheck.HTM, request.local.method.value)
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
                maxValidity = 10.minutes,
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
            ?: (now + 10.minutes)
        nonceStore.recordJti("dpop:$clientId", jti, exp)
    }

    private fun effectiveIssuerUrl(profileSlug: String?): String =
        if (profileSlug == null) normalizedBaseUrl else "$normalizedBaseUrl/p/$profileSlug"

    private fun decodeProfileSlugOrThrow(slug: String): ResolvedProofPolicy = try {
        ProofPolicyCodec.decode(slug)
    } catch (e: IllegalArgumentException) {
        throw invalidRequest(e.message ?: "Invalid proof profile slug")
    }

    private fun resolveSessionPolicy(
        factory: ToolsCredentialFactory,
        session: IssuanceSession,
    ): ResolvedProofPolicy {
        val slugPolicy = session.proofProfileSlug?.let { decodeProfileSlugOrThrow(it) }
        val storedPolicy = session.proofPolicy?.let {
            validateAndResolveProofPolicy(factory.supportsKeyless, factory.defaultKeyless, it)
        }
        if (slugPolicy != null && storedPolicy != null && slugPolicy != storedPolicy) {
            throw invalidRequest("Session proof policy does not match proof profile slug")
        }
        val effective = slugPolicy ?: storedPolicy ?: factory.defaultProofPolicy
        if (effective.keyless && !factory.supportsKeyless) {
            throw invalidRequest("Keyless proof profile is not supported for '${factory.configurationId}'")
        }
        return effective
    }

    private fun parsePublicJwkOrThrow(
        jwk: JsonObject,
        label: String,
        errorCode: String,
    ): PublicKey {
        val forbidden = jwk.keys.firstOrNull { it in FORBIDDEN_PRIVATE_JWK_MEMBERS }
        if (forbidden != null) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                errorCode,
                "$label must not contain private key parameter '$forbidden'",
            )
        }
        return try {
            PublicKey.fromJwk(jwk)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.BadRequest,
                errorCode,
                "Invalid $label: ${e.message}",
            )
        }
    }

    private fun parseJwtHeader(
        jwt: String,
        jwtName: String,
        errorCode: String,
    ): JsonObject {
        val parts = jwt.split('.')
        if (parts.size != 3) {
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, errorCode, "Malformed $jwtName")
        }
        return try {
            Json.parseToJsonElementBounded(parts[0].fromBase64Url().toByteArray().decodeToString()).jsonObject
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, errorCode, "Malformed $jwtName header")
        }
    }

    private fun parseAndValidatePinnedJwtHeader(
        jwt: String,
        jwtName: String,
        rejectKid: Boolean,
        errorCode: String,
    ): JsonObject {
        val header = parseJwtHeader(jwt, jwtName, errorCode)
        // Reject x5c alongside pinned public keys to prevent validateJwt() from switching verification
        // to an x5c leaf key while binding credentials/sessions to the caller-supplied publicKey/jwk.
        if (header.containsKey("x5c")) {
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, errorCode, "$jwtName must not include 'x5c'")
        }
        if (rejectKid && header.containsKey("kid")) {
            throw OpenId4VciProtocolException(HttpStatusCode.BadRequest, errorCode, "$jwtName must not include 'kid' with 'jwk'")
        }
        return header
    }

    private fun extractClientIdFromAttestationHeader(request: ApplicationRequest): String? {
        val jwt = request.headers["OAuth-Client-Attestation"] ?: return null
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

    private fun extractInitialDPoPKey(request: ApplicationRequest): PublicKey? {
        val dpopJwt = request.headers["DPoP"] ?: return null
        val parts = dpopJwt.split('.')
        if (parts.size != 3) {
            throw invalidRequest("Malformed DPoP JWT")
        }
        val header = try {
            Json.parseToJsonElementBounded(parts[0].fromBase64Url().toByteArray().decodeToString()).jsonObject
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw invalidRequest("Malformed DPoP JWT header")
        }
        val jwk = header["jwk"] as? JsonObject
            ?: throw invalidRequest("DPoP JWT header missing 'jwk'")
        return parsePublicJwkOrThrow(jwk, "DPoP JWK", "invalid_request")
    }

    private fun extractDPoPAccessToken(request: ApplicationRequest): String {
        val auth = request.headers["Authorization"]
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Missing Authorization header")
        if (!auth.startsWith("DPoP ", ignoreCase = true)) {
            throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "DPoP Authorization header required")
        }
        return auth.substring(5).trim().takeIf { it.isNotEmpty() }
            ?: throw OpenId4VciProtocolException(HttpStatusCode.Unauthorized, "invalid_token", "Empty DPoP access token")
    }

    private suspend fun respondNewAttestationChallenge(): ProtocolHttpResponse {
        val dpopNonce = nonceStore.issueAsDPoPNonce()
        val challenge = nonceStore.issueAttestationChallenge()
        return ProtocolHttpResponse(
            status = HttpStatusCode.BadRequest,
            body = buildJsonObject {
                put("error", "use_attestation_challenge")
            }.toString(),
            headers = mapOf(
                "DPoP-Nonce" to dpopNonce,
                "OAuth-Client-Attestation-Challenge" to challenge,
            ),
        )
    }

    private suspend fun respondNewDPoPNonce(isResourceServer: Boolean): ProtocolHttpResponse {
        val dpopNonce = if (isResourceServer) nonceStore.issueRsDPoPNonce() else nonceStore.issueAsDPoPNonce()
        val headers = mutableMapOf(
            "DPoP-Nonce" to dpopNonce,
            "WWW-Authenticate" to "DPoP error=\"use_dpop_nonce\"",
        )
        if (!isResourceServer) {
            headers["OAuth-Client-Attestation-Challenge"] = nonceStore.issueAttestationChallenge()
        }
        return ProtocolHttpResponse(
            status = HttpStatusCode.Unauthorized,
            body = buildJsonObject {
                put("error", "use_dpop_nonce")
                put("error_description", "Use fresh DPoP nonce")
            }.toString(),
            headers = headers,
        )
    }

    private suspend fun resolveParSession(requestUri: String): IssuanceSession {
        if (!requestUri.startsWith(OAUTH_REQUEST_URI_PREFIX)) {
            throw invalidRequest("Invalid 'request_uri' prefix")
        }
        val code = requestUri.removePrefix(OAUTH_REQUEST_URI_PREFIX)
        val sessionId = try {
            keyService.decryptOpaque(OpaqueCodeType.PAR_CODE, code)
        } catch (e: IllegalArgumentException) {
            throw invalidRequest(e.message ?: "Invalid or expired request_uri")
        }
        return sessionStore.getSession(sessionId)
            ?: throw invalidRequest("Authorization session not found or expired")
    }

    private fun resolveScopeAndConfigurationId(parameters: Parameters): Pair<String, String> {
        val authDetailsRaw = parameters["authorization_details"]
        val configId = if (authDetailsRaw != null) {
            val arr = try {
                Json.parseToJsonElementBounded(authDetailsRaw) as? JsonArray
                    ?: throw invalidRequest("'authorization_details' must be a JSON array")
            } catch (e: CancellationException) {
                throw e
            } catch (e: OpenId4VciProtocolException) {
                throw e
            } catch (e: Exception) {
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
            (item["credential_configuration_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw invalidRequest("Missing 'credential_configuration_id' in authorization_details")
        } else {
            val scopeParam = parameters["scope"]
                ?: throw invalidRequest("Either 'authorization_details' or 'scope' must be supplied")
            val match = registry.factories.firstOrNull { it.scope == scopeParam }
                ?: throw invalidRequest("Unsupported scope '$scopeParam'")
            match.configurationId
        }
        val factory = registry.byId[configId]
            ?: throw invalidRequest("Unsupported credential_configuration_id '$configId'")
        return factory.scope to factory.configurationId
    }

    private suspend fun resolveIdentityForFactory(
        factory: ToolsCredentialFactory,
        rawIdentityId: String?,
        notFoundError: Boolean = false,
    ): IdentityRecord? {
        val trimmed = rawIdentityId?.trim()?.takeIf { it.isNotEmpty() }
        if (trimmed == null) {
            if (!factory.requiresIdentity) {
                return null
            }
            throw invalidRequest("identity_id is required for '${factory.configurationId}'")
        }
        return systemOfRecordStore.getIdentity(trimmed) ?: if (notFoundError) {
            throw OpenId4VciProtocolException(
                HttpStatusCode.NotFound,
                "not_found",
                "Unknown identity_id '$trimmed'",
            )
        } else {
            throw invalidRequest("Unknown identity '$trimmed'")
        }
    }

    private fun sanitizeDraftForStorage(
        resolved: ResolvedCredentialDraft,
        identityId: String?,
    ): CredentialClaimsDraft {
        if (identityId.isNullOrBlank()) {
            return resolved.base
        }
        // Keep previewUrl and unmodifiedRef for identity portraits; keep rawBase64 for uploaded images
        // so minting at /credential reproduces the exact customized bytes (including raw JP2).
        return resolved.base.copy(
            groups = resolved.base.groups.map { group ->
                group.copy(
                    fields = group.fields.map { field ->
                        val ref = field.imageValue?.unmodifiedRef
                        if (field.type == "image" &&
                            (ref == "identity_portrait:$identityId" || ref == "identity_signature:$identityId")
                        ) {
                            field.copy(imageValue = field.imageValue.copy(rawBase64 = null))
                        } else {
                            field
                        }
                    }
                )
            }
        )
    }

    companion object {
        private val logger = LoggerFactory.getLogger(OpenId4VciService::class.java)
        const val OAUTH_REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:"
        const val PRE_AUTHORIZED_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        const val WALLET_ONBOARDING_ISSUE_URL = "https://github.com/openwallet-foundation/multipaz/issues/new"
        const val BATCH_SIZE = 12
        private val PAR_TIMEOUT = 5.minutes
        private val PREAUTH_OFFER_TTL = 20.hours
        private val REFRESH_TOKEN_TTL = 365.days
        private val SCHEME_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9+.-]{1,63}$")
        private val FORBIDDEN_REDIRECT_SCHEMES = setOf("javascript", "data", "vbscript", "file", "blob")
        private const val NUMERIC_ALPHABET = "0123456789"
        private const val ALPHANUMERIC_ALPHABET = "23456789ABCDEFGHJKLMNPRSTUVWXYZ"

        private fun invalidRequest(message: String): OpenId4VciProtocolException =
            OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_request", message)

        internal fun validateRedirectUri(raw: String): String {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed.length > 2048 || '#' in trimmed ||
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

        private val FORBIDDEN_PRIVATE_JWK_MEMBERS = setOf(
            "d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv", "seed",
        )

        private fun validateOfferScheme(raw: String): String {
            val cleaned = raw.trim().removeSuffix("://").removeSuffix(":")
            if (!SCHEME_REGEX.matches(cleaned) || cleaned.lowercase() in FORBIDDEN_REDIRECT_SCHEMES) {
                throw invalidRequest("Invalid offer URI scheme '$raw'")
            }
            return cleaned
        }

        private fun parseTxKind(txKind: String, txPrompt: String?): Triple<Boolean, Int, String>? {
            val kind = txKind.trim().lowercase()
            if (kind == "none" || kind.isEmpty()) return null
            val isNumeric = when {
                kind.startsWith("n") -> true
                kind.startsWith("a") -> false
                else -> throw invalidRequest("Invalid txKind '$txKind'")
            }
            val len = kind.substring(1).toIntOrNull()
                ?: throw invalidRequest("Invalid txKind length in '$txKind'")
            if (len !in 4..8) {
                throw invalidRequest("Transaction code length must be between 4 and 8")
            }
            val prompt = txPrompt?.trim()?.takeIf { it.isNotEmpty() }?.take(120) ?: "Transaction Code"
            return Triple(isNumeric, len, prompt)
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
                "${k.encodeURLParameter()}=${v.encodeURLParameter()}"
            }
            return "$redirectUri$sep$query"
        }
    }
}
