@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.issuer.openid4vci.CredentialDisplayOverride
import org.multipaz.issuer.openid4vci.CredentialMintRequest
import org.multipaz.issuer.openid4vci.CredentialMintResult
import org.multipaz.issuer.openid4vci.IssuanceSessionStore
import org.multipaz.issuer.openid4vci.IssuerDisplayMetadata
import org.multipaz.issuer.openid4vci.IssuerNonceStore
import org.multipaz.issuer.openid4vci.OpenId4VciCredentialConfiguration
import org.multipaz.issuer.openid4vci.OpenId4VciException
import org.multipaz.issuer.openid4vci.OpenId4VciServer
import org.multipaz.issuer.openid4vci.PreAuthorizedOfferRequest
import org.multipaz.issuer.openid4vci.PreAuthorizedTxCodeSpec
import org.multipaz.issuer.openid4vci.ProofPolicyResolver
import org.multipaz.issuer.identifierlist.IdentifierListService
import org.multipaz.issuer.identifierlist.IdentifierListSigner
import org.multipaz.issuer.statuslist.StatusListService
import org.multipaz.issuer.statuslist.StatusListSigner
import org.multipaz.mdoc.issuersigned.IssuerNamespaces
import org.multipaz.mpzpass.MpzPass
import org.multipaz.mpzpass.MpzPassIsoMdoc
import org.multipaz.mpzpass.MpzPassSdJwtVc
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.revocation.RevocationStatus
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.slf4j.LoggerFactory
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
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

@Serializable
private data class SessionAppData(
    @SerialName("identity_id") val identityId: String? = null,
    @SerialName("custom_draft") val customDraft: CredentialClaimsDraft? = null,
)

/**
 * `multipaz-tools/server` facade over `:multipaz-issuer`'s [OpenId4VciServer] and
 * [StatusListService], adding System of Record integration, draft customization, dynamic card art,
 * `.mpzpass` generation, and `/admin` issued-credential tracking.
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

    /** Decoupled ISO Identifier List service backing `GET /issuer/identifier-list/{listId}`, or `null` when tracking is disabled. */
    val identifierListService: IdentifierListService? = issuedCredentialStore?.let { store ->
        IdentifierListService(
            baseUrl = normalizedBaseUrl,
            signer = IdentifierListSigner { groupKey ->
                val profile = IacaRootProfile.fromId(groupKey)
                    ?: error("Unknown IACA root '$groupKey' on identifier list")
                keyService.getDsSigningKey(
                    iacaProfile = profile,
                    dsAlgorithm = profile.defaultDsAlgorithm,
                )
            },
            store = store.identifierListStore,
            clock = clock,
            aggregationUriProvider = { groupKey ->
                "$normalizedBaseUrl/status-list/aggregation/$groupKey"
            },
        )
    }

    /** Decoupled status-list token service backing `GET /issuer/status-list/{listId}`, or `null` when tracking is disabled. */
    val statusListService: StatusListService? = issuedCredentialStore?.let { store ->
        StatusListService(
            baseUrl = normalizedBaseUrl,
            signer = StatusListSigner { groupKey ->
                val profile = IacaRootProfile.fromId(groupKey)
                    ?: error("Unknown IACA root '$groupKey' on status list")
                keyService.getDsSigningKey(
                    iacaProfile = profile,
                    dsAlgorithm = profile.defaultDsAlgorithm,
                )
            },
            store = store.statusListStore,
            clock = clock,
            extraListUrisProvider = { groupKey ->
                identifierListService?.listIdentifierListUrisForGroup(groupKey).orEmpty()
            },
        )
    }

    /** Core reusable OpenID4VCI 1.0 protocol engine from `:multipaz-issuer`. */
    val openId4VciServer: OpenId4VciServer = run {
        val mdocCoseAlgs = IssuerCryptoCatalog.supportedMdocCoseAlgIds().map { JsonPrimitive(it) }
        val sdJwtJoseAlgs = IssuerCryptoCatalog.supportedSdJwtJoseAlgs().map { JsonPrimitive(it) }
        val configs = registry.factories.map { factory ->
            OpenId4VciCredentialConfiguration(
                configurationId = factory.configurationId,
                scope = factory.scope,
                format = factory.format,
                displayName = factory.name,
                displayLocale = "en-US",
                logoUri = "$normalizedBaseUrl/assets/${factory.logoAsset}",
                supportsKeyless = factory.supportsKeyless,
                defaultProofPolicy = factory.defaultProofPolicy.toLibraryPolicy(),
                cryptographicBindingMethods = listOf(factory.keyBoundBindingMethod),
                credentialSigningAlgValues = if (factory.format is CredentialFormat.Mdoc) {
                    mdocCoseAlgs
                } else {
                    sdJwtJoseAlgs
                },
            )
        }
        OpenId4VciServer(
            issuerBaseUrl = normalizedBaseUrl,
            display = listOf(
                IssuerDisplayMetadata(
                    name = "Multipaz Tools OpenID4VCI Issuer",
                    locale = "en-US",
                    logoUri = "$normalizedBaseUrl/assets/logo.png",
                )
            ),
            configurations = configs,
            walletTrustVerifier = walletStore,
            credentialMinter = { req -> mintOpenId4VciBatch(req) },
            tokenCipher = keyService.tokenCipher,
            sessionStore = sessionStore,
            nonceStore = nonceStore,
            proofPolicyResolver = ProofPolicyResolver { slug ->
                ProofPolicyCodec.decode(slug).toLibraryPolicy()
            },
            batchSize = BATCH_SIZE,
            dpopSigningAlgorithms = ToolsCredentialFactory.DEFAULT_PROOF_SIGNING_ALGORITHMS,
            clientAttestationSigningAlgorithms = ToolsCredentialFactory.DEFAULT_PROOF_SIGNING_ALGORITHMS,
            clientAttestationPopSigningAlgorithms = ToolsCredentialFactory.DEFAULT_PROOF_SIGNING_ALGORITHMS,
            clock = clock,
            random = random,
        )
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
            credentialIssuerMetadataUrl = openId4VciServer.credentialIssuerMetadataUrl,
            oauthAuthorizationServerMetadataUrl = openId4VciServer.oauthAuthorizationServerMetadataUrl,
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
    fun buildCredentialIssuerMetadata(profileSlug: String? = null): JsonObject = try {
        openId4VciServer.buildCredentialIssuerMetadata(profileSlug)
    } catch (e: OpenId4VciException) {
        throw e.toProtocolException()
    }

    /**
     * Builds `/.well-known/oauth-authorization-server/issuer` or the scoped variant under
     * `/issuer/p/{profileSlug}`.
     */
    fun buildOauthAuthorizationServerMetadata(profileSlug: String? = null): JsonObject = try {
        openId4VciServer.buildOauthAuthorizationServerMetadata(profileSlug)
    } catch (e: OpenId4VciException) {
        throw e.toProtocolException()
    }

    /**
     * Resolves an active Authorization Code session for `/issuer/authorize`.
     */
    suspend fun getAuthorizeSessionInfo(requestUri: String): AuthorizeSessionInfoDto {
        val pending = try {
            openId4VciServer.getPendingAuthorization(requestUri)
        } catch (e: OpenId4VciException) {
            throw e.toProtocolException()
        }
        val factory = registry.byId[pending.configuration.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${pending.configuration.configurationId}'")
        return AuthorizeSessionInfoDto(
            requestUri = pending.requestUri,
            configurationId = pending.configuration.configurationId,
            credentialName = factory.name,
            format = factory.format.formatId,
            docTypeOrVct = factory.docTypeOrVct,
            scope = pending.session.scope,
            clientId = pending.session.clientId.orEmpty(),
            walletName = pending.session.walletDisplayName.orEmpty(),
            redirectHost = pending.redirectHost,
            requiresIdentity = factory.requiresIdentity,
            proofPolicy = pending.effectiveProofPolicy.toResolvedProofPolicy().toDto(),
            proofProfileSlug = pending.session.proofProfileSlug,
            expiresAtEpochSeconds = pending.session.expiresAtEpochSeconds,
        )
    }

    /**
     * Records user approval (with optional customized draft) or denial on `/issuer/authorize`
     * and returns the OAuth `redirect_uri` with RFC 9207 `iss` parameter.
     */
    suspend fun submitAuthorizeDecision(req: AuthorizeDecisionRequestDto): AuthorizeDecisionResponseDto {
        val pending = try {
            openId4VciServer.getPendingAuthorization(req.requestUri)
        } catch (e: OpenId4VciException) {
            throw e.toProtocolException()
        }
        if (pending.session.authorizedAtEpochSeconds != null) {
            throw invalidRequest("Authorization session has already been completed")
        }
        if (!req.approved) {
            val redirectUrl = try {
                openId4VciServer.denyAuthorization(req.requestUri)
            } catch (e: OpenId4VciException) {
                throw e.toProtocolException()
            }
            return AuthorizeDecisionResponseDto(redirectUrl = redirectUrl)
        }
        val factory = registry.byId[pending.configuration.configurationId]
            ?: throw invalidRequest("Unknown credential configuration '${pending.configuration.configurationId}'")
        val sessionPolicy = pending.effectiveProofPolicy.toResolvedProofPolicy()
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
        val appDataJson = appJson.encodeToJsonElement(
            SessionAppData(
                identityId = identity?.id,
                customDraft = sanitizeDraftForStorage(resolvedDraft, identity?.id),
            )
        ) as JsonObject
        val redirectUrl = try {
            openId4VciServer.approveAuthorization(req.requestUri, appDataJson)
        } catch (e: OpenId4VciException) {
            throw e.toProtocolException()
        }
        return AuthorizeDecisionResponseDto(redirectUrl = redirectUrl)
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
        val identity = resolveIdentityForFactory(factory, req.identityId)
        val txSpec = parseTxKind(req.txKind, req.txPrompt)?.let { (isNumeric, len, prompt) ->
            PreAuthorizedTxCodeSpec(numeric = isNumeric, length = len, description = prompt)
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
        val appDataJson = appJson.encodeToJsonElement(
            SessionAppData(
                identityId = identity?.id,
                customDraft = sanitizeDraftForStorage(resolvedDraft, identity?.id),
            )
        ) as JsonObject
        val result = try {
            openId4VciServer.createPreAuthorizedOffer(
                PreAuthorizedOfferRequest(
                    configurationId = factory.configurationId,
                    applicationData = appDataJson,
                    txCodeSpec = txSpec,
                    urlScheme = req.urlScheme,
                    proofPolicy = resolvedPolicy.toLibraryPolicy(),
                    profileSlug = profileSlug,
                    expiresIn = PREAUTH_OFFER_TTL,
                )
            )
        } catch (e: OpenId4VciException) {
            throw e.toProtocolException()
        }
        return PreauthorizedOfferResponseDto(
            configurationId = result.configurationId,
            offerUri = result.offerUri,
            offerJson = result.offerJson,
            txCode = result.txCode,
            txPrompt = result.txCodeDescription,
            expiresAtEpochSeconds = result.expiresAtEpochSeconds,
        )
    }

    private suspend fun mintOpenId4VciBatch(req: CredentialMintRequest): CredentialMintResult {
        val configId = req.configuration.configurationId
        val factory = registry.byId[configId]
            ?: throw OpenId4VciException(400, "unsupported_credential_type", "Unsupported credential configuration '$configId'")
        val appData = req.session.applicationData?.let {
            appJson.decodeFromJsonElement<SessionAppData>(it)
        } ?: SessionAppData()
        val effectivePolicy = req.proofPolicy.toResolvedProofPolicy()
        val identity = resolveIdentityForFactoryOrVci(factory, appData.identityId)
        val baseDraft = factory.buildDraft(
            identity = identity,
            systemOfRecordStore = systemOfRecordStore,
            now = req.now,
            random = random,
            proofPolicyOverride = effectivePolicy,
        )
        val resolvedDraft = validateAndResolveDraft(
            baseDraft = baseDraft,
            submittedDraft = appData.customDraft?.copy(proofPolicy = effectivePolicy.toDto()),
            systemOfRecordStore = systemOfRecordStore,
            now = req.now,
            recomputeDerivedAge = factory::recomputeDerivedAge,
        )
        val formatKind = if (factory.format is CredentialFormat.Mdoc) {
            IssuedCredentialStore.FORMAT_MDOC
        } else {
            IssuedCredentialStore.FORMAT_SDJWT
        }
        val profiles = req.authenticationKeys.indices.map { idx ->
            resolvedDraft.cryptoOptions.profileForIndex(req.startCredentialIndex + idx.toLong())
        }
        val trackingStore = issuedCredentialStore
        val statusSvc = statusListService
        val idListSvc = identifierListService
        val revOpts = resolvedDraft.revocationOptions
        val allocatedStatusSlots: List<AllocatedStatusSlot?> =
            if (revOpts.useStatusList && trackingStore != null && statusSvc != null) {
                trackingStore.allocateSlots(profiles.map { it.iacaRoot to formatKind })
            } else {
                List(req.authenticationKeys.size) { null }
            }
        val allocatedIdSlots: List<AllocatedIdentifierSlot?> =
            if (revOpts.useIdentifierList && formatKind == IssuedCredentialStore.FORMAT_MDOC &&
                trackingStore != null && idListSvc != null
            ) {
                trackingStore.allocateIdentifierSlots(profiles.map { it.iacaRoot })
            } else {
                List(req.authenticationKeys.size) { null }
            }
        val mintedList = req.authenticationKeys.mapIndexed { idx, key ->
            val profile = profiles[idx]
            val revocationStatus = buildRevocationStatus(
                statusSlot = allocatedStatusSlots[idx],
                statusService = statusSvc,
                identifierSlot = allocatedIdSlots[idx],
                identifierService = idListSvc,
            )
            val signingKey = keyService.getDsSigningKey(
                iacaProfile = profile.iacaRoot,
                dsAlgorithm = profile.issuerSigningAlgorithm,
            )
            factory.mint(
                resolvedDraft = resolvedDraft,
                signingKey = signingKey,
                issuerBaseUrl = normalizedBaseUrl,
                authenticationKey = key,
                now = req.now,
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
        if (trackingStore != null) {
            val clientKeyThumbprint = req.session.clientAttestationJwk?.let { jwkStr ->
                PublicKey.fromJwk(Json.parseToJsonElementBounded(jwkStr).jsonObject)
                    .toJwkThumbprint(Algorithm.SHA256)
                    .toBase64Url()
            }.orEmpty()
            val sanitizedIp = IssuedCredentialStore.sanitizeClientIp(req.clientIp)
            val entries = mintedList.mapIndexed { idx, minted ->
                val profile = profiles[idx]
                val statusSlot = allocatedStatusSlots[idx]
                val idSlot = allocatedIdSlots[idx]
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
                    isRefresh = req.isRefresh,
                    statusListId = statusSlot?.listId,
                    statusListIndex = statusSlot?.index,
                    identifierListId = idSlot?.listId,
                    identifierListIdentifierHex = idSlot?.identifier?.toHex(),
                )
            }
            try {
                trackingStore.recordIssuedBatch(
                    instanceId = req.session.id,
                    configurationId = configId,
                    format = factory.format.formatId,
                    walletName = req.session.walletDisplayName.orEmpty(),
                    clientId = req.session.clientId.orEmpty(),
                    clientKeyThumbprint = clientKeyThumbprint,
                    flowType = req.session.flowType,
                    identityId = identity?.id.orEmpty(),
                    holderName = identity?.displayName.orEmpty(),
                    cardTitle = renderedDisplay?.title ?: factory.name,
                    clientIp = sanitizedIp,
                    issuedCredentials = entries,
                    isSessionRevoked = { sessionStore.getSession(req.session.id)?.revoked != false },
                )
            } catch (_: WalletInstanceRevokedException) {
                throw OpenId4VciException(401, "invalid_token", "Issuance session has been revoked")
            }
        }
        return CredentialMintResult(
            credentials = mintedList.map { it.credential },
            displayOverride = renderedDisplay?.let {
                listOf(CredentialDisplayOverride(name = it.title, locale = "en-US", logoUri = it.dataUrl))
            }.orEmpty(),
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
        val idListSvc = identifierListService
        val revOpts = resolvedDraft.revocationOptions
        val allocatedStatusSlots: List<AllocatedStatusSlot?> =
            if (revOpts.useStatusList && trackingStore != null && statusSvc != null) {
                trackingStore.allocateSlots(profiles.map { it.iacaRoot to formatKind })
            } else {
                List(req.credentialCount) { null }
            }
        val allocatedIdSlots: List<AllocatedIdentifierSlot?> =
            if (revOpts.useIdentifierList && formatKind == IssuedCredentialStore.FORMAT_MDOC &&
                trackingStore != null && idListSvc != null
            ) {
                trackingStore.allocateIdentifierSlots(profiles.map { it.iacaRoot })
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
                val revocationStatus = buildRevocationStatus(
                    statusSlot = allocatedStatusSlots[idx],
                    statusService = statusSvc,
                    identifierSlot = allocatedIdSlots[idx],
                    identifierService = idListSvc,
                )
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

        if (trackingStore != null) {
            val sanitizedIp = IssuedCredentialStore.sanitizeClientIp(clientIp)
            val entries = mintedList.mapIndexed { idx, minted ->
                val profile = profiles[idx]
                val statusSlot = allocatedStatusSlots[idx]
                val idSlot = allocatedIdSlots[idx]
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
                    statusListId = statusSlot?.listId,
                    statusListIndex = statusSlot?.index,
                    identifierListId = idSlot?.listId,
                    identifierListIdentifierHex = idSlot?.identifier?.toHex(),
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
                    flowType = FLOW_MPZPASS,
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

    private fun buildSafeMpzPassFilename(configurationId: String, identityId: String?): String {
        val configSlug = configurationId.lowercase().replace(Regex("[^a-z0-9_-]"), "-").trim('-').ifEmpty { "pass" }
        val idSlug = identityId?.lowercase()?.replace(Regex("[^a-z0-9_-]"), "-")?.trim('-')?.takeIf { it.isNotEmpty() }
        val base = if (idSlug != null) "$configSlug-$idSlug" else configSlug
        return "${base.take(56)}.mpzpass"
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

    private suspend fun resolveIdentityForFactoryOrVci(
        factory: ToolsCredentialFactory,
        rawIdentityId: String?,
    ): IdentityRecord? = try {
        resolveIdentityForFactory(factory, rawIdentityId)
    } catch (e: OpenId4VciProtocolException) {
        throw OpenId4VciException(e.status.value, e.error, e.description)
    }

    private fun sanitizeDraftForStorage(
        resolved: ResolvedCredentialDraft,
        identityId: String?,
    ): CredentialClaimsDraft {
        if (identityId.isNullOrBlank()) {
            return resolved.base
        }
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
        private val appJson = Json { ignoreUnknownKeys = true }
        const val OAUTH_REQUEST_URI_PREFIX = "urn:ietf:params:oauth:request_uri:"
        const val PRE_AUTHORIZED_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        const val FLOW_MPZPASS = "mpzpass"
        const val WALLET_ONBOARDING_ISSUE_URL = "https://github.com/openwallet-foundation/multipaz/issues/new"
        const val BATCH_SIZE = 12
        private val PREAUTH_OFFER_TTL = 20.hours

        private fun invalidRequest(message: String): OpenId4VciProtocolException =
            OpenId4VciProtocolException(HttpStatusCode.BadRequest, "invalid_request", message)

        private fun OpenId4VciException.toProtocolException(): OpenId4VciProtocolException =
            OpenId4VciProtocolException(
                status = HttpStatusCode.fromValue(statusCode),
                error = error,
                description = errorDescription,
            )

        private fun buildRevocationStatus(
            statusSlot: AllocatedStatusSlot?,
            statusService: StatusListService?,
            identifierSlot: AllocatedIdentifierSlot?,
            identifierService: IdentifierListService?,
        ): RevocationStatus? {
            val statusRef = if (statusSlot != null && statusService != null) {
                RevocationStatus.StatusList(
                    idx = statusSlot.index,
                    uri = statusService.statusListUri(statusSlot.listId),
                    certificate = null,
                )
            } else {
                null
            }
            val identifierRef = if (identifierSlot != null && identifierService != null) {
                RevocationStatus.IdentifierList(
                    id = identifierSlot.identifier,
                    uri = identifierService.identifierListUri(identifierSlot.listId),
                    certificate = null,
                )
            } else {
                null
            }
            return when {
                statusRef != null && identifierRef != null -> RevocationStatus.Combined(statusRef, identifierRef)
                statusRef != null -> statusRef
                identifierRef != null -> identifierRef
                else -> null
            }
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
    }
}
