package org.multipaz.openid

import io.ktor.http.URLProtocol
import io.ktor.http.parseUrl
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import org.multipaz.cbor.Cbor
import org.multipaz.credential.Credential
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.PublicKey
import org.multipaz.document.Document
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.documenttype.checkTransactionsPresentable
import org.multipaz.eventlogger.EventPresentmentData
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.openid.dcql.DcqlCredentialQueryException
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.openid.vp.AuthorizationResponse
import org.multipaz.openid.vp.VpToken
import org.multipaz.openid.vp.buildAuthorizationRequest
import org.multipaz.openid.vp.buildVpToken
import org.multipaz.openid.vp.computeOpenID4VPDcApiHpkeSessionInfo
import org.multipaz.openid.vp.computeOpenID4VPHpkeSessionInfo
import org.multipaz.openid.vp.computeOpenID4VPSessionTranscript
import org.multipaz.presentment.AuthenticationFailedException
import org.multipaz.presentment.FaceNotMatchedException
import org.multipaz.presentment.PresentmentCanceledException
import org.multipaz.presentment.PresentmentCannotSatisfyRequestException
import org.multipaz.presentment.PresentmentCredentialMatch
import org.multipaz.presentment.PresentmentCredentialMatchSourceOpenID4VP
import org.multipaz.presentment.PresentmentRequest
import org.multipaz.presentment.PresentmentSource
import org.multipaz.presentment.PresentmentUnlockReason
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.TransactionProtocol
import org.multipaz.presentment.computeDeviceNamespaces
import org.multipaz.presentment.mdocPerformFaceMatching
import org.multipaz.presentment.mdocPresentmentAuthenticateUser
import org.multipaz.presentment.presentOrDelegate
import org.multipaz.presentment.requestedSdJwtDelegation
import org.multipaz.presentment.validateTransactionRequests
import org.multipaz.request.JsonRequestedClaim
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.request.Requester
import org.multipaz.request.RequesterIdentity
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.SdJwtVcCredential
import org.multipaz.securearea.KeyLockedException
import org.multipaz.util.Logger
import org.multipaz.util.toBase64Url
import org.multipaz.util.toNumericDateInstant
import org.multipaz.verification.VerifierIdentity
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Helpers for generating and processing OpenID4VP 1.0 authorization requests and responses.
 */
object OpenID4VP {
    private const val TAG = "OpenID4VP"

    /** Default validity duration for signed OpenID4VP Request Objects (`exp`). */
    val DEFAULT_REQUEST_OBJECT_EXPIRES_IN: Duration = 5.minutes

    /** Default `aud` claim emitted on signed OpenID4VP Request Objects. */
    const val DEFAULT_REQUEST_OBJECT_AUDIENCE: String = "https://self-issued.me/v2"

    private val MAX_REQUEST_CLOCK_SKEW: Duration = 5.minutes

    private val TRANSACTION_HASH_CLAIMS = setOf("transaction_data_hashes", "transaction_data_hashes_alg")

    /**
     * Transport/delivery mechanism used for an OpenID4VP authorization response.
     */
    enum class ResponseMode {
        /** HTTP POST to the verifier's `response_uri` (`direct_post` or `direct_post.jwt`). */
        DIRECT_POST,

        /** W3C Digital Credentials API (`dc_api` or `dc_api.jwt`). */
        DC_API,
    }

    /**
     * Parsed form parameters received by a verifier at its `request_uri` endpoint when the
     * wallet uses `request_uri_method=post`.
     *
     * @property walletMetadata parsed [OpenID4VPWalletMetadata] sent by the wallet, or `null`.
     * @property walletNonce `wallet_nonce` string sent by the wallet to bind the Request Object,
     *   or `null`.
     */
    data class RequestUriPostParameters(
        val walletMetadata: OpenID4VPWalletMetadata? = null,
        val walletNonce: String? = null,
    )

    /**
     * Generates an OpenID4VP 1.0 request.
     *
     * @param origin the origin, e.g. `https://verifier.multipaz.org` or `android:apk-key-hash:<sha256_hash-of-apk-signing-cert>`.
     * @param nonce the nonce to use.
     * @param responseEncryptionKey the key to encrypt the response against or `null`.
     * @param verifierIdentities verifier identities that are used to sign the request (there may be
     *  multiple for multisigned requests, or none for unsigned requests).
     * @param responseMode the response mode.
     * @param responseUri the response URI or `null`.
     * @param dcqlQuery the DCQL query.
     * @param jsonTransactionData strings from `transaction_data` array *before* base64url encoding,
     *   see OpenID4VP 1.0 section 8.4.
     * @param state OpenID4VP state parameter (optional)
     * @param clientMetadata optional `client_metadata` configuration for `vp_formats_supported`,
     *   `jwks`, and `encrypted_response_enc_values_supported`. If `null`, defaults are derived
     *   from [dcqlQuery] and [responseEncryptionKey].
     * @param responseEncryptionKeyId optional JWK `kid` for [responseEncryptionKey]. When `null`
     *   and [clientMetadata] does not supply `jwks`, defaults to the RFC 7638 SHA-256 JWK
     *   thumbprint of [responseEncryptionKey].
     * @param expectedOrigins optional list of caller origins for `expected_origins` on signed
     *   [ResponseMode.DC_API] requests. When `null`, defaults to `listOf(origin)`. Must be `null`
     *   for unsigned or [ResponseMode.DIRECT_POST] requests.
     * @param expiresIn optional Request Object expiration duration (`exp`) for signed requests, or
     *   `null` to omit `exp`. Defaults to [DEFAULT_REQUEST_OBJECT_EXPIRES_IN].
     * @param audience optional `aud` claim for signed Request Objects, or `null` to omit `aud`.
     *   Defaults to [DEFAULT_REQUEST_OBJECT_AUDIENCE].
     * @param walletNonce optional `wallet_nonce` claim echoed in signed Request Objects returned
     *   in response to `request_uri_method=post`, or `null` to omit.
     * @param responseEncryptionAlg optional JWE `alg` (`ECDH-ES` or a JOSE-HPKE algorithm) for
     *   [responseEncryptionKey]; inferred from [clientMetadata] or defaults to [Algorithm.ECDH_ES]
     *   for EC keys when `null`.
     * @return the OpenID4VP request.
     * @throws IllegalArgumentException if [responseUri], [origin], [expectedOrigins], [expiresIn],
     *   [audience], or [walletNonce] is invalid for [responseMode], if any entry in
     *   [verifierIdentities] has a null/blank `clientId` or uses a reserved origin prefix, or if
     *   [responseEncryptionKey], [responseEncryptionKeyId], [responseEncryptionAlg], and
     *   [clientMetadata] are inconsistent or unsupported.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun generateRequest(
        origin: String,
        nonce: String,
        responseEncryptionKey: PublicKey?,
        verifierIdentities: List<VerifierIdentity>,
        responseMode: ResponseMode,
        responseUri: String?,
        dcqlQuery: JsonObject,
        jsonTransactionData: List<String> = emptyList(),
        state: String? = null,
        clientMetadata: OpenID4VPClientMetadata? = null,
        responseEncryptionKeyId: String? = null,
        expectedOrigins: List<String>? = null,
        expiresIn: Duration? = DEFAULT_REQUEST_OBJECT_EXPIRES_IN,
        audience: String? = DEFAULT_REQUEST_OBJECT_AUDIENCE,
        walletNonce: String? = null,
        responseEncryptionAlg: Algorithm? = null,
    ): JsonObject {
        val authResponseMode = when (responseMode) {
            ResponseMode.DC_API -> if (responseEncryptionKey != null) {
                AuthorizationRequest.ResponseMode.DC_API_JWT
            } else {
                AuthorizationRequest.ResponseMode.DC_API
            }
            ResponseMode.DIRECT_POST -> if (responseEncryptionKey != null) {
                AuthorizationRequest.ResponseMode.DIRECT_POST_JWT
            } else {
                AuthorizationRequest.ResponseMode.DIRECT_POST
            }
        }
        return buildAuthorizationRequest(
            responseMode = authResponseMode,
            nonce = nonce,
            dcqlQuery = DcqlQuery.fromJson(dcqlQuery),
        ) {
            this.origin = origin
            this.expectedOrigins = expectedOrigins
            this.responseUri = responseUri
            this.state = state
            this.responseEncryptionKey = responseEncryptionKey
            this.responseEncryptionAlg = responseEncryptionAlg
            this.responseEncryptionKeyId = responseEncryptionKeyId
            this.clientMetadata = clientMetadata
            this.expiresIn = expiresIn
            this.audience = audience
            this.walletNonce = walletNonce
            addVerifierIdentities(verifierIdentities)
            for (tx in jsonTransactionData) {
                addTransactionData(tx)
            }
        }.toDcApiData()
    }

    /**
     * Represents the response to an OpenID4VP request.
     *
     * @property response the response containing [vpToken], possibly encrypted.
     * @property vpToken the VP Token.
     * @property eventData a [EventPresentmentData] to be used for logging.
     * @property state state parameter as specified in the request (if given)
     */
    data class OpenID4VPResponse(
        val response: JsonObject,
        val vpToken: JsonObject,
        val eventData: EventPresentmentData,
        val state: String?,
    ) {
        /**
         * Converts this response payload into a typed [org.multipaz.openid.vp.AuthorizationResponse.Success].
         *
         * @return the corresponding [AuthorizationResponse.Success].
         * @throws IllegalArgumentException if [vpToken] or [state] is malformed.
         */
        @Throws(IllegalArgumentException::class)
        fun toAuthorizationResponse(): AuthorizationResponse.Success {
            val vpTokenObj = vpToken["vp_token"] as? JsonObject
                ?: throw IllegalArgumentException("Missing or invalid 'vp_token' in OpenID4VPResponse")
            return AuthorizationResponse.Success(
                vpToken = VpToken.fromJson(vpTokenObj),
                state = state,
            )
        }
    }

    /**
     * Generates an OpenID4VP 1.0 response from a typed [AuthorizationRequest].
     *
     * Signed or multisigned [authorizationRequest] instances must have already had
     * [AuthorizationRequest.verifySignatures] called before invoking this method; otherwise
     * [IllegalStateException] is thrown before consent.
     *
     * @param preselectedDocuments documents preselected earlier (e.g. OS credential picker) or empty.
     * @param source object for application to provide data and policy.
     * @param appId local application identifier, or `null`.
     * @param origin requester origin, or `null` if not known.
     * @param authorizationRequest parsed and verified [AuthorizationRequest].
     * @param expectedResponseMode response mode permitted by the transport over which
     *   [authorizationRequest] arrived.
     * @param onDocumentsInFocus called with the documents currently selected for the user.
     * @param random source of randomness used for response encryption nonce generation.
     * @param jweCompressionLevel optional DEFLATE compression level (`1..9`) when encrypting as JWE.
     * @return the generated [OpenID4VPResponse].
     * @throws IllegalArgumentException if [authorizationRequest], origin binding, or `client_metadata`
     *   violates OpenID4VP 1.0 requirements for [expectedResponseMode].
     * @throws IllegalStateException if signatures on a signed [authorizationRequest] have not been
     *   verified via [AuthorizationRequest.verifySignatures], or if `transaction_data` cannot be
     *   processed by [source]'s `documentTypeRepository`.
     * @throws AuthenticationFailedException if user authentication failed or was canceled.
     * @throws FaceNotMatchedException if face matching failed or was canceled.
     * @throws PresentmentCanceledException if the user canceled in a consent prompt.
     * @throws PresentmentCannotSatisfyRequestException if it's not possible to satisfy the request.
     * @throws Exception if an unexpected error occurs while generating or encrypting the response.
     */
    @Throws(
        AuthenticationFailedException::class,
        CancellationException::class,
        Exception::class,
        IllegalArgumentException::class,
        IllegalStateException::class,
        PresentmentCanceledException::class,
        PresentmentCannotSatisfyRequestException::class,
        FaceNotMatchedException::class
    )
    suspend fun generateResponse(
        preselectedDocuments: List<Document>,
        source: PresentmentSource,
        appId: String?,
        origin: String?,
        authorizationRequest: AuthorizationRequest,
        expectedResponseMode: ResponseMode,
        onDocumentsInFocus: (documents: List<Document>) -> Unit = {},
        random: Random = Crypto.secureRandom,
        jweCompressionLevel: Int? = null,
    ): OpenID4VPResponse {
        require(jweCompressionLevel == null || jweCompressionLevel in 1..9) {
            "jweCompressionLevel must be null or in 1..9, got $jweCompressionLevel"
        }
        val actualResponseMode = authorizationRequest.responseMode.toOpenID4VPResponseMode()
        require(actualResponseMode == expectedResponseMode) {
            "invalid_request: response_mode '${authorizationRequest.responseMode.wireValue}' is not " +
                "allowed for $expectedResponseMode"
        }
        // Fails closed with IllegalStateException if signed request has not been verified yet.
        val requesterIdentities = authorizationRequest.requesterIdentities
        if (actualResponseMode == ResponseMode.DC_API) {
            authorizationRequest.validateOrigin(origin)
        }
        if (actualResponseMode == ResponseMode.DIRECT_POST) {
            require(!authorizationRequest.isMultisigned) {
                "invalid_request: multisigned requests are not supported for direct_post"
            }
            require(requesterIdentities.isNotEmpty()) {
                "invalid_request: signed requester identity is required for DIRECT_POST response mode"
            }
        }
        if (requesterIdentities.isNotEmpty()) {
            authorizationRequest.validateRequestObjectClaims()
        }
        val rawRequestJson = authorizationRequest.rawClaimsJson ?: authorizationRequest.toJson()
        val encParams = authorizationRequest.resolveResponseEncryptionParameters()
        return generateResponseInternal(
            preselectedDocuments = preselectedDocuments,
            source = source,
            appId = appId,
            origin = origin,
            authorizationRequest = authorizationRequest,
            rawRequestJson = rawRequestJson,
            validatedIdentities = requesterIdentities,
            responseMode = actualResponseMode,
            reReaderPublicKey = encParams?.publicKey,
            reKid = encParams?.kid,
            reAlg = encParams?.alg ?: Algorithm.UNSET,
            reEncAlg = encParams?.encAlgorithm,
            onDocumentsInFocus = onDocumentsInFocus,
            random = random,
            jweCompressionLevel = jweCompressionLevel,
        )
    }

    /**
     * Generates an OpenID4VP 1.0 response.
     *
     * @param preselectedDocuments the list of documents the user may have preselected earlier (for
     *   example an OS-provided credential picker like Android's Credential Manager) or the empty list
     *   if the user didn't preselect.
     * @param source an object for application to provide data and policy.
     * @param appId if this is a request from a local application, this contains the app identifier
     *   for example `com.example.app` on Android or `<teamId>.<bundleId>` on iOS.
     * @param origin the origin of the requester or `null` if not known.
     * @param request the authorization request object according to OpenID4VP Section 5 Authorization
     *   Request.
     * @param requesterIdentities verifier identities that were used to sign the request (there
     *  may be multiple for multisigned requests, or none for unsigned requests). All supplied
     *  identities are re-validated via [OpenID4VPRequesterIdentity.fromSignedRequest].
     * @param expectedResponseMode the response mode permitted by the transport over which [request]
     *   arrived (`DC_API` for W3C Digital Credentials API, `DIRECT_POST` for URI scheme redirects).
     * @param onDocumentsInFocus called with the documents currently selected for the user, including
     *   when first shown or when the user changes selection.
     * @param random source of randomness used for response encryption nonce generation.
     * @param requestJwt optional signed request JWS (compact JWS or JWS JSON Serialization)
     *   attached to [PresentmentRequest.OpenID4VP.requestJwt] for developer inspection, or `null`
     *   for unsigned requests.
     * @param jweCompressionLevel optional DEFLATE compression level (`1..9`) to apply when
     *   encrypting the response as a JWE (`zip="DEF"`), or `null` for no compression (default).
     * @return the generated response according to OpenID4VP Section 8 Response.
     * @throws IllegalArgumentException if [request] or [requesterIdentities] violates OpenID4VP 1.0
     *   parameters for [expectedResponseMode], including invalid/unsupported `response_type`,
     *   invalid/mismatched `response_mode`, missing/forbidden/mismatched `response_uri`
     *   (including `https://` requirements and `x509_san_dns:` leaf certificate SAN matching),
     *   forbidden `redirect_uri`, invalid `state`, expired/future/wrong-`aud` Request Object
     *   claims, blank `origin` on DC API, missing/invalid/non-matching `expected_origins`,
     *   disallowed/unbound `client_id` prefixes, malformed `dcql_query` or `transaction_data`,
     *   invalid [jweCompressionLevel], or malformed/unsupported `client_metadata`.
     * @throws IllegalStateException if `transaction_data` cannot be parsed or is unsupported
     *   by [source]'s `documentTypeRepository` (e.g. unknown transaction type or incompatible hash
     *   algorithms).
     * @throws AuthenticationFailedException if user authentication failed or was canceled.
     * @throws FaceNotMatchedException if face matching failed or was canceled.
     * @throws PresentmentCanceledException if the user canceled in a consent prompt.
     * @throws PresentmentCannotSatisfyRequestException if it's not possible to satisfy the request.
     * @throws Exception if an unexpected error occurs while generating or encrypting the response.
     */
    @Throws(
        AuthenticationFailedException::class,
        CancellationException::class,
        Exception::class,
        IllegalArgumentException::class,
        IllegalStateException::class,
        PresentmentCanceledException::class,
        PresentmentCannotSatisfyRequestException::class,
        FaceNotMatchedException::class
    )
    @OptIn(ExperimentalEncodingApi::class)
    suspend fun generateResponse(
        preselectedDocuments: List<Document>,
        source: PresentmentSource,
        appId: String?,
        origin: String?,
        request: JsonObject,
        requesterIdentities: List<RequesterIdentity>,
        expectedResponseMode: ResponseMode,
        onDocumentsInFocus: (documents: List<Document>) -> Unit = {},
        random: Random = Crypto.secureRandom,
        requestJwt: String? = null,
        jweCompressionLevel: Int? = null,
    ): OpenID4VPResponse {
        require(jweCompressionLevel == null || jweCompressionLevel in 1..9) {
            "jweCompressionLevel must be null or in 1..9, got $jweCompressionLevel"
        }

        val responseType = requireStringClaim(request, "response_type")
        require(responseType == "vp_token") {
            "invalid_request: unsupported response_type '$responseType'"
        }
        val responseModeText = requireStringClaim(request, "response_mode")
        val (_, responseMode) = validateResponseModeAndUri(
            request = request,
            responseModeText = responseModeText,
            expectedResponseMode = expectedResponseMode,
        )
        require(!request.containsKey("redirect_uri")) {
            "invalid_request: 'redirect_uri' must not be present for response_mode '$responseModeText'"
        }

        if (responseMode == ResponseMode.DC_API) {
            validateDcApiOriginBinding(
                request = request,
                origin = origin,
                requesterIdentities = requesterIdentities,
            )
        }
        val validatedIdentities = validateRequesterIdentities(
            request = request,
            requesterIdentities = requesterIdentities,
            responseMode = responseMode,
        )
        if (validatedIdentities.isNotEmpty()) {
            validateRequestObjectClaims(request)
        }

        val authRequest = AuthorizationRequest.fromJson(request)
        val encParams = authRequest.resolveResponseEncryptionParameters()
        return generateResponseInternal(
            preselectedDocuments = preselectedDocuments,
            source = source,
            appId = appId,
            origin = origin,
            authorizationRequest = authRequest,
            rawRequestJson = request,
            validatedIdentities = validatedIdentities,
            responseMode = responseMode,
            reReaderPublicKey = encParams?.publicKey,
            reKid = encParams?.kid,
            reAlg = encParams?.alg ?: Algorithm.UNSET,
            reEncAlg = encParams?.encAlgorithm,
            onDocumentsInFocus = onDocumentsInFocus,
            random = random,
            jweCompressionLevel = jweCompressionLevel,
            requestJwtOverride = requestJwt,
        )
    }

    private suspend fun resolveTransactionDataForPresentment(
        authorizationRequest: AuthorizationRequest,
        source: PresentmentSource,
    ): Map<String, List<TransactionData<*>>> {
        if (authorizationRequest.transactionData.isEmpty()) {
            return emptyMap()
        }
        val parsed = try {
            source.documentTypeRepository.parseJsonTransactions(authorizationRequest.transactionData)
        } catch (err: IllegalArgumentException) {
            throw IllegalStateException("Problem processing transaction(s)", err)
        }
        val credentialQueryIds = authorizationRequest.dcqlQuery.credentialQueries.map { it.id }.toSet()
        for (credId in parsed.keys) {
            require(credId in credentialQueryIds) {
                "invalid_request: transaction_data credential_id '$credId' does not match any " +
                    "DCQL credential query"
            }
        }
        try {
            requireSingleHashAlgorithmForSdJwtQueries(parsed, authorizationRequest.dcqlQuery)
        } catch (err: IllegalArgumentException) {
            throw IllegalStateException("Problem processing transaction(s)", err)
        }
        return try {
            validateTransactionRequests(parsed)
        } catch (err: IllegalArgumentException) {
            throw IllegalStateException("Problem processing transaction(s)", err)
        }
    }

    @OptIn(ExperimentalEncodingApi::class)
    private suspend fun generateResponseInternal(
        preselectedDocuments: List<Document>,
        source: PresentmentSource,
        appId: String?,
        origin: String?,
        authorizationRequest: AuthorizationRequest,
        rawRequestJson: JsonObject,
        validatedIdentities: List<OpenID4VPRequesterIdentity>,
        responseMode: ResponseMode,
        reReaderPublicKey: PublicKey?,
        reKid: String?,
        reAlg: Algorithm,
        reEncAlg: Algorithm?,
        onDocumentsInFocus: (documents: List<Document>) -> Unit,
        random: Random,
        jweCompressionLevel: Int?,
        requestJwtOverride: String? = authorizationRequest.requestJwt,
    ): OpenID4VPResponse {
        Logger.dJson(TAG, "request", rawRequestJson)
        val nonce = authorizationRequest.nonce
        val state = authorizationRequest.state
        val responseUri = authorizationRequest.responseUri
        val clientMetadata = authorizationRequest.clientMetadata
        val dcqlQuery = authorizationRequest.dcqlQuery
        val transactionDataMap = resolveTransactionDataForPresentment(authorizationRequest, source)

        val requester = Requester(
            requesterIdentities = validatedIdentities,
            appId = appId,
            origin = origin
        )
        val trustedRequesterIdentity = source.resolveTrust(requester)

        // For unsigned requests, we must ignore client_id as per OpenID4VP 1.0 Appendix A.2:
        //
        //   The client_id parameter MUST be omitted in unsigned requests defined in Appendix A.3.1.
        //   The Wallet MUST ignore any client_id parameter that is present in an unsigned request.
        val activeIdentity = (trustedRequesterIdentity?.identity as? OpenID4VPRequesterIdentity)
            ?: validatedIdentities.firstOrNull()
        val clientId: String? = activeIdentity?.clientId
        if (clientId == null && rawRequestJson.containsKey("client_id")) {
            Logger.w(
                TAG,
                "Ignoring client_id value of ${rawRequestJson["client_id"]} for an unsigned request"
            )
        }
        validateResponseUri(
            responseMode = responseMode,
            responseUri = responseUri,
            requesterIdentity = activeIdentity,
            trustedRequesterIdentity = trustedRequesterIdentity,
        )

        // Check static client_metadata.vp_formats_supported compatibility before touching
        // DocumentStore so format-mismatch errors never depend on held credentials.
        val vpFormats = clientMetadata?.vpFormatsSupported
        if (vpFormats != null && !hasSatisfiableFormat(dcqlQuery, vpFormats)) {
            throw PresentmentCannotSatisfyRequestException(
                "Unable to satisfy the request: no satisfiable format in client_metadata.vp_formats_supported",
                DcqlCredentialQueryException("No satisfiable format in client_metadata.vp_formats_supported"),
            )
        }

        val presentmentData = try {
            dcqlQuery.execute(
                presentmentSource = source,
                transactionDataMap = transactionDataMap,
                requesterIdentities = validatedIdentities,
                appId = appId,
                origin = origin,
                vpFormatsSupported = clientMetadata?.vpFormatsSupported,
            ).copy(
                request = PresentmentRequest.OpenID4VP(
                    request = rawRequestJson,
                    requestJwt = requestJwtOverride,
                )
            )
        } catch (e: DcqlCredentialQueryException) {
            throw PresentmentCannotSatisfyRequestException("Unable to satisfy the request", e)
        }

        val selection = source.showConsentPrompt(
            requester = requester,
            trustedRequesterIdentity = trustedRequesterIdentity,
            presentmentData = presentmentData,
            preselectedDocuments = preselectedDocuments,
            onDocumentsInFocus = onDocumentsInFocus
        ) ?: throw PresentmentCanceledException("User canceled at document selection time")

        val keyUnlockDataProvider = mdocPresentmentAuthenticateUser(selection)
        val faceMatchedCredentials = mdocPerformFaceMatching(selection, source)

        val vpToken = try {
            withContext(keyUnlockDataProvider) {
                buildVpToken {
                    selection.matches.forEach { match ->
                        match.source as PresentmentCredentialMatchSourceOpenID4VP
                        val requestIsForZk = match.source.credentialQuery.format == "mso_mdoc_zk"
                        val mdocFormat = clientMetadata?.vpFormatsSupported?.mdocFormatFor(
                            match.source.credentialQuery.format
                        )
                        val credentialResponse = if (match.source.credentialQuery.mdocDocType != null) {
                            openID4VPMsoMdoc(
                                match = match,
                                source = source,
                                origin = origin,
                                clientId = clientId,
                                nonce = nonce,
                                reReaderPublicKey = reReaderPublicKey,
                                reAlg = reAlg.takeIf { it != Algorithm.UNSET },
                                responseUri = responseUri,
                                requestIsForZk = requestIsForZk,
                                faceMatchedCredentials = faceMatchedCredentials,
                                mdocFormat = mdocFormat,
                            )
                        } else if (match.source.credentialQuery.vctValues != null) {
                            openID4VPSdJwt(
                                match = match,
                                origin = origin,
                                clientId = clientId,
                                nonce = nonce,
                                responseMode = responseMode,
                                sdJwtFormat = clientMetadata?.vpFormatsSupported?.sdJwtVc,
                            )
                        } else {
                            throw IllegalArgumentException("Expected ISO mdoc or IETF SD-JWT, got neither")
                        }
                        addPresentation(match.source.credentialQuery.id, credentialResponse)
                    }
                }
            }
        } catch (e: KeyLockedException) {
            throw AuthenticationFailedException("User authentication failed", e)
        }

        val authResponse = AuthorizationResponse.Success(
            vpToken = vpToken,
            state = state,
        )
        val vpTokenEnvelopeJson = authResponse.toJson()
        Logger.dJson(TAG, "vpToken", vpTokenEnvelopeJson)

        val response = if (reReaderPublicKey != null) {
            if (reAlg.isJoseHpke) {
                val sessionInfo = when (responseMode) {
                    ResponseMode.DC_API -> computeOpenID4VPDcApiHpkeSessionInfo(
                        origin = requireNotNull(origin) {
                            "invalid_request: caller origin is required for dc_api.jwt JOSE-HPKE encryption"
                        },
                        nonce = nonce,
                    )
                    ResponseMode.DIRECT_POST -> computeOpenID4VPHpkeSessionInfo(
                        clientId = requireNotNull(clientId) {
                            "invalid_request: client_id is required for direct_post.jwt JOSE-HPKE encryption"
                        },
                        nonce = nonce,
                        responseUri = requireNotNull(responseUri) {
                            "invalid_request: response_uri is required for direct_post.jwt JOSE-HPKE encryption"
                        },
                    )
                }
                buildJsonObject {
                    put(
                        "response",
                        authResponse.encrypt(
                            recipientPublicKey = reReaderPublicKey,
                            encAlgorithm = reEncAlg,
                            nonce = nonce,
                            kid = reKid,
                            compressionLevel = jweCompressionLevel,
                            random = random,
                            alg = reAlg,
                            sessionInfo = sessionInfo,
                        )
                    )
                }
            } else {
                authResponse.toEncryptedDcApiData(
                    recipientPublicKey = reReaderPublicKey,
                    encAlgorithm = requireNotNull(reEncAlg) {
                        "Missing JWE enc algorithm for ECDH-ES response encryption"
                    },
                    nonce = nonce,
                    kid = reKid,
                    compressionLevel = jweCompressionLevel,
                    random = random,
                )
            }
        } else {
            vpTokenEnvelopeJson
        }

        // A transaction type's refusal in any presentation must not use up the credential: the
        // use is counted once, here, after every presentation of the response succeeded.
        selection.matches.forEach { it.credential.increaseUsageCount() }

        if (selection.matches.isNotEmpty()) {
            source.requesterHistory?.recordShare(
                requester = requester,
                trustedRequesterIdentity = trustedRequesterIdentity,
            )
        }

        return OpenID4VPResponse(
            response = response,
            vpToken = vpTokenEnvelopeJson,
            eventData = EventPresentmentData.fromPresentmentSelection(
                selection = selection,
                requester = requester,
                trustedRequesterIdentity = trustedRequesterIdentity,
            ),
            state = state
        )
    }

    private suspend fun openID4VPMsoMdoc(
        match: PresentmentCredentialMatch,
        source: PresentmentSource,
        origin: String?,
        clientId: String?,
        nonce: String,
        reReaderPublicKey: PublicKey?,
        reAlg: Algorithm?,
        responseUri: String?,
        requestIsForZk: Boolean,
        faceMatchedCredentials: List<Credential> = emptyList(),
        onDocumentsInFocus: (documents: List<Document>) -> Unit = {},
        mdocFormat: OpenID4VPVpFormatsSupported.MsoMdocFormat? = null,
    ): String {
        match.source as PresentmentCredentialMatchSourceOpenID4VP
        val requestedClaims = match.claims.keys.filterIsInstance<MdocRequestedClaim>()
        var zkSystemMatch: ZkSystem? = null
        var zkSystemSpec: ZkSystemSpec? = null
        if (requestIsForZk) {
            check(match.transactionData.isEmpty())
            val requesterSupportedZkSpecs = match.source.credentialQuery.parseZkSystemSpecs()
            val zkSystemRepository = source.zkSystemRepository
            if (zkSystemRepository != null) {
                // Group specs by ZK system (preserving requester system preference order) so
                // each ZkSystem can pick its best matching spec (e.g., highest circuit version).
                for ((systemName, specsForSystem) in requesterSupportedZkSpecs.groupBy { it.system }) {
                    val zkSystem = zkSystemRepository.lookup(systemName) ?: continue

                    val matchingZkSystemSpec = zkSystem.getMatchingSystemSpec(
                        zkSystemSpecs = specsForSystem,
                        requestedClaims = requestedClaims
                    )
                    if (matchingZkSystemSpec != null) {
                        zkSystemMatch = zkSystem
                        zkSystemSpec = matchingZkSystemSpec
                        break
                    }
                }
            }

            if (zkSystemMatch == null) {
                throw IllegalStateException("Request is for ZK but no matching ZK system was found")
            }
        }

        val encodedSessionTranscript = Cbor.encode(
            computeOpenID4VPSessionTranscript(
                requestorId = if (responseUri != null) clientId!! else origin!!,
                nonce = nonce,
                responseEncryptionKey = reReaderPublicKey,
                responseUri = responseUri,
                responseEncryptionAlg = reAlg,
            )
        )
        Logger.dCbor(TAG, "encodedSessionTranscript", encodedSessionTranscript)

        val mdocCredential = match.credential as MdocCredential
        val deviceSignatureAlgorithm = if (mdocCredential is KeyBoundMdocCredential &&
            mdocFormat?.deviceAuthAlgValues != null
        ) {
            val keyInfo = mdocCredential.secureArea.getKeyInfo(mdocCredential.alias)
            OpenID4VPVpFormatsSupported.selectMdocDeviceSignatureAlgorithm(
                keyAlgorithm = keyInfo.algorithm,
                publicKey = keyInfo.publicKey,
                allowedAlgIds = mdocFormat.deviceAuthAlgValues,
            ) ?: throw IllegalStateException(
                "Selected mdoc credential does not support any algorithm in deviceauth_alg_values " +
                    "${mdocFormat.deviceAuthAlgValues}"
            )
        } else {
            null
        }
        val document = MdocDocument.fromPresentment(
            sessionTranscript = Cbor.decode(encodedSessionTranscript),
            credential = mdocCredential,
            requestedClaims = requestedClaims,
            deviceNamespaces = computeDeviceNamespaces(match, faceMatchedCredentials),
            iso18013AgeOverSubstitution = false,
            deviceSignatureAlgorithm = deviceSignatureAlgorithm,
        )
        val deviceResponse = buildDeviceResponse(
            sessionTranscript = Cbor.decode(encodedSessionTranscript),
            status = DeviceResponse.STATUS_OK,
        ) {
            if (zkSystemMatch != null) {
                val zkDocument = zkSystemMatch.generateProof(
                    zkSystemSpec = zkSystemSpec!!,
                    document = document,
                    sessionTranscript = sessionTranscript
                )
                Logger.i(TAG, "ZK Proof Size: ${zkDocument.proof.size}")
                addZkDocument(zkDocument)
            } else {
                addDocument(document)
            }
        }
        return Cbor.encode(deviceResponse.toDataItem()).toBase64Url()
    }

    private fun requireSingleHashAlgorithmForSdJwtQueries(
        transactionDataMap: Map<String, List<TransactionData<*>>>,
        dcqlQuery: DcqlQuery
    ) {
        for ((credentialId, items) in transactionDataMap) {
            val query = dcqlQuery.credentialQueries.firstOrNull { it.id == credentialId }
            if (query?.vctValues != null) {
                selectTransactionHashAlgorithm(items)
            }
        }
    }

    /**
     * Selects the single hash algorithm for `transaction_data_hashes_alg` that every item accepts.
     *
     * An item without `transaction_data_hashes_alg` accepts only SHA-256. Among the algorithms
     * accepted by all items, the one listed first by the first item that has an explicit list wins.
     *
     * @param transactionData transaction data items answered by one credential
     * @return the algorithm to use, or `null` if no item lists algorithms (SHA-256 is implied and
     *   `transaction_data_hashes_alg` must be omitted)
     * @throws IllegalArgumentException if no single algorithm is accepted by all items
     */
    fun selectTransactionHashAlgorithm(transactionData: List<TransactionData<*>>): Algorithm? {
        val preferred = transactionData.firstNotNullOfOrNull { it.hashAlgorithms } ?: return null
        return preferred.firstOrNull { candidate ->
            transactionData.all { (it.hashAlgorithms ?: listOf(Algorithm.SHA256)).contains(candidate) }
        } ?: throw IllegalArgumentException(
            "No hash algorithm in 'transaction_data_hashes_alg' is accepted by all " +
                    "transaction data items"
        )
    }

    /**
     * Processes transaction data for the given SD-JWT credential.
     *
     * @param credential credential which transactions are targeting, must be key-bound if any
     *   transactions are present (i.e. [transactionData] is not empty)
     * @param transactionData transaction data for the credential
     * @param transactionUserInput map from transaction type identifier to [TransactionUserInput]
     *   collected during consent.
     * @param docRequestId index of the specific document request in the context of ISO 18013
     *   presentation
     * @return additional attributes to add to the SD-JWT+KB body
     * @throws IllegalStateException if required acceptance is missing, more than one item
     *   returns claims for the same response key, or a response key is reserved for transaction hashes.
     * @throws IllegalArgumentException if the items have no common transaction hash algorithm.
     */
    suspend fun processTransactions(
        credential: SdJwtVcCredential,
        transactionData: List<TransactionData<*>>,
        transactionUserInput: Map<String, TransactionUserInput>,
        docRequestId: Int? = null
    ): Map<String, JsonElement> {
        val transactionResponse = mutableMapOf<String, JsonElement>()
        // Require explicit acceptance where applicable. Delegating types can share one
        // acceptance across their items. Duplicate response claims are checked separately below.
        checkTransactionsPresentable(
            transactions = transactionData,
            transactionUserInput = transactionUserInput
        )
        for (data in transactionData) {
            val userInput = transactionUserInput[data.type.identifier]
            val responseClaims = data.generateSdJwtResponseClaims(
                credential as Credential,
                userInput,
                docRequestId
            )
            if (responseClaims.isNotEmpty()) {
                check(data.type.kbJwtResponseClaimName !in TRANSACTION_HASH_CLAIMS) {
                    "Transaction type '${data.type.identifier}' uses a reserved response claim"
                }
                check(data.type.kbJwtResponseClaimName !in transactionResponse) {
                    "Duplicate transaction response claim '${data.type.kbJwtResponseClaimName}'"
                }
                transactionResponse[data.type.kbJwtResponseClaimName] = buildJsonObject {
                    for ((name, value) in responseClaims) {
                        put(name, value)
                    }
                }
            }
        }
        val isIso18013_5 = transactionData.any { it.protocol == TransactionProtocol.ISO_18013_5 }
        if (!isIso18013_5) {
            val hashAlgorithm = selectTransactionHashAlgorithm(transactionData)
            if (hashAlgorithm != null) {
                transactionResponse["transaction_data_hashes_alg"] =
                    JsonPrimitive(hashAlgorithm.hashAlgorithmName)
            }
            transactionResponse["transaction_data_hashes"] = buildJsonArray {
                transactionData.forEach { data ->
                    add(data.computeHash(
                        hashAlgorithm ?: Algorithm.SHA256).toBase64Url())
                }
            }
        }
        return transactionResponse
    }

    private suspend fun openID4VPSdJwt(
        match: PresentmentCredentialMatch,
        origin: String?,
        clientId: String?,
        nonce: String,
        responseMode: ResponseMode,
        sdJwtFormat: OpenID4VPVpFormatsSupported.SdJwtVcFormat? = null,
    ): String {
        match.source as PresentmentCredentialMatchSourceOpenID4VP
        val sdjwtVcCredential = match.credential as SdJwtVcCredential
        val claims = match.claims.keys.filterIsInstance<JsonRequestedClaim>()

        val sdJwt = SdJwt.fromCompactSerialization(sdjwtVcCredential.issuerProvidedData.decodeToString())
        val pathsToDisclose = claims.map { claim: JsonRequestedClaim -> claim.claimPath }
        val filteredSdJwt = sdJwt.filter(pathsToDisclose)

        return if (sdjwtVcCredential is SecureAreaBoundCredential) {
            // An ordinary SD-JWT+KB, or a Delegated SD-JWT if a transaction asks for a delegation.
            val delegation = requestedSdJwtDelegation(
                sdjwtVcCredential,
                match.transactionData,
                match.transactionUserInput
            )
            val transactionResponse = processTransactions(
                sdjwtVcCredential,
                match.transactionData,
                match.transactionUserInput
            )
            val kbJwtAlgorithmHeader = sdJwtFormat?.kbJwtAlgValues?.let { allowedKbAlgs ->
                val keyInfo = sdjwtVcCredential.secureArea.getKeyInfo(sdjwtVcCredential.alias)
                OpenID4VPVpFormatsSupported.selectSdJwtKbAlgorithm(
                    keyAlgorithm = keyInfo.algorithm,
                    publicKey = keyInfo.publicKey,
                    allowedAlgs = allowedKbAlgs,
                ) ?: throw IllegalStateException(
                    "Selected SD-JWT credential does not support any algorithm in kb-jwt_alg_values " +
                        "$allowedKbAlgs"
                )
            }
            filteredSdJwt.presentOrDelegate(
                delegation = delegation,
                signingKey = AsymmetricKey.anonymous(
                    alias = sdjwtVcCredential.alias,
                    secureArea = sdjwtVcCredential.secureArea,
                    unlockReason = PresentmentUnlockReason(sdjwtVcCredential),
                ),
                nonce = nonce,
                // From OpenID4VP 1.0 Section B.3.6. Presentation Response:
                //
                // the aud claim MUST be the value of the Client Identifier, except for requests over the DC API
                // where it MUST be the Origin prefixed with origin:, as described in Appendix A.4.
                audience = when (responseMode) {
                    ResponseMode.DIRECT_POST -> clientId!!
                    ResponseMode.DC_API -> "origin:$origin"
                },
                creationTime = Clock.System.now(),
                kbJwtAlgorithmHeader = kbJwtAlgorithmHeader,
            ) {
                if (!match.transactionData.isEmpty()) {
                    for ((key, response) in transactionResponse) {
                        put(key, response)
                    }
                }
            }
        } else {
            check(match.transactionData.isEmpty()) {
                "Transaction data is not supported for keyless SD-JWT credentials"
            }
            filteredSdJwt.compactSerialization
        }
    }

    private suspend fun validateRequesterIdentities(
        request: JsonObject,
        requesterIdentities: List<RequesterIdentity>,
        responseMode: ResponseMode,
    ): List<OpenID4VPRequesterIdentity> {
        if (responseMode == ResponseMode.DIRECT_POST) {
            require(requesterIdentities.isNotEmpty()) {
                "invalid_request: signed requester identity is required for DIRECT_POST response mode"
            }
        }
        val openIdIdentities = requesterIdentities.map { identity ->
            require(identity is OpenID4VPRequesterIdentity) {
                "invalid_request: expected OpenID4VPRequesterIdentity, got ${identity::class.simpleName}"
            }
            OpenID4VPRequesterIdentity.fromSignedRequest(identity.certChain, identity.clientId)
        }
        if (openIdIdentities.size == 1 && request.containsKey("client_id")) {
            val requestClientId = (request["client_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw IllegalArgumentException("invalid_request: 'client_id' must be a string")
            val expectedClientId = openIdIdentities.single().clientId
            require(requestClientId == expectedClientId) {
                "invalid_request: Request Object client_id '$requestClientId' does not match signed " +
                    "requester identity '$expectedClientId'"
            }
        } else if (openIdIdentities.size > 1) {
            require(!request.containsKey("client_id")) {
                "invalid_request: 'client_id' must not be present in multisigned request payload"
            }
        }
        return openIdIdentities
    }

    private fun validateResponseUri(
        responseMode: ResponseMode,
        responseUri: String?,
        requesterIdentity: OpenID4VPRequesterIdentity?,
        trustedRequesterIdentity: TrustedRequesterIdentity?,
    ) {
        if (responseMode != ResponseMode.DIRECT_POST) {
            return
        }
        val clientId = requesterIdentity?.clientId
        requireNotNull(responseUri) {
            "invalid_request: response_uri is required for direct_post client_id '$clientId'"
        }
        requireHttpsUri(
            uri = responseUri,
            label = "invalid_request: response_uri",
            suffix = " for client_id '$clientId'",
        )
        val parsedUrl = parseUrl(responseUri)!!
        if (clientId != null && clientId.startsWith("x509_san_dns:")) {
            val dnsName = clientId.removePrefix("x509_san_dns:")
            if (trustedRequesterIdentity == null) {
                require(parsedUrl.host.equals(dnsName, ignoreCase = true)) {
                    "invalid_request: response_uri host '${parsedUrl.host}' does not match untrusted " +
                        "x509_san_dns client_id '$clientId'"
                }
            } else {
                // OpenID4VP 1.0 Section 5.9.3: even when the verifier certificate chain is
                // trusted, response_uri host must match a leaf certificate dNSName SAN.
                val leafDnsNames = requesterIdentity.certChain.certificates.first().subjectAlternativeNameDnsNames
                require(
                    leafDnsNames.any { !it.contains('*') && it.equals(parsedUrl.host, ignoreCase = true) }
                ) {
                    "invalid_request: response_uri host '${parsedUrl.host}' does not match a dNSName " +
                        "subject alternative name of the leaf certificate: $leafDnsNames"
                }
            }
        }
    }

    private fun requireStringClaim(request: JsonObject, name: String): String {
        val value = request[name] as? JsonPrimitive
            ?: throw IllegalArgumentException("invalid_request: missing or invalid '$name'")
        require(value.isString && value.content.isNotEmpty()) {
            "invalid_request: '$name' must be a non-empty string"
        }
        return value.content
    }

    private fun validateResponseModeAndUri(
        request: JsonObject,
        responseModeText: String,
        expectedResponseMode: ResponseMode,
    ): Pair<String?, ResponseMode> {
        return when (responseModeText) {
            "dc_api", "dc_api.jwt" -> {
                require(expectedResponseMode == ResponseMode.DC_API) {
                    "invalid_request: response_mode '$responseModeText' is not allowed for $expectedResponseMode"
                }
                require(!request.containsKey("response_uri")) {
                    "invalid_request: 'response_uri' must not be present for response_mode '$responseModeText'"
                }
                Pair(null, ResponseMode.DC_API)
            }
            "direct_post", "direct_post.jwt" -> {
                require(expectedResponseMode == ResponseMode.DIRECT_POST) {
                    "invalid_request: response_mode '$responseModeText' is not allowed for $expectedResponseMode"
                }
                val uri = requireStringClaim(request, "response_uri")
                Pair(uri, ResponseMode.DIRECT_POST)
            }
            else -> throw IllegalArgumentException("invalid_request: unexpected response_mode '$responseModeText'")
        }
    }

    private fun validateDcApiOriginBinding(
        request: JsonObject,
        origin: String?,
        requesterIdentities: List<RequesterIdentity>,
    ) {
        require(!origin.isNullOrBlank()) {
            "invalid_request: caller origin is required for DC API requests"
        }
        if (requesterIdentities.isEmpty()) {
            // OpenID4VP 1.0 Appendix A.2: expected_origins is not for use in unsigned requests.
            return
        }
        val expectedOrigins = request["expected_origins"] as? JsonArray
            ?: throw IllegalArgumentException(
                "invalid_request: 'expected_origins' is required and must be a JSON array for signed DC API requests"
            )
        require(expectedOrigins.isNotEmpty()) {
            "invalid_request: 'expected_origins' must not be empty"
        }
        val expectedOriginStrings = expectedOrigins.map { entry ->
            val primitive = entry as? JsonPrimitive
                ?: throw IllegalArgumentException(
                    "invalid_request: 'expected_origins' must contain only non-empty strings"
                )
            require(primitive.isString && primitive.content.isNotBlank()) {
                "invalid_request: 'expected_origins' must contain only non-empty strings"
            }
            primitive.content
        }
        require(origin in expectedOriginStrings) {
            "invalid_request: caller origin '$origin' does not match any entry in 'expected_origins'"
        }
    }

    private fun parseRequestNumericDate(element: JsonElement, claimName: String): Instant {
        return try {
            element.toNumericDateInstant(claimName)
        } catch (e: IllegalStateException) {
            throw IllegalArgumentException("invalid_request: invalid '$claimName' claim in Request Object", e)
        }
    }

    internal fun requireHttpsUri(uri: String, label: String, suffix: String = "") {
        require(uri.startsWith("https://", ignoreCase = true)) {
            "$label must use https$suffix"
        }
        val rawAuthority = uri.substringAfter("://")
            .substringBefore("/")
            .substringBefore("?")
            .substringBefore("#")
        require(!rawAuthority.contains('@') && !rawAuthority.contains('\\')) {
            "$label must not contain userinfo or backslashes$suffix"
        }
        val parsedUrl = parseUrl(uri)
            ?: throw IllegalArgumentException("Invalid $label '$uri'$suffix")
        require(parsedUrl.protocol == URLProtocol.HTTPS) {
            "$label must use https$suffix"
        }
        require(parsedUrl.user == null && parsedUrl.password == null) {
            "$label must not contain userinfo$suffix"
        }
        require(parsedUrl.host.isNotEmpty()) {
            "$label must have a non-empty host$suffix"
        }
    }

    /**
     * Validates that [request] uses `direct_post` or `direct_post.jwt`, omits `redirect_uri`,
     * and binds a valid HTTPS `response_uri` to [requesterIdentity].
     */
    internal suspend fun validateDirectPostResponseUri(
        source: PresentmentSource,
        request: AuthorizationRequest,
        requesterIdentity: OpenID4VPRequesterIdentity,
        appId: String?,
        origin: String?,
    ): String {
        require(request.responseMode.isDirectPost) {
            "invalid_request: response_mode '${request.responseMode.wireValue}' is not allowed for DIRECT_POST"
        }
        require(!request.isMultisigned) {
            "invalid_request: multisigned requests are not supported for direct_post"
        }
        val responseUri = request.responseUri
            ?: throw IllegalArgumentException("invalid_request: missing or invalid 'response_uri'")
        val requestClientId = request.clientId
            ?: throw IllegalArgumentException("invalid_request: missing 'client_id'")
        val validatedIdentity = OpenID4VPRequesterIdentity.fromSignedRequest(
            requesterIdentity.certChain,
            requesterIdentity.clientId,
        )
        require(requestClientId == validatedIdentity.clientId) {
            "invalid_request: Request Object client_id '$requestClientId' does not match signed " +
                "requester identity '${validatedIdentity.clientId}'"
        }
        val trustedRequesterIdentity = source.resolveTrust(
            Requester(
                requesterIdentities = listOf(validatedIdentity),
                appId = appId,
                origin = origin,
            )
        )
        val activeIdentity = (trustedRequesterIdentity?.identity as? OpenID4VPRequesterIdentity)
            ?: validatedIdentity
        validateResponseUri(
            responseMode = ResponseMode.DIRECT_POST,
            responseUri = responseUri,
            requesterIdentity = activeIdentity,
            trustedRequesterIdentity = trustedRequesterIdentity,
        )
        return responseUri
    }

    /**
     * Validates that [request] uses `direct_post` or `direct_post.jwt`, omits `redirect_uri`,
     * and binds a valid HTTPS `response_uri` to [requesterIdentity].
     */
    internal suspend fun validateDirectPostResponseUri(
        source: PresentmentSource,
        request: JsonObject,
        requesterIdentity: OpenID4VPRequesterIdentity,
        appId: String?,
        origin: String?,
    ): String {
        val responseModeText = requireStringClaim(request, "response_mode")
        val (responseUri, responseMode) = validateResponseModeAndUri(
            request = request,
            responseModeText = responseModeText,
            expectedResponseMode = ResponseMode.DIRECT_POST,
        )
        require(!request.containsKey("redirect_uri")) {
            "invalid_request: 'redirect_uri' must not be present for response_mode '$responseModeText'"
        }
        validateRequesterIdentities(
            request = request,
            requesterIdentities = listOf(requesterIdentity),
            responseMode = responseMode,
        )
        val trustedRequesterIdentity = source.resolveTrust(
            Requester(
                requesterIdentities = listOf(requesterIdentity),
                appId = appId,
                origin = origin,
            )
        )
        val activeIdentity = (trustedRequesterIdentity?.identity as? OpenID4VPRequesterIdentity)
            ?: requesterIdentity
        validateResponseUri(
            responseMode = responseMode,
            responseUri = responseUri,
            requesterIdentity = activeIdentity,
            trustedRequesterIdentity = trustedRequesterIdentity,
        )
        return responseUri!!
    }

    /**
     * Builds an OpenID4VP 1.0 authorization request URI for invoking a wallet via URI scheme.
     *
     * @param clientId the verifier Client Identifier (e.g., `x509_san_dns:verifier.example`).
     * @param requestUri the HTTPS `request_uri` from which the wallet fetches the Request Object.
     * @param requestUriMethod optional HTTP method hint (`"get"` or `"post"`), or `null` to omit.
     * @param scheme custom URI scheme name, defaulting to `"openid4vp"`.
     * @return the formatted OpenID4VP authorization request URI.
     * @throws IllegalArgumentException if [scheme], [clientId], [requestUri], or
     *   [requestUriMethod] is invalid.
     */
    @Throws(IllegalArgumentException::class)
    fun buildAuthorizationRequestUri(
        clientId: String,
        requestUri: String,
        requestUriMethod: String? = null,
        scheme: String = "openid4vp",
    ): String = AuthorizationRequest.buildAuthorizationRequestUri(
        clientId = clientId,
        requestUri = requestUri,
        requestUriMethod = requestUriMethod,
        scheme = scheme,
    )

    /**
     * Parses form parameters POSTed to a verifier's `request_uri` endpoint (`request_uri_method=post`).
     *
     * @param postedData decoded URL-encoded form parameters.
     * @return the parsed [RequestUriPostParameters].
     * @throws IllegalArgumentException if `wallet_metadata` or `wallet_nonce` is present and
     *   malformed or blank.
     */
    @Throws(IllegalArgumentException::class)
    fun parseRequestUriPost(postedData: Map<String, String>): RequestUriPostParameters {
        val walletMetadata = if (postedData.containsKey("wallet_metadata")) {
            val raw = postedData["wallet_metadata"]!!
            require(raw.isNotBlank()) { "'wallet_metadata' must not be blank" }
            OpenID4VPWalletMetadata.fromJsonString(raw)
        } else {
            null
        }
        val walletNonce = if (postedData.containsKey("wallet_nonce")) {
            val raw = postedData["wallet_nonce"]!!
            require(raw.isNotBlank()) { "'wallet_nonce' must not be blank" }
            raw
        } else {
            null
        }
        return RequestUriPostParameters(
            walletMetadata = walletMetadata,
            walletNonce = walletNonce,
        )
    }

    /**
     * Builds a freshly signed OpenID4VP Request Object compact JWS for a `request_uri_method=post`
     * request, validating optional wallet capabilities (`wallet_metadata`), intersecting
     * `vp_formats_supported`, and embedding `wallet_nonce` when provided.
     *
     * Callers are responsible for serving this compact JWS with media type
     * `application/oauth-authz-req+jwt`.
     *
     * @param baseRequest the base OpenID4VP request (either a `{ "request": "<jwt>" }` wrapper or a
     *   raw Request Object claims [JsonObject]; multisigned requests are not supported).
     * @param verifierIdentity the verifier signing key and `client_id` used to sign the response.
     * @param postedData form parameters received on the `request_uri` POST (`wallet_metadata`,
     *   `wallet_nonce`).
     * @param expiresIn expiration duration (`exp`) for the signed Request Object, or `null` to omit
     *   `exp`. Defaults to [DEFAULT_REQUEST_OBJECT_EXPIRES_IN].
     * @param audience `aud` claim value to set on the signed Request Object, or `null` to omit `aud`.
     *   Defaults to [DEFAULT_REQUEST_OBJECT_AUDIENCE].
     * @return compact JWS serialization (`application/oauth-authz-req+jwt`).
     * @throws IllegalArgumentException if [baseRequest], [verifierIdentity], [postedData], [expiresIn],
     *   or [audience] is invalid or incompatible with the advertised `wallet_metadata`.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun buildRequestObjectForRequestUriPost(
        baseRequest: JsonObject,
        verifierIdentity: VerifierIdentity,
        postedData: Map<String, String>,
        expiresIn: Duration? = DEFAULT_REQUEST_OBJECT_EXPIRES_IN,
        audience: String? = DEFAULT_REQUEST_OBJECT_AUDIENCE,
    ): String {
        val signerClientId = verifierIdentity.clientId
        require(!signerClientId.isNullOrBlank()) {
            "verifierIdentity.clientId must be non-blank"
        }
        require(!signerClientId.startsWith("origin:") && !signerClientId.startsWith("web-origin:")) {
            "verifierIdentity.clientId '$signerClientId' uses a reserved origin prefix forbidden in " +
                "OpenID4VP requests"
        }
        require(expiresIn == null || expiresIn > Duration.ZERO) {
            "expiresIn must be positive"
        }
        require(audience == null || audience.isNotBlank()) {
            "audience must not be blank"
        }
        require(!baseRequest.containsKey("signatures")) {
            "Multisigned requests are not supported for request_uri compact JWS responses"
        }
        val authRequest = if (baseRequest.containsKey("request")) {
            val reqPrim = baseRequest["request"] as? JsonPrimitive
            require(reqPrim != null && reqPrim.isString && reqPrim.content.isNotEmpty()) {
                "baseRequest['request'] must be a non-empty string"
            }
            AuthorizationRequest.fromJwt(reqPrim.content)
        } else {
            AuthorizationRequest.fromJson(baseRequest)
        }
        return authRequest.forRequestUriPost(
            verifierIdentity = verifierIdentity,
            postedData = postedData,
            expiresIn = expiresIn,
            audience = audience,
        ).requestJwt!!
    }

    internal fun hasSatisfiableFormat(
        dcql: DcqlQuery,
        vpFormats: OpenID4VPVpFormatsSupported,
    ): Boolean {
        if (dcql.credentialSetQueries.isEmpty()) {
            return dcql.credentialQueries.all { vpFormats.supportsFormat(it.format) }
        }
        val formatById = dcql.credentialQueries.associate { it.id to it.format }
        val requiredSets = dcql.credentialSetQueries.filter { it.required }
        fun optionSatisfiable(credentialIds: List<String>): Boolean =
            credentialIds.all { cid ->
                val format = formatById[cid]
                format != null && vpFormats.supportsFormat(format)
            }
        return if (requiredSets.isNotEmpty()) {
            requiredSets.all { cs -> cs.options.any { opt -> optionSatisfiable(opt.credentialIds) } }
        } else {
            dcql.credentialSetQueries.any { cs -> cs.options.any { opt -> optionSatisfiable(opt.credentialIds) } }
        }
    }

    internal fun validateRequestObjectClaims(
        request: JsonObject,
        now: Instant = Clock.System.now(),
    ) {
        request["exp"]?.let { expElem ->
            val exp = parseRequestNumericDate(expElem, "exp")
            require(now < exp) {
                "invalid_request: Request Object has expired"
            }
        }
        request["nbf"]?.let { nbfElem ->
            val nbf = parseRequestNumericDate(nbfElem, "nbf")
            require(now >= nbf) {
                "invalid_request: Request Object is not yet valid"
            }
        }
        request["iat"]?.let { iatElem ->
            val iat = parseRequestNumericDate(iatElem, "iat")
            require(iat <= now + MAX_REQUEST_CLOCK_SKEW) {
                "invalid_request: Request Object 'iat' is in the future"
            }
        }
        request["aud"]?.let { audElem ->
            val validAud = when (audElem) {
                is JsonPrimitive -> audElem.isString && audElem.content == DEFAULT_REQUEST_OBJECT_AUDIENCE
                is JsonArray -> {
                    audElem.isNotEmpty() &&
                        audElem.all { entry -> entry is JsonPrimitive && entry.isString } &&
                        audElem.any { entry -> (entry as JsonPrimitive).content == DEFAULT_REQUEST_OBJECT_AUDIENCE }
                }
                else -> false
            }
            require(validAud) {
                "invalid_request: invalid 'aud' claim in Request Object"
            }
        }
    }

}
