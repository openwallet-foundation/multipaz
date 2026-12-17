package org.multipaz.openid.vp

import io.ktor.http.Parameters
import io.ktor.http.URLProtocol
import io.ktor.http.formUrlEncode
import io.ktor.http.parseUrl
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.buildByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509CertChainValidationException
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.TransactionData
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import org.multipaz.util.toNumericDateInstant
import org.multipaz.verification.VerifierIdentity
import org.multipaz.webtoken.buildJwt
import org.multipaz.webtoken.buildMultisignedJwt
import kotlin.coroutines.cancellation.CancellationException
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Top-level OpenID4VP 1.0 Authorization Request.
 *
 * To construct and optionally sign an instance use [buildAuthorizationRequest].
 *
 * For a request received from a verifier over the wire, use [fromJson], [fromJsonString],
 * [fromJwt], [fromMultisignedJws], [fromMultisignedJwsString], or [fromDcApiData]. Whenever an
 * [AuthorizationRequest] is signed or multisigned (whether parsed from the wire or constructed via
 * [buildAuthorizationRequest]), you must call [verifySignatures] before accessing
 * [requesterIdentities].
 *
 * Reference: OpenID4VP 1.0 Section 5 and Appendix A.
 *
 * @property responseMode the OpenID4VP `response_mode`.
 * @property nonce the request `nonce`.
 * @property dcqlQuery the parsed DCQL query (`dcql_query`).
 * @property responseType the `response_type`, defaulting to `"vp_token"`.
 * @property clientId the verifier `client_id`, or `null` for unsigned or multisigned requests.
 * @property responseUri the `response_uri` for `direct_post` / `direct_post.jwt`, or `null`.
 * @property state the optional OAuth `state` parameter.
 * @property clientMetadata the parsed `client_metadata`, or `null` if omitted.
 * @property transactionData the exact base64url-encoded `transaction_data` strings from the request.
 * @property expectedOrigins the `expected_origins` list for signed DC API requests, or `null`.
 * @property walletNonce the `wallet_nonce` echoed in Request Objects returned for
 *   `request_uri_method=post`, or `null`.
 * @property issuedAt the Request Object `iat` timestamp, or `null`.
 * @property notBefore the Request Object `nbf` timestamp, or `null`.
 * @property expiresAt the Request Object `exp` timestamp, or `null`.
 * @property audience the Request Object `aud` value(s) normalized as a list, or `null`.
 * @property additionalClaims any non-standard top-level Request Object claims preserved on parse or
 *   added via [Builder.putAdditionalClaim].
 * @property signatureFormat how this request is signed ([SignatureFormat]).
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("OpenID4VPAuthorizationRequest")
@ConsistentCopyVisibility
data class AuthorizationRequest private constructor(
    val responseMode: ResponseMode,
    val nonce: String,
    val dcqlQuery: DcqlQuery,
    val responseType: String = DEFAULT_RESPONSE_TYPE,
    val clientId: String? = null,
    val responseUri: String? = null,
    val state: String? = null,
    val clientMetadata: OpenID4VPClientMetadata? = null,
    val transactionData: List<String> = emptyList(),
    val expectedOrigins: List<String>? = null,
    val walletNonce: String? = null,
    val issuedAt: Instant? = null,
    val notBefore: Instant? = null,
    val expiresAt: Instant? = null,
    val audience: List<String>? = null,
    val additionalClaims: Map<String, JsonElement> = emptyMap(),
    val signatureFormat: SignatureFormat = SignatureFormat.UNSIGNED,
    internal val rawEnvelope: SignatureEnvelope = SignatureEnvelope.Unsigned,
) {
    /**
     * Supported OpenID4VP 1.0 `response_mode` values.
     *
     * @property wireValue exact protocol string value emitted for `response_mode`.
     */
    enum class ResponseMode(val wireValue: String) {
        /** Unencrypted W3C Digital Credentials API response (`"dc_api"`). */
        DC_API("dc_api"),

        /** JWE-encrypted W3C Digital Credentials API response (`"dc_api.jwt"`). */
        DC_API_JWT("dc_api.jwt"),

        /** Unencrypted URI-scheme HTTPS POST response (`"direct_post"`). */
        DIRECT_POST("direct_post"),

        /** JWE-encrypted URI-scheme HTTPS POST response (`"direct_post.jwt"`). */
        DIRECT_POST_JWT("direct_post.jwt");

        /** Whether this response mode requires JWE response encryption. */
        val isEncrypted: Boolean
            get() = this == DC_API_JWT || this == DIRECT_POST_JWT

        /** Whether this response mode uses the W3C Digital Credentials API. */
        val isDcApi: Boolean
            get() = this == DC_API || this == DC_API_JWT

        /** Whether this response mode uses direct HTTPS POST (`direct_post` / `direct_post.jwt`). */
        val isDirectPost: Boolean
            get() = this == DIRECT_POST || this == DIRECT_POST_JWT

        /**
         * Converts this [ResponseMode] to [OpenID4VP.ResponseMode].
         *
         * @return the corresponding [OpenID4VP.ResponseMode].
         */
        fun toOpenID4VPResponseMode(): OpenID4VP.ResponseMode =
            if (isDcApi) OpenID4VP.ResponseMode.DC_API else OpenID4VP.ResponseMode.DIRECT_POST

        companion object {
            /**
             * Parses an OpenID4VP `response_mode` wire string into a [ResponseMode].
             *
             * @param value the `response_mode` string from the request.
             * @return the corresponding [ResponseMode].
             * @throws IllegalArgumentException if [value] is not a supported `response_mode`.
             */
            @Throws(IllegalArgumentException::class)
            fun fromWireValue(value: String): ResponseMode = when (value) {
                DC_API.wireValue -> DC_API
                DC_API_JWT.wireValue -> DC_API_JWT
                DIRECT_POST.wireValue -> DIRECT_POST
                DIRECT_POST_JWT.wireValue -> DIRECT_POST_JWT
                else -> throw IllegalArgumentException(
                    "invalid_request: unexpected response_mode '$value'"
                )
            }
        }
    }

    /**
     * Request Object JWS signature packaging formats in OpenID4VP 1.0.
     */
    enum class SignatureFormat {
        /** Unsigned JSON Authorization Request object (Appendix A.3.1). */
        UNSIGNED,

        /** Single-signed Request Object packaged as a compact JWS (`{ "request": "<jwt>" }`). */
        SINGLE_SIGNED,

        /** Multisigned Request Object packaged as JWS JSON Serialization (Appendix A.3.2.2). */
        MULTISIGNED,
    }

    /**
     * Resolved JWE encryption target parameters for an encrypted OpenID4VP request.
     *
     * @property publicKey recipient encryption public key selected from `client_metadata.jwks`
     *   ([EcPublicKey], [MlKemPublicKey], or [HybridKemPublicKey]).
     * @property kid optional JWK key identifier (`kid`) to place in the JWE protected header.
     * @property encAlgorithm selected JWE content encryption (`enc`) algorithm, or `null` when
     *   [alg] uses JOSE-HPKE Integrated Encryption (`HPKE-0`..`HPKE-13`).
     * @property alg selected JWE key management / integrated encryption algorithm (`ECDH-ES` or a
     *   JOSE-HPKE algorithm).
     */
    data class ResponseEncryptionParameters(
        val publicKey: PublicKey,
        val kid: String?,
        val encAlgorithm: Algorithm?,
        val alg: Algorithm = Algorithm.ECDH_ES,
    )

    internal sealed class SignatureEnvelope {
        data object Unsigned : SignatureEnvelope()
        data class SingleSigned(val compactJws: String) : SignatureEnvelope()
        data class Multisigned(val jwsJson: JsonObject) : SignatureEnvelope()
    }

    init {
        require(responseType == DEFAULT_RESPONSE_TYPE) {
            "invalid_request: unsupported response_type '$responseType'"
        }
        require(nonce.isNotEmpty()) {
            "invalid_request: 'nonce' must not be empty"
        }
        if (responseMode.isDcApi) {
            require(responseUri == null) {
                "invalid_request: 'response_uri' must not be present for response_mode '${responseMode.wireValue}'"
            }
        } else {
            require(!responseUri.isNullOrEmpty()) {
                "invalid_request: missing or empty 'response_uri' for response_mode '${responseMode.wireValue}'"
            }
        }
        require(state == null || state.isNotEmpty()) {
            "invalid_request: 'state' must be a non-empty string"
        }
        require(walletNonce == null || walletNonce.isNotEmpty()) {
            "invalid_request: 'wallet_nonce' must be a non-empty string"
        }
        require(
            expectedOrigins == null || (expectedOrigins.isNotEmpty() && expectedOrigins.all { it.isNotBlank() })
        ) {
            "invalid_request: 'expected_origins' must be a non-empty list of non-blank strings"
        }
        require(transactionData.all { it.isNotEmpty() }) {
            "invalid_request: 'transaction_data' entries must be non-empty strings"
        }
        require(audience == null || (audience.isNotEmpty() && audience.all { it.isNotBlank() })) {
            "invalid_request: 'aud' must not be empty or contain blank entries"
        }
        require(!additionalClaims.containsKey("redirect_uri")) {
            "invalid_request: 'redirect_uri' must not be present in OpenID4VP requests"
        }
        for (claimName in additionalClaims.keys) {
            require(claimName !in STANDARD_CLAIM_NAMES) {
                "Standard OpenID4VP claim '$claimName' must use its typed AuthorizationRequest property"
            }
        }
        if (signatureFormat == SignatureFormat.MULTISIGNED) {
            require(clientId == null) {
                "invalid_request: 'client_id' must not be present in multisigned request payload"
            }
        }
        when (signatureFormat) {
            SignatureFormat.UNSIGNED -> require(rawEnvelope is SignatureEnvelope.Unsigned) {
                "UNSIGNED signatureFormat requires Unsigned rawEnvelope"
            }
            SignatureFormat.SINGLE_SIGNED -> {
                require(rawEnvelope is SignatureEnvelope.SingleSigned) {
                    "SINGLE_SIGNED signatureFormat requires SingleSigned rawEnvelope"
                }
                require(!clientId.isNullOrEmpty()) {
                    "invalid_request: missing or invalid 'client_id' in signed request"
                }
            }
            SignatureFormat.MULTISIGNED -> require(rawEnvelope is SignatureEnvelope.Multisigned) {
                "MULTISIGNED signatureFormat requires Multisigned rawEnvelope"
            }
        }
    }

    internal var rawClaimsJson: JsonObject? = null
    internal var signaturesVerified: Boolean = (signatureFormat == SignatureFormat.UNSIGNED)
    private var verifiedRequesterIdentities_: List<OpenID4VPRequesterIdentity> = emptyList()

    /** Whether this request was signed (`SINGLE_SIGNED` or `MULTISIGNED`). */
    val isSigned: Boolean
        get() = signatureFormat != SignatureFormat.UNSIGNED

    /** Whether this request uses multisigned JWS JSON Serialization (`MULTISIGNED`). */
    val isMultisigned: Boolean
        get() = signatureFormat == SignatureFormat.MULTISIGNED

    /**
     * Raw signed Request Object wire string preserved for cryptographic verification and audit
     * logging, or `null` for unsigned requests.
     *
     * For [SignatureFormat.SINGLE_SIGNED], this is the compact JWS string. For
     * [SignatureFormat.MULTISIGNED], this is the JSON-encoded JWS JSON Serialization object.
     */
    val requestJwt: String?
        get() = when (rawEnvelope) {
            is SignatureEnvelope.Unsigned -> null
            is SignatureEnvelope.SingleSigned -> rawEnvelope.compactJws
            is SignatureEnvelope.Multisigned -> Json.encodeToString(JsonObject.serializer(), rawEnvelope.jwsJson)
        }

    /**
     * W3C Digital Credentials API `protocol` identifier matching [signatureFormat].
     *
     * @throws IllegalStateException if [responseMode] is not a DC API mode (`dc_api` / `dc_api.jwt`).
     */
    val dcApiProtocol: String
        get() {
            check(responseMode.isDcApi) {
                "dcApiProtocol is only defined for DC API response modes, was ${responseMode.wireValue}"
            }
            return when (signatureFormat) {
                SignatureFormat.UNSIGNED -> PROTOCOL_DC_API_UNSIGNED
                SignatureFormat.SINGLE_SIGNED -> PROTOCOL_DC_API_SIGNED
                SignatureFormat.MULTISIGNED -> PROTOCOL_DC_API_MULTISIGNED
            }
        }

    /**
     * Verified verifier identities extracted from the Request Object signature(s), or empty for
     * unsigned requests.
     *
     * @throws IllegalStateException if [verifySignatures] has not yet been called on a signed or
     *   multisigned request.
     */
    val requesterIdentities: List<OpenID4VPRequesterIdentity>
        get() {
            if (!signaturesVerified) {
                throw IllegalStateException(
                    "AuthorizationRequest signatures have not been verified; call verifySignatures() first"
                )
            }
            return verifiedRequesterIdentities_
        }

    /**
     * Verifies Request Object signature(s), certificate chain validity, `client_id` bindings, and
     * Request Object temporal/audience claims, and unlocks [requesterIdentities].
     *
     * The following checks are performed:
     * - For [SignatureFormat.SINGLE_SIGNED] and [SignatureFormat.MULTISIGNED]:
     *   - Verifies each JWS signature over the exact raw wire payload and protected header bytes.
     *   - Enforces `typ == "oauth-authz-req+jwt"` and rejects unsupported `crit` header parameters.
     *   - Validates non-empty `x5c` certificate chains at [atTime] via [X509CertChain.validate].
     *   - Enforces [OpenID4VPRequesterIdentity.fromSignedRequest] binding between `client_id` and the
     *     leaf certificate (`x509_san_dns:` and `x509_hash:` allowlist), rejecting reserved
     *     `origin:` and `web-origin:` prefixes even in unsigned/non-`x5c` signature headers.
     *   - Validates `exp`, `nbf`, `iat`, and `aud` Request Object claims against [atTime].
     *   - For [expectedClientId] / [expectedWalletNonce], verifies exact equality when supplied.
     *
     * Callers remain responsible for:
     * - Trust-anchor verification of [requesterIdentities] (e.g., via
     *   `PresentmentSource.resolveTrust` or `TrustManagerInterface`).
     * - Certificate revocation checking (CRL/OCSP) on signer certificate chains.
     * - Calling [validateOrigin] for DC API requests or `OpenID4VP.validateDirectPostResponseUri`
     *   for `direct_post` / `direct_post.jwt` requests.
     *
     * @param atTime timestamp at which to evaluate certificate chains and Request Object `exp`/`nbf`/`iat`.
     * @param expectedClientId optional expected `client_id` (e.g. from the launch URI query) for
     *   single-signed requests; must be `null` for unsigned or multisigned requests.
     * @param expectedWalletNonce optional `wallet_nonce` submitted during `request_uri_method=post`
     *   that must be echoed in the single-signed Request Object.
     * @return the verified list of [OpenID4VPRequesterIdentity] instances.
     * @throws IllegalArgumentException if header parameters, `client_id` bindings, claims,
     *   [expectedClientId], or [expectedWalletNonce] fail validation.
     * @throws IllegalStateException if critical request constraints are violated.
     * @throws SignatureVerificationException if any JWS cryptographic signature check fails.
     * @throws X509CertChainValidationException if a signer `x5c` certificate chain fails validation.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        SignatureVerificationException::class,
        X509CertChainValidationException::class,
        CancellationException::class,
    )
    suspend fun verifySignatures(
        atTime: Instant = Clock.System.now(),
        expectedClientId: String? = null,
        expectedWalletNonce: String? = null,
    ): List<OpenID4VPRequesterIdentity> {
        signaturesVerified = false
        verifiedRequesterIdentities_ = emptyList()
        when (rawEnvelope) {
            is SignatureEnvelope.Unsigned -> {
                require(expectedClientId == null) {
                    "expectedClientId is not applicable to unsigned AuthorizationRequest"
                }
                require(expectedWalletNonce == null) {
                    "expectedWalletNonce is not applicable to unsigned AuthorizationRequest"
                }
                verifiedRequesterIdentities_ = emptyList()
                signaturesVerified = true
                return emptyList()
            }
            is SignatureEnvelope.SingleSigned -> {
                require(expectedClientId == null || expectedClientId == clientId) {
                    "Launch URI client_id '$expectedClientId' does not match Request Object client_id '$clientId'"
                }
                val jwsCompact = rawEnvelope.compactJws
                val splits = jwsCompact.split('.')
                require(splits.size == 3) { "invalid_request: malformed JWS" }
                val headerObj = decodeJsonObjectBase64Url(
                    encoded = splits[0],
                    errorMessage = "invalid_request: JWS header must be a JSON object",
                )
                requireJwtType(headerObj)
                val x5cElem = headerObj["x5c"]
                    ?: throw IllegalArgumentException("invalid_request: 'x5c' missing in signed request JWS")
                val x5c = X509CertChain.fromX5c(x5cElem)
                require(x5c.certificates.isNotEmpty()) {
                    "invalid_request: 'x5c' certificate chain must not be empty"
                }
                JsonWebSignature.verify(jwsCompact, x5c.certificates.first().publicKey)
                val signerClientId = requireNotNull(clientId) {
                    "invalid_request: missing or invalid 'client_id'"
                }
                val identity = OpenID4VPRequesterIdentity.fromSignedRequest(x5c, signerClientId)
                x5c.validate(validateAt = atTime)
                validateRequestObjectClaims(now = atTime)
                if (expectedWalletNonce != null) {
                    require(walletNonce != null && walletNonce == expectedWalletNonce) {
                        if (walletNonce == null) {
                            "Missing 'wallet_nonce' in Request Object"
                        } else {
                            "Request Object 'wallet_nonce' does not match submitted 'wallet_nonce'"
                        }
                    }
                }
                val identities = listOf(identity)
                verifiedRequesterIdentities_ = identities
                signaturesVerified = true
                return identities
            }
            is SignatureEnvelope.Multisigned -> {
                require(expectedClientId == null) {
                    "expectedClientId is not supported for multisigned AuthorizationRequest"
                }
                require(expectedWalletNonce == null) {
                    "expectedWalletNonce is not supported for multisigned AuthorizationRequest"
                }
                val jwsJson = rawEnvelope.jwsJson
                val payloadB64 = requireNonEmptyStringField(jwsJson, "payload")
                val signatures = jwsJson["signatures"] as? JsonArray
                    ?: throw IllegalArgumentException(
                        "invalid_request: 'signatures' is missing or invalid in multisigned request"
                    )
                require(signatures.isNotEmpty()) {
                    "invalid_request: 'signatures' must not be empty in multisigned request"
                }
                val verified = mutableListOf<OpenID4VPRequesterIdentity>()
                for (item in signatures) {
                    val sigObj = item as? JsonObject
                        ?: throw IllegalArgumentException("invalid_request: 'signatures' entry must be a JSON object")
                    val headerB64 = requireNonEmptyStringField(sigObj, "protected")
                    val signatureB64 = requireNonEmptyStringField(sigObj, "signature")
                    val headerObj = decodeJsonObjectBase64Url(
                        encoded = headerB64,
                        errorMessage = "invalid_request: protected header must be a JSON object",
                    )
                    val rawHeaderClientId = (headerObj["client_id"] as? JsonPrimitive)
                        ?.takeIf { it.isString }?.content
                    if (rawHeaderClientId != null &&
                        (rawHeaderClientId.startsWith("origin:") || rawHeaderClientId.startsWith("web-origin:"))
                    ) {
                        throw IllegalArgumentException(
                            "invalid_request: reserved origin prefix in multisigned header client_id " +
                                "'$rawHeaderClientId'"
                        )
                    }
                    if (!headerObj.containsKey("x5c")) {
                        // Only X.509-certified signatures are supported; ignore other key types.
                        continue
                    }
                    requireJwtType(headerObj)
                    val x5c = X509CertChain.fromX5c(headerObj["x5c"]!!)
                    require(x5c.certificates.isNotEmpty()) {
                        "invalid_request: 'x5c' certificate chain must not be empty"
                    }
                    JsonWebSignature.verify(
                        "$headerB64.$payloadB64.$signatureB64",
                        x5c.certificates.first().publicKey,
                    )
                    val signerClientId = requireNonEmptyStringField(headerObj, "client_id")
                    val identity = OpenID4VPRequesterIdentity.fromSignedRequest(x5c, signerClientId)
                    x5c.validate(validateAt = atTime)
                    verified.add(identity)
                }
                require(verified.isNotEmpty()) {
                    "invalid_request: multisigned request contains no supported X.509 signatures"
                }
                validateRequestObjectClaims(now = atTime)
                verifiedRequesterIdentities_ = verified
                signaturesVerified = true
                return verified
            }
        }
    }

    /**
     * Validates the caller [origin] against this request's `response_mode` and `expected_origins`
     * binding rules (OpenID4VP 1.0 Appendix A.2 and Section 5.1).
     *
     * For DC API requests, [origin] must be non-blank. For signed or multisigned DC API requests,
     * [expectedOrigins] must be present and non-empty and must contain [origin]. For unsigned DC API
     * requests, `expected_origins` is ignored per OpenID4VP 1.0 Appendix A.2.
     *
     * @param origin the caller origin supplied by the host platform or browser.
     * @throws IllegalArgumentException if [origin] or [expectedOrigins] violates binding rules.
     */
    @Throws(IllegalArgumentException::class)
    fun validateOrigin(origin: String?) {
        if (!responseMode.isDcApi) {
            return
        }
        require(!origin.isNullOrBlank()) {
            "invalid_request: caller origin is required for DC API requests"
        }
        if (!isSigned) {
            return
        }
        val origins = expectedOrigins
            ?: throw IllegalArgumentException(
                "invalid_request: 'expected_origins' is required and must be a JSON array for signed DC API requests"
            )
        require(origins.isNotEmpty()) {
            "invalid_request: 'expected_origins' must not be empty"
        }
        require(origin in origins) {
            "invalid_request: caller origin '$origin' does not match any entry in 'expected_origins'"
        }
    }

    /**
     * Validates Request Object temporal (`exp`, `nbf`, `iat`) and audience (`aud`) claims at [now].
     *
     * @param now current time against which to validate [expiresAt], [notBefore], and [issuedAt].
     * @throws IllegalArgumentException if the Request Object is expired, not yet valid, issued too
     *   far in the future, or carries an unrecognized `aud`.
     */
    @Throws(IllegalArgumentException::class)
    fun validateRequestObjectClaims(now: Instant = Clock.System.now()) {
        expiresAt?.let { exp ->
            require(now < exp) {
                "invalid_request: Request Object has expired"
            }
        }
        notBefore?.let { nbf ->
            require(now >= nbf) {
                "invalid_request: Request Object is not yet valid"
            }
        }
        issuedAt?.let { iat ->
            require(iat <= now + MAX_REQUEST_CLOCK_SKEW) {
                "invalid_request: Request Object 'iat' is in the future"
            }
        }
        audience?.let { audList ->
            require(OpenID4VP.DEFAULT_REQUEST_OBJECT_AUDIENCE in audList) {
                "invalid_request: invalid 'aud' claim in Request Object"
            }
        }
    }

    /**
     * Resolves response encryption parameters from [responseMode] and [clientMetadata].
     *
     * Per OpenID4VP 1.1 Section 5.1, when the selected key uses JOSE-HPKE Integrated Encryption
     * (`alg.isJoseHpkeIntegrated`), `encrypted_response_enc_values_supported` has no effect and is
     * ignored (returning `encAlgorithm = null`).
     *
     * @return [ResponseEncryptionParameters] if [responseMode] is encrypted, or `null` otherwise.
     * @throws IllegalArgumentException if [responseMode] is encrypted and `client_metadata` is
     *   missing, contains no eligible encryption key, or (when a JWE content encryption algorithm
     *   is required) advertises no supported `enc` algorithm.
     */
    @Throws(IllegalArgumentException::class)
    fun resolveResponseEncryptionParameters(): ResponseEncryptionParameters? {
        if (!responseMode.isEncrypted) {
            return null
        }
        val metadata = clientMetadata
            ?: throw IllegalArgumentException(
                "invalid_request: 'client_metadata' is required for response_mode '${responseMode.wireValue}'"
            )
        val selectedKey = metadata.selectEncryptionKey()
        val alg = selectedKey.algorithm
        val encAlgorithm = if (alg.isJoseHpkeIntegrated) {
            null
        } else {
            metadata.selectResponseEncAlgorithm()
        }
        return ResponseEncryptionParameters(
            publicKey = selectedKey.publicKey,
            kid = selectedKey.kid,
            encAlgorithm = encAlgorithm,
            alg = alg,
        )
    }

    /**
     * Decodes all base64url-encoded [transactionData] strings into UTF-8 JSON strings.
     *
     * @return the decoded UTF-8 JSON strings from [transactionData].
     * @throws IllegalArgumentException if any entry is invalid base64url or invalid UTF-8.
     */
    @Throws(IllegalArgumentException::class)
    fun decodeTransactionData(): List<String> =
        transactionData.map { encoded -> encoded.fromBase64Url().decodeToString() }

    /**
     * Parses [transactionData] against [documentTypeRepository], verifying that every transaction's
     * `credential_ids` targets a credential query present in [dcqlQuery] and that SD-JWT queries
     * agree on a single `transaction_data_hashes_alg`.
     *
     * @param documentTypeRepository repository of registered transaction types.
     * @return map from DCQL credential query ID to its parsed [TransactionData] list.
     * @throws IllegalArgumentException if any transaction item is malformed, unsupported, references
     *   an unknown credential ID, or specifies incompatible hash algorithms for SD-JWT queries.
     */
    @Throws(IllegalArgumentException::class)
    fun parseTransactionData(
        documentTypeRepository: DocumentTypeRepository,
    ): Map<String, List<TransactionData<*>>> {
        if (transactionData.isEmpty()) {
            return emptyMap()
        }
        val parsed = documentTypeRepository.parseJsonTransactions(transactionData)
        val credentialQueryIds = dcqlQuery.credentialQueries.map { it.id }.toSet()
        for (credId in parsed.keys) {
            require(credId in credentialQueryIds) {
                "invalid_request: transaction_data credential_id '$credId' does not match any " +
                    "DCQL credential query"
            }
        }
        for ((credentialId, items) in parsed) {
            val query = dcqlQuery.credentialQueries.firstOrNull { it.id == credentialId }
            if (query?.vctValues != null) {
                OpenID4VP.selectTransactionHashAlgorithm(items)
            }
        }
        return parsed
    }

    /**
     * Computes the ISO 18013-5 / OpenID4VP `SessionTranscript` CBOR structure (`OpenID4VPHandover`
     * or `OpenID4VPDCAPIHandover`) bound to this request.
     *
     * Callers on DC API transports must validate [origin] via [validateOrigin] before trusting
     * transcript verification results.
     *
     * @param origin caller origin required for DC API modes (`dc_api` / `dc_api.jwt`), or `null`
     *   for `direct_post` / `direct_post.jwt`.
     * @param clientId verifier `client_id` for `direct_post` modes, defaulting to [this.clientId].
     * @param responseEncryptionKey recipient response encryption public key; must be non-null if
     *   and only if [responseMode] is encrypted (`dc_api.jwt` or `direct_post.jwt`), defaulting to
     *   the key selected from [clientMetadata] when encrypted or `null` otherwise.
     * @param responseEncryptionAlg optional JWE `alg` associated with [responseEncryptionKey]
     *   (required for RFC 9964 Section 3.2 `AKP` JWK thumbprints when [clientMetadata] does not
     *   contain the key; inferred automatically from [clientMetadata] when omitted).
     * @return CBOR `SessionTranscript` [DataItem].
     * @throws IllegalArgumentException if required handover inputs ([origin] for DC API, or
     *   [clientId] for `direct_post`) are missing or blank, if [responseEncryptionKey] presence
     *   does not match `responseMode.isEncrypted`, if [responseEncryptionAlg] is incompatible with
     *   [responseEncryptionKey], or if [clientMetadata] is missing/invalid for an encrypted
     *   request without an explicit [responseEncryptionKey].
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun computeSessionTranscript(
        origin: String? = null,
        clientId: String? = this.clientId,
        responseEncryptionKey: PublicKey? = resolveResponseEncryptionParameters()?.publicKey,
        responseEncryptionAlg: Algorithm? = null,
    ): DataItem {
        require((responseEncryptionKey != null) == responseMode.isEncrypted) {
            if (responseMode.isEncrypted) {
                "responseEncryptionKey is required for encrypted response_mode '${responseMode.wireValue}'"
            } else {
                "responseEncryptionKey must be null for unencrypted response_mode '${responseMode.wireValue}'"
            }
        }
        val effectiveEncAlg = if (responseEncryptionKey != null) {
            if (responseEncryptionAlg != null) {
                OpenID4VPClientMetadata.validateEncryptionKeyForAlg(
                    responseEncryptionKey,
                    responseEncryptionAlg,
                )
                responseEncryptionAlg
            } else {
                val meta = clientMetadata
                if (meta != null && meta.jwks.isNotEmpty()) {
                    meta.findEncryptionKey(responseEncryptionKey)?.algorithm
                } else {
                    null
                }
            }
        } else {
            require(responseEncryptionAlg == null) {
                "responseEncryptionAlg must be null when responseEncryptionKey is null"
            }
            null
        }
        val requestorId = if (responseMode.isDcApi) {
            require(!origin.isNullOrBlank()) {
                "origin is required to compute OpenID4VPDCAPIHandover SessionTranscript"
            }
            origin
        } else {
            require(!clientId.isNullOrBlank()) {
                "clientId is required to compute OpenID4VPHandover SessionTranscript"
            }
            clientId
        }
        return computeOpenID4VPSessionTranscript(
            requestorId = requestorId,
            nonce = nonce,
            responseEncryptionKey = responseEncryptionKey,
            responseUri = responseUri,
            responseEncryptionAlg = effectiveEncAlg,
        )
    }

    /**
     * Serializes the Authorization Request claims payload to a [JsonObject].
     *
     * @return the Authorization Request claims payload as a [JsonObject].
     */
    fun toJson(): JsonObject = buildJsonObject {
        put("response_type", responseType)
        put("response_mode", responseMode.wireValue)
        responseUri?.let { put("response_uri", it) }
        clientId?.let { put("client_id", it) }
        expectedOrigins?.let { origins ->
            putJsonArray("expected_origins") {
                for (entry in origins) {
                    add(entry)
                }
            }
        }
        audience?.let { audList ->
            if (audList.size == 1) {
                put("aud", audList.single())
            } else {
                putJsonArray("aud") {
                    for (entry in audList) {
                        add(entry)
                    }
                }
            }
        }
        walletNonce?.let { put("wallet_nonce", it) }
        issuedAt?.let { put("iat", it.epochSeconds) }
        notBefore?.let { put("nbf", it.epochSeconds) }
        expiresAt?.let { put("exp", it.epochSeconds) }
        put("dcql_query", dcqlQuery.toJson())
        put("nonce", nonce)
        state?.let { put("state", it) }
        clientMetadata?.let { put("client_metadata", it.toJson()) }
        if (transactionData.isNotEmpty()) {
            putJsonArray("transaction_data") {
                for (item in transactionData) {
                    add(item)
                }
            }
        }
        for ((key, value) in additionalClaims) {
            put(key, value)
        }
    }

    /**
     * Serializes the Authorization Request claims payload to a JSON string.
     *
     * @return the Authorization Request claims payload serialized as a JSON string.
     */
    fun toJsonString(): String = Json.encodeToString(JsonObject.serializer(), toJson())

    /**
     * Serializes this request into the W3C Digital Credentials API `data` [JsonObject] format:
     * - [SignatureFormat.UNSIGNED]: claims [JsonObject].
     * - [SignatureFormat.SINGLE_SIGNED]: `{ "request": "<compact-jws>" }`.
     * - [SignatureFormat.MULTISIGNED]: JWS JSON Serialization `{ "payload": ..., "signatures": [...] }`.
     *
     * @return the W3C Digital Credentials API `data` [JsonObject].
     */
    fun toDcApiData(): JsonObject = when (rawEnvelope) {
        is SignatureEnvelope.Unsigned -> rawClaimsJson ?: toJson()
        is SignatureEnvelope.SingleSigned -> buildJsonObject {
            put("request", rawEnvelope.compactJws)
        }
        is SignatureEnvelope.Multisigned -> rawEnvelope.jwsJson
    }

    /**
     * Serializes this request into a single W3C Digital Credentials API entry `{ "protocol": ..., "data": ... }`.
     *
     * @return the W3C Digital Credentials API request entry [JsonObject].
     * @throws IllegalStateException if [responseMode] is not a DC API mode (`dc_api` / `dc_api.jwt`).
     */
    fun toDcApiRequest(): JsonObject = buildJsonObject {
        put("protocol", dcApiProtocol)
        put("data", toDcApiData())
    }

    /**
     * Builds an OpenID4VP 1.0 authorization request URI (`<scheme>://?client_id=...&request_uri=...`)
     * targeting a wallet via URI scheme invocation.
     *
     * @param requestUri HTTPS `request_uri` from which the wallet fetches the Request Object.
     * @param requestUriMethod optional HTTP method hint (`"get"` or `"post"`), or `null` to omit.
     * @param scheme custom URI scheme name, defaulting to `"openid4vp"`.
     * @return formatted OpenID4VP authorization request URI.
     * @throws IllegalArgumentException if [requestUri], [requestUriMethod], [scheme], or [clientId]
     *   is invalid.
     * @throws IllegalStateException if [responseMode] is not `direct_post` / `direct_post.jwt` or
     *   if [clientId] is missing.
     */
    @Throws(IllegalArgumentException::class, IllegalStateException::class)
    fun buildAuthorizationRequestUri(
        requestUri: String,
        requestUriMethod: String? = null,
        scheme: String = "openid4vp",
    ): String {
        check(responseMode.isDirectPost) {
            "Authorization request URIs require direct_post or direct_post.jwt, was ${responseMode.wireValue}"
        }
        val cid = clientId
            ?: throw IllegalStateException("Authorization request URIs require a non-null clientId")
        return buildAuthorizationRequestUri(
            clientId = cid,
            requestUri = requestUri,
            requestUriMethod = requestUriMethod,
            scheme = scheme,
        )
    }

    /**
     * Derives a freshly signed single-signed [AuthorizationRequest] for a `request_uri_method=post`
     * response, validating wallet capabilities (`wallet_metadata`), intersecting `vp_formats_supported`,
     * and embedding `wallet_nonce` when sent by the wallet.
     *
     * @param verifierIdentity verifier signing key and `client_id` used to sign the Request Object.
     * @param postedData decoded URL-encoded form parameters received on the `request_uri` POST.
     * @param expiresIn optional expiration duration (`exp`), defaulting to
     *   [OpenID4VP.DEFAULT_REQUEST_OBJECT_EXPIRES_IN].
     * @param audience optional `aud` claim value, defaulting to
     *   [OpenID4VP.DEFAULT_REQUEST_OBJECT_AUDIENCE].
     * @param creationTime issuance timestamp (`iat`) for the signed Request Object.
     * @return freshly signed [AuthorizationRequest] whose [requestJwt] holds the compact JWS.
     * @throws IllegalArgumentException if [verifierIdentity], [postedData], [expiresIn],
     *   [audience], or wallet compatibility validation fails, or if this request is multisigned.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun forRequestUriPost(
        verifierIdentity: VerifierIdentity,
        postedData: Map<String, String>,
        expiresIn: Duration? = OpenID4VP.DEFAULT_REQUEST_OBJECT_EXPIRES_IN,
        audience: String? = OpenID4VP.DEFAULT_REQUEST_OBJECT_AUDIENCE,
        creationTime: Instant = Clock.System.now(),
    ): AuthorizationRequest {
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
        require(!isMultisigned) {
            "Multisigned requests are not supported for request_uri compact JWS responses"
        }
        val baseClaims = rawClaimsJson ?: toJson()
        baseClaims["client_id"]?.let { cidElem ->
            val cidPrim = cidElem as? JsonPrimitive
            require(cidPrim != null && cidPrim.isString && cidPrim.content == signerClientId) {
                "baseRequest client_id '$cidElem' does not match signer '$signerClientId'"
            }
        }
        val postParams = OpenID4VP.parseRequestUriPost(postedData)
        val walletMetadata = postParams.walletMetadata
        var updatedClientMetadataJson: JsonObject? = baseClaims["client_metadata"] as? JsonObject

        if (walletMetadata != null) {
            walletMetadata.clientIdPrefixesSupported?.let { prefixes ->
                val prefix = if (':' in signerClientId) {
                    signerClientId.substringBefore(':')
                } else {
                    "pre-registered"
                }
                require(prefix in prefixes) {
                    "Wallet does not support client_id prefix '$prefix' ($prefixes)"
                }
            }
            walletMetadata.responseTypesSupported?.let { responseTypes ->
                require(responseType in responseTypes) {
                    "Wallet does not support response_type '$responseType' ($responseTypes)"
                }
            }
            walletMetadata.responseModesSupported?.let { responseModes ->
                require(responseMode.wireValue in responseModes) {
                    "Wallet does not support response_mode '${responseMode.wireValue}' ($responseModes)"
                }
            }
            walletMetadata.requestObjectSigningAlgValuesSupported?.let { allowedAlgs ->
                val signingAlg = verifierIdentity.key.algorithm.joseAlgorithmIdentifier
                    ?: (verifierIdentity.key.publicKey as? EcPublicKey)
                        ?.curve?.defaultSigningAlgorithmFullySpecified?.joseAlgorithmIdentifier
                    ?: throw IllegalArgumentException(
                        "Verifier signing key algorithm ${verifierIdentity.key.algorithm} has no JOSE identifier"
                    )
                require(
                    OpenID4VPVpFormatsSupported.matchesJoseAlgorithm(
                        wireAlg = signingAlg,
                        publicKey = verifierIdentity.key.publicKey,
                        allowedAlgs = allowedAlgs,
                    )
                ) {
                    "Wallet does not support Request Object signing algorithm '$signingAlg' ($allowedAlgs)"
                }
            }
            walletMetadata.vpFormatsSupported?.let { walletVpFormats ->
                val rawClientMeta = updatedClientMetadataJson
                val clientVpFormats = if (rawClientMeta != null && rawClientMeta.containsKey("vp_formats_supported")) {
                    OpenID4VPClientMetadata.fromJson(rawClientMeta).vpFormatsSupported
                } else {
                    null
                }
                if (rawClientMeta != null && clientVpFormats != null) {
                    val intersected = clientVpFormats.intersect(walletVpFormats)
                        ?: throw IllegalArgumentException(
                            "No mutually supported formats between client_metadata and wallet_metadata"
                        )
                    require(OpenID4VP.hasSatisfiableFormat(dcqlQuery, intersected)) {
                        "Mutually supported vp_formats_supported cannot satisfy the requested dcql_query"
                    }
                    updatedClientMetadataJson = buildJsonObject {
                        for ((k, v) in rawClientMeta) {
                            if (k == "vp_formats_supported") {
                                put("vp_formats_supported", intersected.toJson())
                            } else {
                                put(k, v)
                            }
                        }
                    }
                } else {
                    require(OpenID4VP.hasSatisfiableFormat(dcqlQuery, walletVpFormats)) {
                        "Wallet vp_formats_supported cannot satisfy the requested dcql_query"
                    }
                }
            }
        }

        val compactJwt = buildJwt(
            key = verifierIdentity.key,
            type = REQUEST_OBJECT_JWT_TYPE,
            creationTime = creationTime,
            expiresIn = expiresIn,
        ) {
            for ((key, value) in baseClaims) {
                when (key) {
                    "iat", "exp", "aud", "client_id", "wallet_nonce", "client_metadata" -> Unit
                    else -> put(key, value)
                }
            }
            put("client_id", signerClientId)
            updatedClientMetadataJson?.let { put("client_metadata", it) }
            audience?.let { put("aud", it) }
            postParams.walletNonce?.let { put("wallet_nonce", it) }
        }
        return fromJwt(compactJwt)
    }

    /**
     * Mutable DSL builder for constructing and optionally signing an [AuthorizationRequest].
     *
     * @property responseMode OpenID4VP `response_mode` for this request.
     * @property nonce request `nonce` (non-empty string).
     * @property dcqlQuery requested DCQL query.
     */
    class Builder(
        val responseMode: ResponseMode,
        val nonce: String,
        val dcqlQuery: DcqlQuery,
    ) {
        /** Redirect-mode HTTPS `response_uri`; required for `direct_post*` and forbidden for `dc_api*`. */
        var responseUri: String? = null

        /** Optional OAuth `state` parameter. */
        var state: String? = null

        /** Caller origin for signed DC API `expected_origins` default (`listOf(origin)`). */
        var origin: String? = null

        /** Explicit `expected_origins` list for signed DC API requests. */
        var expectedOrigins: List<String>? = null

        /** Recipient public key for JWE response encryption; required iff [responseMode] is encrypted. */
        var responseEncryptionKey: PublicKey? = null

        /**
         * Optional JWE `alg` for [responseEncryptionKey] (`ECDH-ES` or a JOSE-HPKE algorithm).
         *
         * When `null`, inferred from [clientMetadata] if `clientMetadata.jwks` is non-empty, or
         * defaults to [Algorithm.ECDH_ES] when [responseEncryptionKey] is an [EcPublicKey]. Must
         * be explicitly set when [responseEncryptionKey] is an [org.multipaz.crypto.MlKemPublicKey]
         * or [org.multipaz.crypto.HybridKemPublicKey] and `clientMetadata.jwks` is empty.
         */
        var responseEncryptionAlg: Algorithm? = null

        /** Optional JWK `kid` for [responseEncryptionKey]. */
        var responseEncryptionKeyId: String? = null

        /** Optional `client_metadata` configuration; defaults are derived when omitted. */
        var clientMetadata: OpenID4VPClientMetadata? = null

        /** Optional Request Object validity duration (`exp`), defaulting to 5 minutes. */
        var expiresIn: Duration? = OpenID4VP.DEFAULT_REQUEST_OBJECT_EXPIRES_IN

        /** Optional Request Object `aud` claim, defaulting to `"https://self-issued.me/v2"`. */
        var audience: String? = OpenID4VP.DEFAULT_REQUEST_OBJECT_AUDIENCE

        /** Optional `wallet_nonce` for signed Request Objects returned via `request_uri_method=post`. */
        var walletNonce: String? = null

        /** Issuance time (`iat`) emitted on signed Request Objects. */
        var creationTime: Instant = Clock.System.now()

        private val verifierIdentities = mutableListOf<VerifierIdentity>()
        private val encodedTransactionData = mutableListOf<String>()
        private val extraClaims = mutableMapOf<String, JsonElement>()

        /**
         * Adds a signing [VerifierIdentity] (add 1 for single-signed, 2+ for multisigned).
         *
         * @param identity the signing [VerifierIdentity] to add.
         * @return this [Builder].
         */
        fun addVerifierIdentity(identity: VerifierIdentity) = apply {
            verifierIdentities.add(identity)
        }

        /**
         * Adds multiple signing [VerifierIdentity] entries.
         *
         * @param identities the signing [VerifierIdentity] entries to add.
         * @return this [Builder].
         */
        fun addVerifierIdentities(identities: Collection<VerifierIdentity>) = apply {
            verifierIdentities.addAll(identities)
        }

        /**
         * Adds a raw JSON transaction data object string before base64url encoding (Section 8.4).
         *
         * @param jsonString the non-empty raw JSON transaction data string.
         * @return this [Builder].
         */
        fun addTransactionData(jsonString: String) = apply {
            require(jsonString.isNotEmpty()) { "transactionData entry must not be empty" }
            encodedTransactionData.add(jsonString.encodeToByteString().toBase64Url())
        }

        /**
         * Adds a pre-encoded base64url `transaction_data` entry as sent on the wire.
         *
         * @param base64Url the non-empty base64url-encoded `transaction_data` entry.
         * @return this [Builder].
         */
        fun addEncodedTransactionData(base64Url: String) = apply {
            require(base64Url.isNotEmpty()) { "encoded transactionData entry must not be empty" }
            encodedTransactionData.add(base64Url)
        }

        /**
         * Adds a custom top-level Request Object claim outside the standard OpenID4VP parameter set.
         *
         * @param name the claim name, which must not be `"redirect_uri"` or a standard OpenID4VP
         *   claim.
         * @param value the JSON claim value.
         * @return this [Builder].
         * @throws IllegalArgumentException if [name] is a standard claim name or `"redirect_uri"`.
         */
        @Throws(IllegalArgumentException::class)
        fun putAdditionalClaim(name: String, value: JsonElement) = apply {
            require(name != "redirect_uri") {
                "invalid_request: 'redirect_uri' must not be present in OpenID4VP requests"
            }
            require(name !in STANDARD_CLAIM_NAMES) {
                "Standard OpenID4VP claim '$name' must be configured using its typed Builder property"
            }
            extraClaims[name] = value
        }

        /**
         * Validates configuration and constructs the [AuthorizationRequest], signing it when one or
         * more [VerifierIdentity] entries were added.
         *
         * @return the constructed [AuthorizationRequest].
         * @throws IllegalArgumentException if any parameter violates OpenID4VP 1.0 constraints or
         *   signing configuration rules.
         */
        @Throws(IllegalArgumentException::class, CancellationException::class)
        suspend fun build(): AuthorizationRequest {
            require(nonce.isNotEmpty()) { "invalid_request: 'nonce' must not be empty" }
            require(state == null || state!!.isNotEmpty()) {
                "invalid_request: 'state' must be a non-empty string"
            }
            if (responseMode.isDcApi) {
                require(responseUri == null) { "responseUri must be null for DC_API response mode" }
                if (expectedOrigins != null) {
                    require(verifierIdentities.isNotEmpty()) {
                        "expectedOrigins is only supported for signed DC_API requests"
                    }
                    require(expectedOrigins!!.isNotEmpty()) {
                        "expectedOrigins must not be empty"
                    }
                    require(expectedOrigins!!.all { it.isNotBlank() }) {
                        "expectedOrigins entries must not be blank"
                    }
                } else if (verifierIdentities.isNotEmpty()) {
                    require(!origin.isNullOrBlank()) {
                        "origin must be non-blank for signed DC_API requests"
                    }
                }
            } else {
                require(expectedOrigins == null) {
                    "expectedOrigins is only supported for signed DC_API requests"
                }
                require(!responseUri.isNullOrBlank()) {
                    "responseUri must be non-blank for DIRECT_POST response mode"
                }
            }
            require(expiresIn == null || expiresIn!! > Duration.ZERO) {
                "expiresIn must be positive"
            }
            require(audience == null || audience!!.isNotBlank()) {
                "audience must not be blank"
            }
            if (walletNonce != null) {
                require(walletNonce!!.isNotBlank()) { "walletNonce must not be blank" }
                require(verifierIdentities.isNotEmpty()) {
                    "walletNonce is only supported for signed OpenID4VP requests"
                }
            }
            for (identity in verifierIdentities) {
                val cid = identity.clientId
                require(!cid.isNullOrBlank()) {
                    "clientId must be non-blank for signed OpenID4VP requests"
                }
                require(!cid.startsWith("origin:") && !cid.startsWith("web-origin:")) {
                    "clientId '$cid' uses a reserved origin prefix forbidden in OpenID4VP requests"
                }
            }
            require(responseEncryptionKeyId == null || responseEncryptionKeyId!!.isNotBlank()) {
                "responseEncryptionKeyId must not be blank"
            }
            val encKey = responseEncryptionKey
            require(encKey != null || responseEncryptionKeyId == null) {
                "responseEncryptionKeyId requires responseEncryptionKey"
            }
            require(encKey != null || responseEncryptionAlg == null) {
                "responseEncryptionAlg requires responseEncryptionKey"
            }
            if (responseMode.isEncrypted) {
                require(encKey != null) {
                    "responseEncryptionKey is required for encrypted response_mode '${responseMode.wireValue}'"
                }
            } else {
                require(encKey == null) {
                    "responseEncryptionKey must be null for unencrypted response_mode '${responseMode.wireValue}'"
                }
                require(clientMetadata == null || clientMetadata!!.jwks.isEmpty()) {
                    "clientMetadata.jwks must be empty when responseEncryptionKey is null"
                }
                require(clientMetadata == null || clientMetadata!!.encryptedResponseEncValuesSupported == null) {
                    "clientMetadata.encryptedResponseEncValuesSupported requires responseEncryptionKey"
                }
            }

            val resolvedJwks = if (encKey != null) {
                val meta = clientMetadata
                if (meta != null && meta.jwks.isNotEmpty()) {
                    val matched = meta.findEncryptionKey(
                        publicKey = encKey,
                        expectedAlg = responseEncryptionAlg,
                    )!!
                    require(responseEncryptionKeyId == null || matched.kid == responseEncryptionKeyId) {
                        "responseEncryptionKeyId '$responseEncryptionKeyId' does not match kid '${matched.kid}' " +
                            "in clientMetadata.jwks"
                    }
                    val selected = meta.selectEncryptionKey()
                    require(OpenID4VPClientMetadata.samePublicKeyMaterial(selected.publicKey, encKey)) {
                        "clientMetadata.jwks primary encryption key does not match responseEncryptionKey"
                    }
                    meta.jwks
                } else {
                    val effectiveAlg = responseEncryptionAlg ?: when (encKey) {
                        is EcPublicKey -> Algorithm.ECDH_ES
                        else -> throw IllegalArgumentException(
                            "responseEncryptionAlg is required for ${encKey::class.simpleName} when " +
                                "clientMetadata.jwks is empty"
                        )
                    }
                    OpenID4VPClientMetadata.validateEncryptionKeyForAlg(encKey, effectiveAlg)
                    val kid = responseEncryptionKeyId
                        ?: encKey.toJwkThumbprint(Algorithm.SHA256, effectiveAlg).toBase64Url()
                    listOf(
                        OpenID4VPClientMetadata.createEncryptionJwk(
                            publicKey = encKey,
                            kid = kid,
                            alg = effectiveAlg.joseAlgorithmIdentifier!!,
                        )
                    )
                }
            } else {
                emptyList()
            }

            val allHpkeIntegrated = encKey != null &&
                OpenID4VPClientMetadata(jwks = resolvedJwks).allEncryptionKeysAreHpkeIntegrated()

            val dcqlJson = dcqlQuery.toJson()
            val resolvedClientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = clientMetadata?.vpFormatsSupported
                    ?: OpenID4VPVpFormatsSupported.defaultFor(dcqlJson),
                jwks = resolvedJwks,
                encryptedResponseEncValuesSupported = when {
                    encKey == null -> null
                    // OpenID4VP 1.1 Section 5.1: omit encrypted_response_enc_values_supported when
                    // only JOSE-HPKE Integrated Encryption keys are advertised unless caller explicitly supplied it.
                    allHpkeIntegrated -> clientMetadata?.encryptedResponseEncValuesSupported
                    else -> clientMetadata?.encryptedResponseEncValuesSupported
                        ?: OpenID4VPClientMetadata.DEFAULT_ENCRYPTED_RESPONSE_ENC_VALUES
                },
            )
            if (encKey != null && !allHpkeIntegrated) {
                resolvedClientMetadata.resolvedAllowedEncAlgorithms()
            }

            val resolvedExpectedOrigins = if (verifierIdentities.isNotEmpty() && responseMode.isDcApi) {
                (expectedOrigins ?: listOf(origin!!)).toList()
            } else {
                null
            }
            val resolvedTransactionData = encodedTransactionData.toList()
            val resolvedExtraClaims = extraClaims.toMap()

            val jsonBuildBlock: JsonObjectBuilder.() -> Unit = {
                put("response_type", DEFAULT_RESPONSE_TYPE)
                put("response_mode", responseMode.wireValue)
                responseUri?.let { put("response_uri", it) }
                if (verifierIdentities.size == 1) {
                    put("client_id", verifierIdentities.first().clientId!!)
                }
                resolvedExpectedOrigins?.let { origins ->
                    putJsonArray("expected_origins") {
                        for (expectedOrigin in origins) {
                            add(expectedOrigin)
                        }
                    }
                }
                if (verifierIdentities.isNotEmpty()) {
                    audience?.let { put("aud", it) }
                    walletNonce?.let { put("wallet_nonce", it) }
                }
                put("dcql_query", dcqlJson)
                put("nonce", nonce)
                state?.let { put("state", it) }
                put("client_metadata", resolvedClientMetadata.toJson())
                if (resolvedTransactionData.isNotEmpty()) {
                    putJsonArray("transaction_data") {
                        for (item in resolvedTransactionData) {
                            add(item)
                        }
                    }
                }
                for ((key, value) in resolvedExtraClaims) {
                    put(key, value)
                }
            }

            return when (verifierIdentities.size) {
                0 -> {
                    AuthorizationRequest(
                        responseMode = responseMode,
                        nonce = nonce,
                        dcqlQuery = dcqlQuery,
                        responseType = DEFAULT_RESPONSE_TYPE,
                        clientId = null,
                        responseUri = responseUri,
                        state = state,
                        clientMetadata = resolvedClientMetadata,
                        transactionData = resolvedTransactionData,
                        expectedOrigins = null,
                        walletNonce = null,
                        issuedAt = null,
                        notBefore = null,
                        expiresAt = null,
                        audience = null,
                        additionalClaims = resolvedExtraClaims,
                        signatureFormat = SignatureFormat.UNSIGNED,
                        rawEnvelope = SignatureEnvelope.Unsigned,
                    ).apply {
                        signaturesVerified = true
                    }
                }
                1 -> {
                    val compactJwt = buildJwt(
                        key = verifierIdentities.first().key,
                        type = REQUEST_OBJECT_JWT_TYPE,
                        creationTime = creationTime,
                        expiresIn = expiresIn,
                        builderAction = jsonBuildBlock,
                    )
                    fromJwt(compactJwt)
                }
                else -> {
                    val multisignedJson = buildMultisignedJwt(
                        keys = verifierIdentities.map { it.key },
                        type = REQUEST_OBJECT_JWT_TYPE,
                        creationTime = creationTime,
                        expiresIn = expiresIn,
                        builderAction = jsonBuildBlock,
                        header = { index -> put("client_id", verifierIdentities[index].clientId!!) },
                    )
                    fromMultisignedJws(multisignedJson)
                }
            }
        }
    }

    companion object {
        /** Default OpenID4VP `response_type` value (`"vp_token"`). */
        const val DEFAULT_RESPONSE_TYPE: String = "vp_token"

        /** Expected JWS `typ` header parameter for OpenID4VP 1.0 Request Objects (`"oauth-authz-req+jwt"`). */
        const val REQUEST_OBJECT_JWT_TYPE: String = "oauth-authz-req+jwt"

        internal const val PROTOCOL_DC_API_UNSIGNED: String = "openid4vp-v1-unsigned"
        internal const val PROTOCOL_DC_API_SIGNED: String = "openid4vp-v1-signed"
        internal const val PROTOCOL_DC_API_MULTISIGNED: String = "openid4vp-v1-multisigned"

        private val MAX_REQUEST_CLOCK_SKEW: Duration = 5.minutes
        private val SCHEME_REGEX = Regex("^[A-Za-z][A-Za-z0-9+.-]*$")

        private val STANDARD_CLAIM_NAMES = setOf(
            "response_type",
            "response_mode",
            "response_uri",
            "client_id",
            "dcql_query",
            "nonce",
            "state",
            "client_metadata",
            "transaction_data",
            "expected_origins",
            "wallet_nonce",
            "iat",
            "nbf",
            "exp",
            "aud",
            "redirect_uri",
        )

        /**
         * Parses an unsigned OpenID4VP Authorization Request claims [JsonObject].
         *
         * @param json JSON object containing OpenID4VP request parameters.
         * @return parsed unsigned [AuthorizationRequest].
         * @throws IllegalArgumentException if required fields are missing or any field is malformed.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJson(json: JsonObject): AuthorizationRequest =
            parseClaims(
                json = json,
                signatureFormat = SignatureFormat.UNSIGNED,
                rawEnvelope = SignatureEnvelope.Unsigned,
            )

        /**
         * Parses an unsigned OpenID4VP Authorization Request from a JSON string with bounded nesting depth.
         *
         * @param json JSON-encoded Authorization Request object.
         * @return parsed unsigned [AuthorizationRequest].
         * @throws IllegalArgumentException if [json] is invalid JSON, exceeds nesting depth, or
         *   contains invalid request parameters.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJsonString(json: String): AuthorizationRequest {
            val obj = try {
                Json.decodeFromStringBounded(JsonObject.serializer(), json)
            } catch (e: SerializationException) {
                throw IllegalArgumentException("Invalid AuthorizationRequest JSON", e)
            }
            return fromJson(obj)
        }

        /**
         * Parses a single-signed OpenID4VP Request Object from a compact JWS string (`jwt`).
         *
         * This parses and validates the JWS structure and payload claims without verifying the
         * cryptographic signature; callers MUST invoke [verifySignatures] before trusting the request
         * or accessing [requesterIdentities].
         *
         * @param jwt compact JWS string (`header.payload.signature`).
         * @return parsed [AuthorizationRequest] with [SignatureFormat.SINGLE_SIGNED].
         * @throws IllegalArgumentException if [jwt] is malformed or contains invalid claims.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJwt(jwt: String): AuthorizationRequest {
            require(jwt.isNotEmpty()) { "invalid_request: 'request' must be a non-empty compact JWS string" }
            val splits = jwt.split('.')
            require(splits.size == 3) { "invalid_request: malformed JWS" }
            // Validate JSON container depth on the header as well as payload up front.
            decodeJsonObjectBase64Url(
                encoded = splits[0],
                errorMessage = "invalid_request: JWS header must be a JSON object",
            )
            val payloadObj = decodeJsonObjectBase64Url(
                encoded = splits[1],
                errorMessage = "invalid_request: JWS payload must be a JSON object",
            )
            return parseClaims(
                json = payloadObj,
                signatureFormat = SignatureFormat.SINGLE_SIGNED,
                rawEnvelope = SignatureEnvelope.SingleSigned(jwt),
            )
        }

        /**
         * Parses a multisigned OpenID4VP Request Object from a JWS JSON Serialization [JsonObject],
         * accepting both top-level `{ "payload": ..., "signatures": [...] }` and wrapped
         * `{ "request": { "payload": ..., "signatures": [...] } }` per OpenID4VP 1.0 Appendix A.3.2.2.
         *
         * Callers MUST invoke [verifySignatures] before accessing [requesterIdentities].
         *
         * @param jws JWS JSON Serialization object or wrapper containing `"request"`.
         * @return parsed [AuthorizationRequest] with [SignatureFormat.MULTISIGNED].
         * @throws IllegalArgumentException if [jws] or its payload claims are malformed.
         */
        @Throws(IllegalArgumentException::class)
        fun fromMultisignedJws(jws: JsonObject): AuthorizationRequest {
            val unwrapped = if (jws.containsKey("request")) {
                jws["request"] as? JsonObject
                    ?: throw IllegalArgumentException(
                        "invalid_request: 'request' must be a JSON object for openid4vp-v1-multisigned"
                    )
            } else {
                jws
            }
            val payloadB64 = requireNonEmptyStringField(unwrapped, "payload")
            val payloadObj = decodeJsonObjectBase64Url(
                encoded = payloadB64,
                errorMessage = "invalid_request: multisigned payload must be a JSON object",
            )
            val signatures = unwrapped["signatures"] as? JsonArray
                ?: throw IllegalArgumentException(
                    "invalid_request: 'signatures' is missing or invalid in multisigned request"
                )
            require(signatures.isNotEmpty()) {
                "invalid_request: 'signatures' must not be empty in multisigned request"
            }
            for (item in signatures) {
                val sigObj = item as? JsonObject
                    ?: throw IllegalArgumentException("invalid_request: 'signatures' entry must be a JSON object")
                requireNonEmptyStringField(sigObj, "protected")
                requireNonEmptyStringField(sigObj, "signature")
            }
            return parseClaims(
                json = payloadObj,
                signatureFormat = SignatureFormat.MULTISIGNED,
                rawEnvelope = SignatureEnvelope.Multisigned(unwrapped),
            )
        }

        /**
         * Parses a multisigned OpenID4VP Request Object from a JSON string with bounded nesting depth.
         *
         * Callers MUST invoke [verifySignatures] before accessing [requesterIdentities].
         *
         * @param jws JSON string containing JWS JSON Serialization.
         * @return parsed [AuthorizationRequest] with [SignatureFormat.MULTISIGNED].
         * @throws IllegalArgumentException if [jws] is invalid JSON, exceeds nesting depth, or
         *   contains invalid structure/claims.
         */
        @Throws(IllegalArgumentException::class)
        fun fromMultisignedJwsString(jws: String): AuthorizationRequest {
            val obj = try {
                Json.decodeFromStringBounded(JsonObject.serializer(), jws)
            } catch (e: SerializationException) {
                throw IllegalArgumentException("Invalid multisigned JWS JSON", e)
            }
            return fromMultisignedJws(obj)
        }

        /**
         * Parses an OpenID4VP 1.0 W3C Digital Credentials API request given its [protocol] and
         * `data` [JsonObject].
         *
         * Enforces strict separation between unsigned (`"openid4vp-v1-unsigned"`), single-signed
         * (`"openid4vp-v1-signed"`), and multisigned (`"openid4vp-v1-multisigned"`) envelopes, and
         * requires `response_mode` to be `dc_api` or `dc_api.jwt`.
         *
         * Callers MUST invoke [verifySignatures] and [validateOrigin] before presenting credentials.
         *
         * @param protocol W3C Digital Credentials API `protocol` identifier.
         * @param data W3C Digital Credentials API `data` JSON object.
         * @return parsed [AuthorizationRequest].
         * @throws IllegalArgumentException if [protocol], wire packaging, or request claims are
         *   invalid or disallowed for DC API.
         */
        @Throws(IllegalArgumentException::class)
        fun fromDcApiData(
            protocol: String,
            data: JsonObject,
        ): AuthorizationRequest {
            val request = when (protocol) {
                PROTOCOL_DC_API_UNSIGNED -> {
                    require(
                        !data.containsKey("request") &&
                            !data.containsKey("signatures") &&
                            !data.containsKey("payload")
                    ) {
                        "invalid_request: unsigned request must not contain 'request', 'signatures', or 'payload'"
                    }
                    fromJson(data)
                }
                PROTOCOL_DC_API_SIGNED -> {
                    val requestPrim = data["request"] as? JsonPrimitive
                        ?: throw IllegalArgumentException("invalid_request: 'request' must be a compact JWS string")
                    require(requestPrim.isString && requestPrim.content.isNotEmpty()) {
                        "invalid_request: 'request' must be a non-empty compact JWS string"
                    }
                    fromJwt(requestPrim.content)
                }
                PROTOCOL_DC_API_MULTISIGNED -> fromMultisignedJws(data)
                else -> throw IllegalArgumentException("Unsupported OpenID4VP DC API protocol '$protocol'")
            }
            require(request.responseMode.isDcApi) {
                "invalid_request: response_mode '${request.responseMode.wireValue}' is not allowed for DC API"
            }
            return request
        }

        /**
         * Builds an OpenID4VP 1.0 authorization request URI for invoking a wallet via URI scheme.
         *
         * @param clientId verifier Client Identifier (e.g., `x509_san_dns:verifier.example`).
         * @param requestUri HTTPS `request_uri` from which the wallet fetches the Request Object.
         * @param requestUriMethod optional HTTP method hint (`"get"` or `"post"`), or `null` to omit.
         * @param scheme custom URI scheme name, defaulting to `"openid4vp"`.
         * @return formatted OpenID4VP authorization request URI.
         * @throws IllegalArgumentException if [scheme], [clientId], [requestUri], or
         *   [requestUriMethod] is invalid.
         */
        @Throws(IllegalArgumentException::class)
        fun buildAuthorizationRequestUri(
            clientId: String,
            requestUri: String,
            requestUriMethod: String? = null,
            scheme: String = "openid4vp",
        ): String {
            require(SCHEME_REGEX.matches(scheme)) {
                "Invalid URI scheme '$scheme'"
            }
            require(clientId.isNotBlank()) {
                "clientId must not be blank"
            }
            require(!clientId.startsWith("origin:") && !clientId.startsWith("web-origin:")) {
                "clientId '$clientId' uses a reserved origin prefix forbidden in OpenID4VP requests"
            }
            OpenID4VP.requireHttpsUri(requestUri, "request_uri")
            require(requestUriMethod == null || requestUriMethod == "get" || requestUriMethod == "post") {
                "requestUriMethod must be null, 'get', or 'post', got '$requestUriMethod'"
            }
            val query = Parameters.build {
                append("client_id", clientId)
                append("request_uri", requestUri)
                requestUriMethod?.let { append("request_uri_method", it) }
            }.formUrlEncode()
            return "$scheme://?$query"
        }

        private fun parseClaims(
            json: JsonObject,
            signatureFormat: SignatureFormat,
            rawEnvelope: SignatureEnvelope,
        ): AuthorizationRequest {
            val responseType = requireNonEmptyStringField(json, "response_type")
            require(responseType == DEFAULT_RESPONSE_TYPE) {
                "invalid_request: unsupported response_type '$responseType'"
            }
            val responseModeText = requireNonEmptyStringField(json, "response_mode")
            val responseMode = ResponseMode.fromWireValue(responseModeText)
            val nonce = requireNonEmptyStringField(json, "nonce")
            require(!json.containsKey("redirect_uri")) {
                "invalid_request: 'redirect_uri' must not be present for response_mode '$responseModeText'"
            }
            val responseUri = if (responseMode.isDcApi) {
                require(!json.containsKey("response_uri")) {
                    "invalid_request: 'response_uri' must not be present for response_mode '$responseModeText'"
                }
                null
            } else {
                requireNonEmptyStringField(json, "response_uri")
            }
            val state = if (json.containsKey("state")) {
                requireNonEmptyStringField(json, "state")
            } else {
                null
            }
            val clientId = when (signatureFormat) {
                SignatureFormat.UNSIGNED -> {
                    (json["client_id"] as? JsonPrimitive)?.takeIf { it.isString && it.content.isNotEmpty() }?.content
                }
                SignatureFormat.SINGLE_SIGNED -> requireNonEmptyStringField(json, "client_id")
                SignatureFormat.MULTISIGNED -> {
                    require(!json.containsKey("client_id")) {
                        "invalid_request: 'client_id' must not be present in multisigned request payload"
                    }
                    null
                }
            }
            val dcqlObj = json["dcql_query"] as? JsonObject
                ?: throw IllegalArgumentException("invalid_request: missing or invalid 'dcql_query'")
            val dcqlQuery = DcqlQuery.fromJson(dcqlObj)
            val clientMetadata = json["client_metadata"]?.let { elem ->
                val obj = elem as? JsonObject
                    ?: throw IllegalArgumentException("invalid_request: 'client_metadata' must be a JSON object")
                OpenID4VPClientMetadata.fromJson(obj)
            }
            val transactionData = json["transaction_data"]?.let { elem ->
                val list = elem as? JsonArray
                require(list != null && list.isNotEmpty()) {
                    "invalid_request: 'transaction_data' must be a non-empty JSON array"
                }
                list.map { entry ->
                    val prim = entry as? JsonPrimitive
                    require(prim != null && prim.isString && prim.content.isNotEmpty()) {
                        "invalid_request: 'transaction_data' entries must be non-empty strings"
                    }
                    prim.content
                }
            } ?: emptyList()
            val expectedOrigins = json["expected_origins"]?.let { elem ->
                val arr = elem as? JsonArray
                    ?: throw IllegalArgumentException("invalid_request: 'expected_origins' must be a JSON array")
                require(arr.isNotEmpty()) {
                    "invalid_request: 'expected_origins' must not be empty"
                }
                arr.map { entry ->
                    val prim = entry as? JsonPrimitive
                    require(prim != null && prim.isString && prim.content.isNotBlank()) {
                        "invalid_request: 'expected_origins' must contain only non-empty strings"
                    }
                    prim.content
                }
            }
            val walletNonce = if (json.containsKey("wallet_nonce")) {
                requireNonEmptyStringField(json, "wallet_nonce")
            } else {
                null
            }
            val issuedAt = json["iat"]?.let { parseRequestNumericDate(it, "iat") }
            val notBefore = json["nbf"]?.let { parseRequestNumericDate(it, "nbf") }
            val expiresAt = json["exp"]?.let { parseRequestNumericDate(it, "exp") }
            val audience = json["aud"]?.let { audElem ->
                when (audElem) {
                    is JsonPrimitive -> {
                        require(audElem.isString && audElem.content.isNotBlank()) {
                            "invalid_request: invalid 'aud' claim in Request Object"
                        }
                        listOf(audElem.content)
                    }
                    is JsonArray -> {
                        require(audElem.isNotEmpty()) {
                            "invalid_request: invalid 'aud' claim in Request Object"
                        }
                        audElem.map { entry ->
                            val prim = entry as? JsonPrimitive
                            require(prim != null && prim.isString && prim.content.isNotBlank()) {
                                "invalid_request: invalid 'aud' claim in Request Object"
                            }
                            prim.content
                        }
                    }
                    else -> throw IllegalArgumentException(
                        "invalid_request: invalid 'aud' claim in Request Object"
                    )
                }
            }
            val additionalClaims = buildMap {
                for ((k, v) in json) {
                    if (k !in STANDARD_CLAIM_NAMES) {
                        put(k, v)
                    }
                }
            }
            return AuthorizationRequest(
                responseMode = responseMode,
                nonce = nonce,
                dcqlQuery = dcqlQuery,
                responseType = responseType,
                clientId = clientId,
                responseUri = responseUri,
                state = state,
                clientMetadata = clientMetadata,
                transactionData = transactionData,
                expectedOrigins = expectedOrigins,
                walletNonce = walletNonce,
                issuedAt = issuedAt,
                notBefore = notBefore,
                expiresAt = expiresAt,
                audience = audience,
                additionalClaims = additionalClaims,
                signatureFormat = signatureFormat,
                rawEnvelope = rawEnvelope,
            ).apply {
                rawClaimsJson = json
            }
        }

        private fun decodeJsonObjectBase64Url(encoded: String, errorMessage: String): JsonObject {
            val rawJson = try {
                encoded.fromBase64Url().decodeToString()
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException(errorMessage, e)
            }
            val element = try {
                Json.parseToJsonElementBounded(rawJson)
            } catch (e: SerializationException) {
                throw IllegalArgumentException(errorMessage, e)
            }
            return element as? JsonObject ?: throw IllegalArgumentException(errorMessage)
        }

        private fun requireNonEmptyStringField(obj: JsonObject, name: String): String {
            val prim = obj[name] as? JsonPrimitive
                ?: throw IllegalArgumentException("invalid_request: missing or invalid '$name'")
            require(prim.isString && prim.content.isNotEmpty()) {
                "invalid_request: '$name' must be a non-empty string"
            }
            return prim.content
        }

        private fun requireJwtType(headerObj: JsonObject) {
            val typPrim = headerObj["typ"] as? JsonPrimitive
            require(typPrim != null && typPrim.isString && typPrim.content == REQUEST_OBJECT_JWT_TYPE) {
                "invalid_request: expected JWT type $REQUEST_OBJECT_JWT_TYPE, got ${headerObj["typ"]}"
            }
        }

        private fun parseRequestNumericDate(element: JsonElement, claimName: String): Instant = try {
            element.toNumericDateInstant(claimName)
        } catch (e: IllegalStateException) {
            throw IllegalArgumentException("invalid_request: invalid '$claimName' claim in Request Object", e)
        }
    }
}

/**
 * Builds an [AuthorizationRequest] using a type-safe DSL and signs it if one or more
 * [VerifierIdentity] instances are added.
 *
 * When signed or multisigned, callers must invoke [AuthorizationRequest.verifySignatures] before
 * accessing [AuthorizationRequest.requesterIdentities].
 *
 * @param responseMode OpenID4VP `response_mode` for this request.
 * @param nonce request `nonce`.
 * @param dcqlQuery DCQL query requesting credentials and claims.
 * @param builderAction configuration block invoked on [AuthorizationRequest.Builder].
 * @return the constructed (and optionally signed) [AuthorizationRequest].
 * @throws IllegalArgumentException if request configuration violates OpenID4VP 1.0 constraints.
 */
@Throws(IllegalArgumentException::class, CancellationException::class)
suspend inline fun buildAuthorizationRequest(
    responseMode: AuthorizationRequest.ResponseMode,
    nonce: String,
    dcqlQuery: DcqlQuery,
    builderAction: AuthorizationRequest.Builder.() -> Unit = {},
): AuthorizationRequest {
    val builder = AuthorizationRequest.Builder(
        responseMode = responseMode,
        nonce = nonce,
        dcqlQuery = dcqlQuery,
    )
    builder.builderAction()
    return builder.build()
}

private const val HPKE_SESSION_INFO_SEPARATOR: Byte = 0xFF.toByte()
private const val HPKE_SESSION_INFO_REDIRECT_PREFIX = "OpenID4VP-si"
private const val HPKE_SESSION_INFO_DC_API_PREFIX = "OpenID4VPDCAPI-si"

private fun requireAsciiString(value: String, fieldName: String, allowBlank: Boolean = false): ByteArray {
    if (allowBlank) {
        require(value.isNotEmpty()) { "$fieldName must not be empty" }
    } else {
        require(value.isNotBlank()) { "$fieldName must not be blank" }
    }
    return ByteArray(value.length) { i ->
        val code = value[i].code
        require(code <= 0x7F) {
            "$fieldName must contain only ASCII characters for OpenID4VP HPKE session_info"
        }
        code.toByte()
    }
}

/**
 * Computes the OpenID4VP 1.1 Section 8.3.1 HPKE `session_info` byte sequence for redirect-based
 * encrypted responses (`response_mode=direct_post.jwt`):
 *
 * `ASCII("OpenID4VP-si") || 0xFF || ASCII(clientId) || 0xFF || ASCII(nonce) || 0xFF || ASCII(responseUri)`
 *
 * @param clientId the Authorization Request `client_id` (including Client Identifier Prefix).
 * @param nonce the Authorization Request `nonce`.
 * @param responseUri the Authorization Request `response_uri` (or `redirect_uri`).
 * @return the encoded `session_info` bytes for HPKE `info` (Integrated Encryption) or
 *   `recipient_extra_info` (Key Encryption).
 * @throws IllegalArgumentException if any input is empty/blank or contains non-ASCII characters.
 */
@Throws(IllegalArgumentException::class)
fun computeOpenID4VPHpkeSessionInfo(
    clientId: String,
    nonce: String,
    responseUri: String,
): ByteString {
    val prefixBytes = HPKE_SESSION_INFO_REDIRECT_PREFIX.encodeToByteArray()
    val clientIdBytes = requireAsciiString(clientId, "clientId")
    val nonceBytes = requireAsciiString(nonce, "nonce", allowBlank = true)
    val responseUriBytes = requireAsciiString(responseUri, "responseUri")
    return buildByteString(prefixBytes.size + clientIdBytes.size + nonceBytes.size + responseUriBytes.size + 3) {
        append(prefixBytes)
        append(HPKE_SESSION_INFO_SEPARATOR)
        append(clientIdBytes)
        append(HPKE_SESSION_INFO_SEPARATOR)
        append(nonceBytes)
        append(HPKE_SESSION_INFO_SEPARATOR)
        append(responseUriBytes)
    }
}

/**
 * Computes the OpenID4VP 1.1 Section 8.3.1 HPKE `session_info` byte sequence for W3C Digital
 * Credentials API encrypted responses (`response_mode=dc_api.jwt`):
 *
 * `ASCII("OpenID4VPDCAPI-si") || 0xFF || ASCII(origin) || 0xFF || ASCII(nonce)`
 *
 * Per OpenID4VP 1.1 Section 8.3.1, [origin] MUST NOT be prefixed with `"origin:"` (or
 * `"web-origin:"`).
 *
 * @param origin the unprefixed ASCII caller origin (e.g. `"https://example.com"`).
 * @param nonce the Authorization Request `nonce`.
 * @return the encoded `session_info` bytes for HPKE `info` (Integrated Encryption) or
 *   `recipient_extra_info` (Key Encryption).
 * @throws IllegalArgumentException if [origin] or [nonce] is empty/blank, contains non-ASCII
 *   characters, or if [origin] starts with `"origin:"` or `"web-origin:"`.
 */
@Throws(IllegalArgumentException::class)
fun computeOpenID4VPDcApiHpkeSessionInfo(
    origin: String,
    nonce: String,
): ByteString {
    require(!origin.startsWith("origin:") && !origin.startsWith("web-origin:")) {
        "origin for OpenID4VP DC API HPKE session_info must not be prefixed with 'origin:' or 'web-origin:'"
    }
    val prefixBytes = HPKE_SESSION_INFO_DC_API_PREFIX.encodeToByteArray()
    val originBytes = requireAsciiString(origin, "origin")
    val nonceBytes = requireAsciiString(nonce, "nonce", allowBlank = true)
    return buildByteString(prefixBytes.size + originBytes.size + nonceBytes.size + 2) {
        append(prefixBytes)
        append(HPKE_SESSION_INFO_SEPARATOR)
        append(originBytes)
        append(HPKE_SESSION_INFO_SEPARATOR)
        append(nonceBytes)
    }
}

internal suspend fun computeOpenID4VPSessionTranscript(
    requestorId: String,
    nonce: String,
    responseEncryptionKey: PublicKey?,
    responseUri: String?,
    responseEncryptionAlg: Algorithm? = null,
): DataItem {
    val jwkThumbPrint = if (responseEncryptionKey != null) {
        if (responseEncryptionAlg != null) {
            responseEncryptionKey.toJwkThumbprint(Algorithm.SHA256, responseEncryptionAlg)
        } else if (responseEncryptionKey is EcPublicKey) {
            responseEncryptionKey.toJwkThumbprint(Algorithm.SHA256)
        } else {
            throw IllegalArgumentException(
                "responseEncryptionAlg is required to compute AKP JWK thumbprint for " +
                    "${responseEncryptionKey::class.simpleName}"
            )
        }
    } else {
        null
    }
    val handoverInfo = Cbor.encode(
        buildCborArray {
            add(requestorId)
            add(nonce)
            add(if (jwkThumbPrint == null) Simple.NULL else Bstr(jwkThumbPrint))
            responseUri?.let { add(it) }
        }
    )
    val handoverInfoDigest = Crypto.digest(Algorithm.SHA256, handoverInfo)
    val handoverId = if (responseUri == null) {
        "OpenID4VPDCAPIHandover"
    } else {
        "OpenID4VPHandover"
    }
    return buildCborArray {
        add(Simple.NULL) // DeviceEngagementBytes
        add(Simple.NULL) // EReaderKeyBytes
        addCborArray {
            add(handoverId)
            add(handoverInfoDigest)
        }
    }
}
