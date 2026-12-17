package org.multipaz.openid.vp

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.PublicKey
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.OpenID4VPErrorResponseException
import org.multipaz.openid.validateOpenID4VPErrorCode
import org.multipaz.openid.validateOpenID4VPErrorDescription
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.securearea.KeyInvalidatedException
import org.multipaz.securearea.KeyLockedException
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.toBase64UrlBytes
import kotlin.coroutines.cancellation.CancellationException
import kotlin.experimental.ExperimentalObjCName
import kotlin.native.ObjCName
import kotlin.random.Random

/**
 * Sealed representation of an OpenID4VP 1.0 Authorization Response envelope (Section 8):
 * either [Success] containing a [VpToken], or [Error] containing a Section 8.5 error response.
 */
@OptIn(ExperimentalObjCName::class)
@ObjCName("OpenID4VPAuthorizationResponse")
sealed class AuthorizationResponse {
    /** Optional OAuth `state` parameter echoed in the response, or `null` if omitted. */
    abstract val state: String?

    /**
     * Successful OpenID4VP Authorization Response carrying [vpToken] and optional [state].
     *
     * @property vpToken the returned [VpToken].
     * @property state optional echoed `state` parameter, or `null`.
     */
    data class Success(
        val vpToken: VpToken,
        override val state: String? = null,
    ) : AuthorizationResponse() {
        init {
            require(state == null || state.isNotEmpty()) {
                "OpenID4VP response 'state' must be a non-empty string"
            }
        }
    }

    /**
     * OpenID4VP 1.0 Section 8.5 Error Response (`error`, optional `error_description`, optional `state`).
     *
     * @property error the OAuth 2.0 / OpenID4VP error code (RFC 6749 `NQCHAR`).
     * @property errorDescription optional human-readable error description without control chars.
     * @property state optional echoed `state` parameter, or `null`.
     */
    data class Error(
        val error: String,
        val errorDescription: String? = null,
        override val state: String? = null,
    ) : AuthorizationResponse() {
        init {
            validateOpenID4VPErrorCode(error)
            errorDescription?.let { validateOpenID4VPErrorDescription(it) }
            require(state == null || state.isNotEmpty()) {
                "OpenID4VP response 'state' must be a non-empty string"
            }
        }

        /**
         * Converts this [Error] into an [OpenID4VPErrorResponseException].
         *
         * @return an [OpenID4VPErrorResponseException] representing this error response.
         */
        fun toException(): OpenID4VPErrorResponseException =
            OpenID4VPErrorResponseException(
                error = error,
                errorDescription = errorDescription,
                state = state,
            )
    }

    /**
     * Serializes this unencrypted response payload (`vp_token` or `error`, plus optional `state`)
     * to a [JsonObject].
     *
     * @return the unencrypted response payload as a [JsonObject].
     */
    fun toJson(): JsonObject = when (this) {
        is Success -> buildJsonObject {
            put("vp_token", vpToken.toJson())
            state?.let { put("state", it) }
        }
        is Error -> buildJsonObject {
            put("error", error)
            errorDescription?.let { put("error_description", it) }
            state?.let { put("state", it) }
        }
    }

    /**
     * Serializes this unencrypted response payload to a JSON string.
     *
     * @return the unencrypted response payload serialized as a JSON string.
     */
    fun toJsonString(): String = Json.encodeToString(JsonObject.serializer(), toJson())

    /**
     * Serializes this unencrypted response into URL-encoded form parameters (`Map<String, String>`)
     * suitable for `response_mode=direct_post`.
     *
     * @return URL-encoded form parameters for `response_mode=direct_post`.
     */
    fun toDirectPostParams(): Map<String, String> = when (this) {
        is Success -> buildMap {
            put("vp_token", vpToken.toJsonString())
            state?.let { put("state", it) }
        }
        is Error -> buildMap {
            put("error", error)
            errorDescription?.let { put("error_description", it) }
            state?.let { put("state", it) }
        }
    }

    /**
     * Serializes this unencrypted response into a W3C Digital Credentials API `data` [JsonObject]
     * suitable for `response_mode=dc_api`.
     *
     * @return the W3C Digital Credentials API `data` [JsonObject].
     */
    fun toDcApiData(): JsonObject = toJson()

    /**
     * Encrypts this response into a compact JWE string (`response_mode=direct_post.jwt` or
     * `dc_api.jwt`) targeting [recipientPublicKey] using [alg] (`ECDH-ES` or a JOSE-HPKE
     * algorithm per OpenID4VP 1.1 Section 8.3.1).
     *
     * - When [alg] is [Algorithm.ECDH_ES], [encAlgorithm] must be non-null, [sessionInfo] must be
     *   `null`, `apv` is bound to [nonce], and a random `apu` is generated.
     * - When [alg] is a JOSE-HPKE Integrated Encryption algorithm (`HPKE-0`..`HPKE-13`),
     *   [encAlgorithm] must be `null` and [sessionInfo] (computed via
     *   [computeOpenID4VPHpkeSessionInfo] or [computeOpenID4VPDcApiHpkeSessionInfo]) must be
     *   non-empty and is bound into HPKE `info`.
     * - When [alg] is a JOSE-HPKE Key Encryption algorithm (`HPKE-*-KE`), [encAlgorithm] must be
     *   non-null and [sessionInfo] must be non-empty and is bound into `Recipient_structure` as
     *   `recipient_extra_info`.
     *
     * @param recipientPublicKey verifier public encryption key ([EcPublicKey],
     *   [org.multipaz.crypto.MlKemPublicKey], or [org.multipaz.crypto.HybridKemPublicKey]).
     * @param encAlgorithm JWE content encryption (`enc`) algorithm (e.g., [Algorithm.A128GCM]), or
     *   `null` when [alg] uses JOSE-HPKE Integrated Encryption.
     * @param nonce OpenID4VP request `nonce` (bound into `apv` for `ECDH-ES`).
     * @param kid optional JWK `kid` placed in the JWE protected header.
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param random source of randomness used for `apu` and ephemeral key/IV generation.
     * @param alg JWE `alg` algorithm ([Algorithm.ECDH_ES] or a JOSE-HPKE algorithm), defaulting to
     *   [Algorithm.ECDH_ES].
     * @param sessionInfo OpenID4VP 1.1 Section 8.3.1 HPKE `session_info` bytes; required and
     *   non-empty when [alg] is JOSE-HPKE, and must be `null` for `ECDH-ES`.
     * @return compact JWE serialization.
     * @throws IllegalArgumentException if [nonce] is empty, [compressionLevel] is out of `1..9`,
     *   [alg]/[encAlgorithm]/[recipientPublicKey] are incompatible, or [sessionInfo] presence is
     *   invalid for [alg].
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun encrypt(
        recipientPublicKey: PublicKey,
        encAlgorithm: Algorithm?,
        nonce: String,
        kid: String? = null,
        compressionLevel: Int? = null,
        random: Random = Crypto.secureRandom,
        alg: Algorithm = Algorithm.ECDH_ES,
        sessionInfo: ByteString? = null,
    ): String {
        require(nonce.isNotEmpty()) { "nonce must not be empty when encrypting OpenID4VP response" }
        require(compressionLevel == null || compressionLevel in 1..9) {
            "jweCompressionLevel must be null or in 1..9, got $compressionLevel"
        }
        return when {
            alg == Algorithm.ECDH_ES -> {
                require(recipientPublicKey is EcPublicKey) {
                    "ECDH-ES requires an EcPublicKey, got ${recipientPublicKey::class.simpleName}"
                }
                require(encAlgorithm != null) {
                    "encAlgorithm is required for ECDH-ES response encryption"
                }
                require(sessionInfo == null) {
                    "sessionInfo is only applicable to JOSE-HPKE response encryption"
                }
                val walletGeneratedNonce = random.nextBytes(16).toBase64UrlBytes()
                JsonWebEncryption.encrypt(
                    claimsSet = toJson(),
                    recipientPublicKey = recipientPublicKey,
                    encAlg = encAlgorithm,
                    apu = walletGeneratedNonce.encodeToByteString(),
                    apv = nonce.encodeToByteString(),
                    random = random,
                    kid = kid,
                    compressionLevel = compressionLevel,
                )
            }
            alg.isJoseHpke -> {
                require(sessionInfo != null && sessionInfo.size > 0) {
                    "OpenID4VP 1.1 session_info is required for JOSE-HPKE response encryption"
                }
                JsonWebEncryption.encryptHpke(
                    claimsSet = toJson(),
                    recipientPublicKey = recipientPublicKey,
                    alg = alg,
                    encAlg = encAlgorithm,
                    kid = kid,
                    info = sessionInfo,
                    compressionLevel = compressionLevel,
                    random = random,
                )
            }
            else -> throw IllegalArgumentException(
                "Unsupported OpenID4VP response encryption algorithm $alg"
            )
        }
    }

    /**
     * Encrypts this response into a compact JWE string using the encryption parameters resolved from
     * [authorizationRequest].
     *
     * When the selected JWK in `client_metadata.jwks` uses JOSE-HPKE (OpenID4VP 1.1 Section 8.3.1),
     * automatically computes and binds `session_info`:
     * - For `direct_post.jwt`, uses `authorizationRequest.clientId`, `authorizationRequest.nonce`,
     *   and `authorizationRequest.responseUri`.
     * - For `dc_api.jwt`, requires a non-blank unprefixed [origin] and binds `(origin, nonce)`.
     *
     * @param authorizationRequest the encrypted OpenID4VP request (`dc_api.jwt` or `direct_post.jwt`).
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param random source of randomness used for `apu` and ephemeral key/IV generation.
     * @param origin caller origin required for `dc_api.jwt` responses encrypted with JOSE-HPKE;
     *   ignored for `ECDH-ES` and `direct_post.jwt`.
     * @return compact JWE serialization.
     * @throws IllegalArgumentException if [authorizationRequest] is not encrypted, its encryption
     *   parameters are invalid, or required HPKE `session_info` inputs are missing.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun encrypt(
        authorizationRequest: AuthorizationRequest,
        compressionLevel: Int? = null,
        random: Random = Crypto.secureRandom,
        origin: String? = null,
    ): String {
        val params = authorizationRequest.resolveResponseEncryptionParameters()
            ?: throw IllegalArgumentException(
                "AuthorizationRequest does not use an encrypted response_mode " +
                    "('${authorizationRequest.responseMode.wireValue}')"
            )
        val sessionInfo = if (params.alg.isJoseHpke) {
            if (authorizationRequest.responseMode.isDcApi) {
                val cleanOrigin = origin?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException(
                        "origin is required when encrypting a dc_api.jwt response with JOSE-HPKE"
                    )
                computeOpenID4VPDcApiHpkeSessionInfo(
                    origin = cleanOrigin,
                    nonce = authorizationRequest.nonce,
                )
            } else {
                val cid = authorizationRequest.clientId?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException(
                        "client_id is required when encrypting a direct_post.jwt response with JOSE-HPKE"
                    )
                val rUri = authorizationRequest.responseUri?.takeIf { it.isNotBlank() }
                    ?: throw IllegalArgumentException(
                        "response_uri is required when encrypting a direct_post.jwt response with JOSE-HPKE"
                    )
                computeOpenID4VPHpkeSessionInfo(
                    clientId = cid,
                    nonce = authorizationRequest.nonce,
                    responseUri = rUri,
                )
            }
        } else {
            null
        }
        return encrypt(
            recipientPublicKey = params.publicKey,
            encAlgorithm = params.encAlgorithm,
            nonce = authorizationRequest.nonce,
            kid = params.kid,
            compressionLevel = compressionLevel,
            random = random,
            alg = params.alg,
            sessionInfo = sessionInfo,
        )
    }

    /**
     * Encrypts this response into `direct_post.jwt` form parameters (`mapOf("response" to jwe)`).
     *
     * Per OpenID4VP 1.0/1.1 Section 8.3, `state` stays inside the encrypted JWE payload and is not
     * duplicated in outer form parameters. When [alg] is a JOSE-HPKE algorithm, [clientId] and
     * [responseUri] are required to compute OpenID4VP 1.1 Section 8.3.1 `session_info`.
     *
     * @param recipientPublicKey verifier public encryption key ([EcPublicKey],
     *   [org.multipaz.crypto.MlKemPublicKey], or [org.multipaz.crypto.HybridKemPublicKey]).
     * @param encAlgorithm JWE content encryption (`enc`) algorithm, or `null` when [alg] uses
     *   JOSE-HPKE Integrated Encryption.
     * @param nonce OpenID4VP request `nonce`.
     * @param kid optional JWK `kid` placed in the JWE protected header.
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param random source of randomness used for `apu` and ephemeral key/IV generation.
     * @param alg JWE `alg` algorithm ([Algorithm.ECDH_ES] or a JOSE-HPKE algorithm), defaulting to
     *   [Algorithm.ECDH_ES].
     * @param clientId verifier `client_id`, required when [alg] is a JOSE-HPKE algorithm.
     * @param responseUri verifier `response_uri`, required when [alg] is a JOSE-HPKE algorithm.
     * @return form parameters mapping `"response"` to the encrypted compact JWE string.
     * @throws IllegalArgumentException if encryption parameters are invalid or [clientId] or
     *   [responseUri] is missing when [alg] is a JOSE-HPKE algorithm.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun toEncryptedDirectPostParams(
        recipientPublicKey: PublicKey,
        encAlgorithm: Algorithm?,
        nonce: String,
        kid: String? = null,
        compressionLevel: Int? = null,
        random: Random = Crypto.secureRandom,
        alg: Algorithm = Algorithm.ECDH_ES,
        clientId: String? = null,
        responseUri: String? = null,
    ): Map<String, String> {
        val sessionInfo = if (alg.isJoseHpke) {
            val cid = clientId?.takeIf { it.isNotBlank() }
                ?: throw IllegalArgumentException(
                    "clientId is required for direct_post.jwt JOSE-HPKE response encryption"
                )
            val rUri = responseUri?.takeIf { it.isNotBlank() }
                ?: throw IllegalArgumentException(
                    "responseUri is required for direct_post.jwt JOSE-HPKE response encryption"
                )
            computeOpenID4VPHpkeSessionInfo(
                clientId = cid,
                nonce = nonce,
                responseUri = rUri,
            )
        } else {
            null
        }
        return mapOf(
            "response" to encrypt(
                recipientPublicKey = recipientPublicKey,
                encAlgorithm = encAlgorithm,
                nonce = nonce,
                kid = kid,
                compressionLevel = compressionLevel,
                random = random,
                alg = alg,
                sessionInfo = sessionInfo,
            )
        )
    }

    /**
     * Encrypts this response into `direct_post.jwt` form parameters using [authorizationRequest].
     *
     * @param authorizationRequest the encrypted `direct_post.jwt` authorization request.
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param random source of randomness used for `apu` and ephemeral key/IV generation.
     * @return form parameters mapping `"response"` to the encrypted compact JWE string.
     * @throws IllegalArgumentException if [authorizationRequest] is not encrypted or its encryption
     *   parameters or [compressionLevel] are invalid.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun toEncryptedDirectPostParams(
        authorizationRequest: AuthorizationRequest,
        compressionLevel: Int? = null,
        random: Random = Crypto.secureRandom,
    ): Map<String, String> = mapOf(
        "response" to encrypt(
            authorizationRequest = authorizationRequest,
            compressionLevel = compressionLevel,
            random = random,
        )
    )

    /**
     * Encrypts this response into a W3C Digital Credentials API `data` [JsonObject] (`{ "response": jwe }`).
     *
     * When [alg] is a JOSE-HPKE algorithm, [origin] is required to compute OpenID4VP 1.1 Section
     * 8.3.1 `session_info`.
     *
     * @param recipientPublicKey verifier public encryption key ([EcPublicKey],
     *   [org.multipaz.crypto.MlKemPublicKey], or [org.multipaz.crypto.HybridKemPublicKey]).
     * @param encAlgorithm JWE content encryption (`enc`) algorithm, or `null` when [alg] uses
     *   JOSE-HPKE Integrated Encryption.
     * @param nonce OpenID4VP request `nonce`.
     * @param kid optional JWK `kid` placed in the JWE protected header.
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param random source of randomness used for `apu` and ephemeral key/IV generation.
     * @param alg JWE `alg` algorithm ([Algorithm.ECDH_ES] or a JOSE-HPKE algorithm), defaulting to
     *   [Algorithm.ECDH_ES].
     * @param origin caller origin, required when [alg] is a JOSE-HPKE algorithm.
     * @return the encrypted W3C Digital Credentials API `data` [JsonObject].
     * @throws IllegalArgumentException if encryption parameters are invalid or [origin] is missing
     *   when [alg] is a JOSE-HPKE algorithm.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun toEncryptedDcApiData(
        recipientPublicKey: PublicKey,
        encAlgorithm: Algorithm?,
        nonce: String,
        kid: String? = null,
        compressionLevel: Int? = null,
        random: Random = Crypto.secureRandom,
        alg: Algorithm = Algorithm.ECDH_ES,
        origin: String? = null,
    ): JsonObject {
        val sessionInfo = if (alg.isJoseHpke) {
            val cleanOrigin = origin?.takeIf { it.isNotBlank() }
                ?: throw IllegalArgumentException(
                    "origin is required for dc_api.jwt JOSE-HPKE response encryption"
                )
            computeOpenID4VPDcApiHpkeSessionInfo(
                origin = cleanOrigin,
                nonce = nonce,
            )
        } else {
            null
        }
        return buildJsonObject {
            put(
                "response",
                encrypt(
                    recipientPublicKey = recipientPublicKey,
                    encAlgorithm = encAlgorithm,
                    nonce = nonce,
                    kid = kid,
                    compressionLevel = compressionLevel,
                    random = random,
                    alg = alg,
                    sessionInfo = sessionInfo,
                ),
            )
        }
    }

    /**
     * Encrypts this response into a W3C Digital Credentials API `data` [JsonObject] using
     * [authorizationRequest].
     *
     * @param authorizationRequest the encrypted DC API authorization request (`dc_api.jwt`).
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param random source of randomness used for `apu` and ephemeral key/IV generation.
     * @param origin caller origin required when encrypting with JOSE-HPKE (OpenID4VP 1.1 Section 8.3.1).
     * @return the encrypted W3C Digital Credentials API `data` [JsonObject].
     * @throws IllegalArgumentException if [authorizationRequest] is not encrypted, its encryption
     *   parameters or [compressionLevel] are invalid, or [origin] is missing for JOSE-HPKE.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun toEncryptedDcApiData(
        authorizationRequest: AuthorizationRequest,
        compressionLevel: Int? = null,
        random: Random = Crypto.secureRandom,
        origin: String? = null,
    ): JsonObject = buildJsonObject {
        put(
            "response",
            encrypt(
                authorizationRequest = authorizationRequest,
                compressionLevel = compressionLevel,
                random = random,
                origin = origin,
            ),
        )
    }

    companion object {
        private val DEFAULT_ENCRYPTED_ALG_ALLOWLIST: Set<Algorithm> = setOf(Algorithm.A128GCM)

        /**
         * Parses an unencrypted OpenID4VP Authorization Response [JsonObject] into [Success] or [Error].
         *
         * Rejects encrypted envelopes carrying `"response"`, mutually exclusive `"error"` + `"vp_token"`,
         * empty `"state"`, invalid error codes/descriptions, and non-Section-8.1 `vp_token` payloads.
         *
         * @param json decoded unencrypted Authorization Response [JsonObject].
         * @return parsed [Success] or [Error].
         * @throws IllegalArgumentException if [json] is malformed, contains `"response"`, contains both
         *   `"error"` and `"vp_token"`, or lacks both.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJson(json: JsonObject): AuthorizationResponse {
            require(!json.containsKey("response")) {
                "Unexpected 'response' parameter in unencrypted AuthorizationResponse"
            }
            val state = parseOptionalStateFromJson(json, fieldLabel = "'state' in response")
            return if (json.containsKey("error")) {
                require(!json.containsKey("vp_token")) {
                    "'error' and 'vp_token' cannot both be present in response"
                }
                parseErrorFromJson(json, state)
            } else {
                val vpTokenObj = json["vp_token"] as? JsonObject
                    ?: throw IllegalArgumentException("'vp_token' is missing or invalid")
                Success(
                    vpToken = VpToken.fromJson(vpTokenObj),
                    state = state,
                )
            }
        }

        /**
         * Parses an unencrypted OpenID4VP Authorization Response JSON string with bounded nesting depth.
         *
         * @param json JSON string of an unencrypted Authorization Response.
         * @return parsed [Success] or [Error].
         * @throws IllegalArgumentException if [json] is invalid JSON, exceeds nesting depth, or is malformed.
         */
        @Throws(IllegalArgumentException::class)
        fun fromJsonString(json: String): AuthorizationResponse {
            val obj = try {
                Json.decodeFromStringBounded(JsonObject.serializer(), json)
            } catch (e: SerializationException) {
                throw IllegalArgumentException("Invalid AuthorizationResponse JSON", e)
            }
            return fromJson(obj)
        }

        /**
         * Parses and optionally decrypts URL-encoded `direct_post` / `direct_post.jwt` form parameters
         * against [authorizationRequest].
         *
         * Enforces `authorizationRequest.state` (rejecting mismatches or unexpected `state` before
         * returning [Error]), encryption mode consistency (`responseEncryptionKey` must be non-null if
         * and only if [authorizationRequest] uses `direct_post.jwt`), JWE `enc` allowlist and `kid`
         * from `authorizationRequest.clientMetadata`, optional JWE `apv` binding against
         * `authorizationRequest.nonce`, and encrypted-session unencrypted Section 8.5 error fallback.
         *
         * @param params decoded URL-encoded form parameters POSTed to `response_uri`.
         * @param authorizationRequest request to bind encryption, nonce, state, and metadata checks against.
         * @param responseEncryptionKey recipient private key when [authorizationRequest] uses `direct_post.jwt`,
         *   or `null` for `direct_post`.
         * @param maxDecompressedSize maximum allowed decompressed JWE payload size (`zip="DEF"`).
         * @param requireApv whether JWE protected header `apv` is mandatory and must match
         *   `authorizationRequest.nonce` (applicable to `ECDH-ES`; JOSE-HPKE binds `client_id`,
         *   `nonce`, and `response_uri` via OpenID4VP 1.1 Section 8.3.1 `session_info`).
         * @param expectedAlg optional explicit JWE `alg` override (`ECDH-ES` or a JOSE-HPKE
         *   algorithm) when `authorizationRequest.clientMetadata` omits `jwks` or to pin a
         *   specific algorithm for [responseEncryptionKey].
         * @return parsed [Success] or [Error].
         * @throws InvalidRequestException if `state` mismatches, is unexpected, or encrypted `'response'`
         *   is missing.
         * @throws IllegalArgumentException if encryption mode/key, parameter types, mutual exclusion,
         *   error format, `vp_token` format, or JWE validation fails.
         * @throws IllegalStateException if JWE authenticated decryption fails.
         * @throws KeyLockedException if [responseEncryptionKey] requires user authentication.
         * @throws KeyInvalidatedException if [responseEncryptionKey] is permanently invalidated.
         */
        @Throws(
            InvalidRequestException::class,
            IllegalArgumentException::class,
            IllegalStateException::class,
            KeyLockedException::class,
            KeyInvalidatedException::class,
            CancellationException::class,
        )
        suspend fun fromDirectPostParams(
            params: Map<String, String>,
            authorizationRequest: AuthorizationRequest,
            responseEncryptionKey: AsymmetricKey? = null,
            maxDecompressedSize: Int = JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE,
            requireApv: Boolean = false,
            expectedAlg: Algorithm? = null,
        ): AuthorizationResponse {
            require(authorizationRequest.responseMode.isDirectPost) {
                "fromDirectPostParams requires direct_post or direct_post.jwt request, " +
                    "was '${authorizationRequest.responseMode.wireValue}'"
            }
            require((responseEncryptionKey != null) == authorizationRequest.responseMode.isEncrypted) {
                if (authorizationRequest.responseMode.isEncrypted) {
                    "responseEncryptionKey is required for response_mode '${authorizationRequest.responseMode.wireValue}'"
                } else {
                    "responseEncryptionKey must be null for unencrypted response_mode " +
                        "'${authorizationRequest.responseMode.wireValue}'"
                }
            }
            return parseDirectPostParamsInternal(
                params = params,
                responseEncryptionKey = responseEncryptionKey,
                expectedNonce = authorizationRequest.nonce,
                clientMetadata = authorizationRequest.clientMetadata,
                expectedState = authorizationRequest.state,
                rejectUnexpectedState = true,
                maxDecompressedSize = maxDecompressedSize,
                requireApv = requireApv,
                defaultAllowedEncAlgorithms = DEFAULT_ENCRYPTED_ALG_ALLOWLIST,
                envelopeError = { msg -> throw InvalidRequestException(msg) },
                expectedClientId = authorizationRequest.clientId,
                expectedResponseUri = authorizationRequest.responseUri,
                expectedAlg = expectedAlg,
            )
        }

        /**
         * Parses and optionally decrypts URL-encoded `direct_post` / `direct_post.jwt` form parameters
         * using explicit validation parameters.
         *
         * @param params decoded URL-encoded form parameters POSTed to `response_uri`.
         * @param responseEncryptionKey recipient private key if encrypted (`direct_post.jwt`), or `null`.
         * @param expectedNonce request `nonce` for JWE `apv` / HPKE `session_info` verification
         *   (required and must be non-empty whenever [responseEncryptionKey] is non-null or
         *   [requireApv] is `true`).
         * @param clientMetadata optional `client_metadata` constraining JWE `alg`, `enc`, and `kid`.
         *   Defaults to `{A128GCM}` for `enc` when omitted (ignored for JOSE-HPKE Integrated
         *   Encryption per OpenID4VP 1.1 Section 5.1).
         * @param expectedState optional expected `state`; if non-null, response `state` must match.
         * @param rejectUnexpectedState if `true` (default) and [expectedState] is `null`, rejects responses
         *   containing `state`.
         * @param maxDecompressedSize maximum allowed decompressed JWE payload size (`zip="DEF"`).
         * @param requireApv whether JWE protected header `apv` is mandatory and must match
         *   [expectedNonce] (applicable to `ECDH-ES`; JOSE-HPKE binds `nonce` via OpenID4VP 1.1
         *   Section 8.3.1 `session_info`).
         * @param expectedClientId verifier `client_id` required for OpenID4VP 1.1 Section 8.3.1
         *   `session_info` when decrypting a JOSE-HPKE `direct_post.jwt` response.
         * @param expectedResponseUri verifier `response_uri` required for OpenID4VP 1.1 Section 8.3.1
         *   `session_info` when decrypting a JOSE-HPKE `direct_post.jwt` response.
         * @param expectedAlg optional explicit JWE `alg` override (`ECDH-ES` or a JOSE-HPKE
         *   algorithm) when [clientMetadata] omits `jwks` or to pin a specific algorithm.
         * @return parsed [Success] or [Error].
         * @throws InvalidRequestException if `state` mismatches, is unexpected, or encrypted `'response'`
         *   is missing.
         * @throws IllegalArgumentException if [expectedNonce] or HPKE `session_info` inputs are
         *   missing when required, or if parameter formats, mutual exclusion, `vp_token`, or JWE
         *   checks fail.
         * @throws IllegalStateException if JWE authenticated decryption fails.
         * @throws KeyLockedException if [responseEncryptionKey] requires user authentication.
         * @throws KeyInvalidatedException if [responseEncryptionKey] is permanently invalidated.
         */
        @Throws(
            InvalidRequestException::class,
            IllegalArgumentException::class,
            IllegalStateException::class,
            KeyLockedException::class,
            KeyInvalidatedException::class,
            CancellationException::class,
        )
        suspend fun fromDirectPostParams(
            params: Map<String, String>,
            responseEncryptionKey: AsymmetricKey? = null,
            expectedNonce: String? = null,
            clientMetadata: OpenID4VPClientMetadata? = null,
            expectedState: String? = null,
            rejectUnexpectedState: Boolean = true,
            maxDecompressedSize: Int = JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE,
            requireApv: Boolean = false,
            expectedClientId: String? = null,
            expectedResponseUri: String? = null,
            expectedAlg: Algorithm? = null,
        ): AuthorizationResponse {
            if (responseEncryptionKey != null) {
                require(!expectedNonce.isNullOrEmpty()) {
                    "expectedNonce is required when responseEncryptionKey is provided"
                }
            }
            return parseDirectPostParamsInternal(
                params = params,
                responseEncryptionKey = responseEncryptionKey,
                expectedNonce = expectedNonce,
                clientMetadata = clientMetadata,
                expectedState = expectedState,
                rejectUnexpectedState = rejectUnexpectedState,
                maxDecompressedSize = maxDecompressedSize,
                requireApv = requireApv,
                defaultAllowedEncAlgorithms = DEFAULT_ENCRYPTED_ALG_ALLOWLIST,
                envelopeError = { msg -> throw InvalidRequestException(msg) },
                expectedClientId = expectedClientId,
                expectedResponseUri = expectedResponseUri,
                expectedAlg = expectedAlg,
            )
        }

        /**
         * Parses and optionally decrypts a W3C Digital Credentials API `data` [JsonObject] against
         * [authorizationRequest].
         *
         * @param data the `data` JSON object returned by the Digital Credentials API.
         * @param authorizationRequest request to bind encryption, nonce, state, and metadata checks against.
         * @param responseEncryptionKey recipient private key when [authorizationRequest] uses `dc_api.jwt`,
         *   or `null` for `dc_api`.
         * @param maxDecompressedSize maximum allowed decompressed JWE payload size (`zip="DEF"`).
         * @param requireApv whether JWE protected header `apv` is mandatory and must match
         *   `authorizationRequest.nonce` (applicable to `ECDH-ES`; JOSE-HPKE binds `origin` and
         *   `nonce` via OpenID4VP 1.1 Section 8.3.1 `session_info`).
         * @param origin caller origin required when decrypting a `dc_api.jwt` response using
         *   JOSE-HPKE (OpenID4VP 1.1 Section 8.3.1); must not be prefixed with `"origin:"`.
         * @param expectedAlg optional explicit JWE `alg` override (`ECDH-ES` or a JOSE-HPKE
         *   algorithm) when `authorizationRequest.clientMetadata` omits `jwks` or to pin a
         *   specific algorithm for [responseEncryptionKey].
         * @return parsed [Success] or [Error].
         * @throws InvalidRequestException if `state` mismatches, is unexpected, or encrypted `'response'`
         *   is missing.
         * @throws IllegalArgumentException if encryption mode/key, parameter types, mutual exclusion,
         *   error format, `vp_token` format, HPKE `session_info` inputs, or JWE validation fails.
         * @throws IllegalStateException if JWE authenticated decryption fails.
         * @throws KeyLockedException if [responseEncryptionKey] requires user authentication.
         * @throws KeyInvalidatedException if [responseEncryptionKey] is permanently invalidated.
         */
        @Throws(
            InvalidRequestException::class,
            IllegalArgumentException::class,
            IllegalStateException::class,
            KeyLockedException::class,
            KeyInvalidatedException::class,
            CancellationException::class,
        )
        suspend fun fromDcApiData(
            data: JsonObject,
            authorizationRequest: AuthorizationRequest,
            responseEncryptionKey: AsymmetricKey? = null,
            maxDecompressedSize: Int = JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE,
            requireApv: Boolean = false,
            origin: String? = null,
            expectedAlg: Algorithm? = null,
        ): AuthorizationResponse {
            require(authorizationRequest.responseMode.isDcApi) {
                "fromDcApiData requires dc_api or dc_api.jwt request, " +
                    "was '${authorizationRequest.responseMode.wireValue}'"
            }
            require((responseEncryptionKey != null) == authorizationRequest.responseMode.isEncrypted) {
                if (authorizationRequest.responseMode.isEncrypted) {
                    "responseEncryptionKey is required for response_mode '${authorizationRequest.responseMode.wireValue}'"
                } else {
                    "responseEncryptionKey must be null for unencrypted response_mode " +
                        "'${authorizationRequest.responseMode.wireValue}'"
                }
            }
            return parseDcApiDataInternal(
                data = data,
                responseEncryptionKey = responseEncryptionKey,
                expectedNonce = authorizationRequest.nonce,
                clientMetadata = authorizationRequest.clientMetadata,
                expectedState = authorizationRequest.state,
                rejectUnexpectedState = true,
                maxDecompressedSize = maxDecompressedSize,
                requireApv = requireApv,
                defaultAllowedEncAlgorithms = DEFAULT_ENCRYPTED_ALG_ALLOWLIST,
                envelopeError = { msg -> throw InvalidRequestException(msg) },
                origin = origin,
                expectedAlg = expectedAlg,
            )
        }

        /**
         * Parses and optionally decrypts a W3C Digital Credentials API `data` [JsonObject] using
         * explicit validation parameters.
         *
         * @param data the `data` JSON object returned by the Digital Credentials API.
         * @param responseEncryptionKey recipient private key if encrypted (`dc_api.jwt`), or `null`.
         * @param expectedNonce request `nonce` for JWE `apv` / HPKE `session_info` verification
         *   (required and must be non-empty whenever [responseEncryptionKey] is non-null or
         *   [requireApv] is `true`).
         * @param clientMetadata optional `client_metadata` constraining JWE `alg`, `enc`, and `kid`.
         *   Defaults to `{A128GCM}` for `enc` when omitted (ignored for JOSE-HPKE Integrated
         *   Encryption per OpenID4VP 1.1 Section 5.1).
         * @param expectedState optional expected `state`; if non-null, response `state` must match.
         * @param rejectUnexpectedState if `true` (default) and [expectedState] is `null`, rejects responses
         *   containing `state`.
         * @param maxDecompressedSize maximum allowed decompressed JWE payload size (`zip="DEF"`).
         * @param requireApv whether JWE protected header `apv` is mandatory and must match
         *   [expectedNonce] (applicable to `ECDH-ES`; JOSE-HPKE binds `origin` and `nonce` via
         *   OpenID4VP 1.1 Section 8.3.1 `session_info`).
         * @param origin caller origin required when decrypting a `dc_api.jwt` response using
         *   JOSE-HPKE (OpenID4VP 1.1 Section 8.3.1); must not be prefixed with `"origin:"`.
         * @param expectedAlg optional explicit JWE `alg` override (`ECDH-ES` or a JOSE-HPKE
         *   algorithm) when [clientMetadata] omits `jwks` or to pin a specific algorithm.
         * @return parsed [Success] or [Error].
         * @throws InvalidRequestException if `state` mismatches, is unexpected, or encrypted `'response'`
         *   is missing.
         * @throws IllegalArgumentException if [expectedNonce] or HPKE `session_info` inputs are
         *   missing when required, or if parameter formats, mutual exclusion, `vp_token`, or JWE
         *   checks fail.
         * @throws IllegalStateException if JWE authenticated decryption fails.
         * @throws KeyLockedException if [responseEncryptionKey] requires user authentication.
         * @throws KeyInvalidatedException if [responseEncryptionKey] is permanently invalidated.
         */
        @Throws(
            InvalidRequestException::class,
            IllegalArgumentException::class,
            IllegalStateException::class,
            KeyLockedException::class,
            KeyInvalidatedException::class,
            CancellationException::class,
        )
        suspend fun fromDcApiData(
            data: JsonObject,
            responseEncryptionKey: AsymmetricKey? = null,
            expectedNonce: String? = null,
            clientMetadata: OpenID4VPClientMetadata? = null,
            expectedState: String? = null,
            rejectUnexpectedState: Boolean = true,
            maxDecompressedSize: Int = JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE,
            requireApv: Boolean = false,
            origin: String? = null,
            expectedAlg: Algorithm? = null,
        ): AuthorizationResponse {
            if (responseEncryptionKey != null) {
                require(!expectedNonce.isNullOrEmpty()) {
                    "expectedNonce is required when responseEncryptionKey is provided"
                }
            }
            return parseDcApiDataInternal(
                data = data,
                responseEncryptionKey = responseEncryptionKey,
                expectedNonce = expectedNonce,
                clientMetadata = clientMetadata,
                expectedState = expectedState,
                rejectUnexpectedState = rejectUnexpectedState,
                maxDecompressedSize = maxDecompressedSize,
                requireApv = requireApv,
                defaultAllowedEncAlgorithms = DEFAULT_ENCRYPTED_ALG_ALLOWLIST,
                envelopeError = { msg -> throw InvalidRequestException(msg) },
                origin = origin,
                expectedAlg = expectedAlg,
            )
        }

        internal suspend fun parseDirectPostParamsInternal(
            params: Map<String, String>,
            responseEncryptionKey: AsymmetricKey?,
            expectedNonce: String?,
            clientMetadata: OpenID4VPClientMetadata?,
            expectedState: String?,
            rejectUnexpectedState: Boolean,
            maxDecompressedSize: Int,
            requireApv: Boolean,
            defaultAllowedEncAlgorithms: Set<Algorithm>?,
            envelopeError: (String) -> Nothing,
            expectedClientId: String? = null,
            expectedResponseUri: String? = null,
            expectedAlg: Algorithm? = null,
        ): AuthorizationResponse {
            if (requireApv) {
                require(!expectedNonce.isNullOrEmpty()) {
                    "expectedNonce is required when requireApv is true"
                }
            }
            if (responseEncryptionKey != null) {
                return when {
                    params.containsKey("response") -> {
                        require(!params.containsKey("error")) {
                            "'error' cannot be present alongside encrypted 'response'"
                        }
                        require(!params.containsKey("vp_token")) {
                            "'vp_token' cannot be present alongside encrypted 'response'"
                        }
                        val encryptedResponse = params["response"]
                            ?.takeIf { it.isNotEmpty() }
                            ?: envelopeError("Missing encrypted 'response' parameter")
                        decryptAndParseJwePayload(
                            encryptedResponse = encryptedResponse,
                            outerHasState = params.containsKey("state"),
                            outerState = params["state"],
                            responseEncryptionKey = responseEncryptionKey,
                            expectedNonce = expectedNonce,
                            clientMetadata = clientMetadata,
                            expectedState = expectedState,
                            rejectUnexpectedState = rejectUnexpectedState,
                            maxDecompressedSize = maxDecompressedSize,
                            requireApv = requireApv,
                            defaultAllowedEncAlgorithms = defaultAllowedEncAlgorithms,
                            envelopeError = envelopeError,
                            isDcApi = false,
                            origin = null,
                            expectedClientId = expectedClientId,
                            expectedResponseUri = expectedResponseUri,
                            expectedAlg = expectedAlg,
                        )
                    }
                    params.containsKey("error") -> {
                        require(!params.containsKey("vp_token")) {
                            "'error' and 'vp_token' cannot both be present in response"
                        }
                        val hasState = params.containsKey("state")
                        val responseState = params["state"]
                        validateStateValue(
                            hasState = hasState,
                            responseState = responseState,
                            expectedState = expectedState,
                            rejectUnexpectedState = rejectUnexpectedState,
                            envelopeError = envelopeError,
                        )
                        Error(
                            error = params["error"]!!,
                            errorDescription = params["error_description"],
                            state = responseState,
                        )
                    }
                    else -> envelopeError("'response' parameter is missing")
                }
            } else {
                if (params.containsKey("response")) {
                    throw IllegalArgumentException(
                        "Unexpected 'response' parameter for unencrypted OpenID4VP response"
                    )
                }
                if (params.containsKey("error")) {
                    require(!params.containsKey("vp_token")) {
                        "'error' and 'vp_token' cannot both be present in response"
                    }
                    val hasState = params.containsKey("state")
                    val responseState = params["state"]
                    validateStateValue(
                        hasState = hasState,
                        responseState = responseState,
                        expectedState = expectedState,
                        rejectUnexpectedState = rejectUnexpectedState,
                        envelopeError = envelopeError,
                    )
                    return Error(
                        error = params["error"]!!,
                        errorDescription = params["error_description"],
                        state = responseState,
                    )
                }
                val rawVpToken = params["vp_token"]
                    ?: throw IllegalArgumentException("'vp_token' is missing or invalid")
                val vpToken = VpToken.fromJsonString(rawVpToken)
                val hasState = params.containsKey("state")
                val responseState = params["state"]
                validateStateValue(
                    hasState = hasState,
                    responseState = responseState,
                    expectedState = expectedState,
                    rejectUnexpectedState = rejectUnexpectedState,
                    envelopeError = envelopeError,
                )
                return Success(vpToken = vpToken, state = responseState)
            }
        }

        internal suspend fun parseDcApiDataInternal(
            data: JsonObject,
            responseEncryptionKey: AsymmetricKey?,
            expectedNonce: String?,
            clientMetadata: OpenID4VPClientMetadata?,
            expectedState: String?,
            rejectUnexpectedState: Boolean,
            maxDecompressedSize: Int,
            requireApv: Boolean,
            defaultAllowedEncAlgorithms: Set<Algorithm>?,
            envelopeError: (String) -> Nothing,
            mutualExclusionError: (String) -> Nothing = { msg -> throw IllegalArgumentException(msg) },
            vpTokenTypeError: (String) -> Nothing = { msg -> throw IllegalArgumentException(msg) },
            unexpectedResponseError: (String) -> Nothing = { msg -> throw IllegalArgumentException(msg) },
            origin: String? = null,
            expectedAlg: Algorithm? = null,
        ): AuthorizationResponse {
            if (requireApv) {
                require(!expectedNonce.isNullOrEmpty()) {
                    "expectedNonce is required when requireApv is true"
                }
            }
            // Validate field JSON types up front before routing.
            if (data.containsKey("response")) {
                val prim = data["response"] as? JsonPrimitive
                require(prim != null && prim.isString) { "'response' must be a string" }
            }
            if (data.containsKey("state")) {
                val prim = data["state"] as? JsonPrimitive
                require(prim != null && prim.isString) { "'state' must be a string" }
            }
            if (data.containsKey("vp_token")) {
                if (data["vp_token"] !is JsonObject) {
                    vpTokenTypeError("'vp_token' must be a JSON object")
                }
            }
            if (data.containsKey("error")) {
                val prim = data["error"] as? JsonPrimitive
                require(prim != null && prim.isString) { "'error' must be a string" }
            }
            if (data.containsKey("error_description")) {
                val prim = data["error_description"] as? JsonPrimitive
                require(prim != null && prim.isString) { "'error_description' must be a string" }
            }

            if (responseEncryptionKey != null) {
                if (!data.containsKey("response") && data.containsKey("error")) {
                    if (data.containsKey("vp_token")) {
                        mutualExclusionError("'error' and 'vp_token' cannot both be present in response")
                    }
                    val outerState = parseOptionalStateFromJson(data, envelopeError = envelopeError)
                    validateStateValue(
                        hasState = data.containsKey("state"),
                        responseState = outerState,
                        expectedState = expectedState,
                        rejectUnexpectedState = rejectUnexpectedState,
                        envelopeError = envelopeError,
                    )
                    return parseErrorFromJson(data, outerState)
                }
                if (!data.containsKey("response")) {
                    envelopeError("'response' parameter is missing")
                }
                if (data.containsKey("error") || data.containsKey("vp_token")) {
                    mutualExclusionError("Unencrypted 'error' or 'vp_token' cannot appear alongside 'response'")
                }
                val encryptedResponse = (data["response"] as JsonPrimitive).content
                if (encryptedResponse.isEmpty()) {
                    envelopeError("Expected encrypted 'response' parameter")
                }
                val outerState = if (data.containsKey("state")) {
                    parseOptionalStateFromJson(
                        obj = data,
                        fieldLabel = "Invalid outer 'state' in OpenID4VP response",
                        envelopeError = envelopeError,
                    )
                } else {
                    null
                }
                return decryptAndParseJwePayload(
                    encryptedResponse = encryptedResponse,
                    outerHasState = data.containsKey("state"),
                    outerState = outerState,
                    responseEncryptionKey = responseEncryptionKey,
                    expectedNonce = expectedNonce,
                    clientMetadata = clientMetadata,
                    expectedState = expectedState,
                    rejectUnexpectedState = rejectUnexpectedState,
                    maxDecompressedSize = maxDecompressedSize,
                    requireApv = requireApv,
                    defaultAllowedEncAlgorithms = defaultAllowedEncAlgorithms,
                    envelopeError = envelopeError,
                    mutualExclusionError = mutualExclusionError,
                    vpTokenTypeError = vpTokenTypeError,
                    isDcApi = true,
                    origin = origin,
                    expectedClientId = null,
                    expectedResponseUri = null,
                    expectedAlg = expectedAlg,
                )
            } else {
                if (data.containsKey("response")) {
                    unexpectedResponseError("Unexpected 'response' parameter for unencrypted OpenID4VP response")
                }
                val responseState = parseOptionalStateFromJson(data, envelopeError = envelopeError)
                if (data.containsKey("error")) {
                    if (data.containsKey("vp_token")) {
                        mutualExclusionError("'error' and 'vp_token' cannot both be present in response")
                    }
                    validateStateValue(
                        hasState = data.containsKey("state"),
                        responseState = responseState,
                        expectedState = expectedState,
                        rejectUnexpectedState = rejectUnexpectedState,
                        envelopeError = envelopeError,
                    )
                    return parseErrorFromJson(data, responseState)
                }
                val vpTokenObj = data["vp_token"] as? JsonObject
                    ?: vpTokenTypeError("'vp_token' is missing or invalid")
                val vpToken = try {
                    VpToken.fromJson(vpTokenObj)
                } catch (e: IllegalArgumentException) {
                    vpTokenTypeError(e.message ?: "Invalid 'vp_token'")
                }
                validateStateValue(
                    hasState = data.containsKey("state"),
                    responseState = responseState,
                    expectedState = expectedState,
                    rejectUnexpectedState = rejectUnexpectedState,
                    envelopeError = envelopeError,
                )
                return Success(vpToken = vpToken, state = responseState)
            }
        }

        private suspend fun decryptAndParseJwePayload(
            encryptedResponse: String,
            outerHasState: Boolean,
            outerState: String?,
            responseEncryptionKey: AsymmetricKey,
            expectedNonce: String?,
            clientMetadata: OpenID4VPClientMetadata?,
            expectedState: String?,
            rejectUnexpectedState: Boolean,
            maxDecompressedSize: Int,
            requireApv: Boolean,
            defaultAllowedEncAlgorithms: Set<Algorithm>?,
            envelopeError: (String) -> Nothing,
            mutualExclusionError: (String) -> Nothing = { msg -> throw IllegalArgumentException(msg) },
            vpTokenTypeError: (String) -> Nothing = { msg -> throw IllegalArgumentException(msg) },
            isDcApi: Boolean,
            origin: String?,
            expectedClientId: String?,
            expectedResponseUri: String?,
            expectedAlg: Algorithm?,
        ): AuthorizationResponse {
            val matchedJwk = if (clientMetadata != null && clientMetadata.jwks.isNotEmpty()) {
                clientMetadata.findEncryptionKey(
                    publicKey = responseEncryptionKey.publicKey,
                    expectedAlg = expectedAlg,
                )!!
            } else {
                null
            }
            val pinnedAlg = when {
                matchedJwk != null -> matchedJwk.algorithm
                expectedAlg != null -> {
                    OpenID4VPClientMetadata.validateEncryptionKeyForAlg(
                        responseEncryptionKey.publicKey,
                        expectedAlg,
                    )
                    expectedAlg
                }
                responseEncryptionKey.publicKey is EcPublicKey -> Algorithm.ECDH_ES
                else -> throw IllegalArgumentException(
                    "clientMetadata.jwks or expectedAlg is required to decrypt OpenID4VP response with " +
                        "${responseEncryptionKey.publicKey::class.simpleName}"
                )
            }
            val expectedKid = matchedJwk?.kid
            val decrypted = if (pinnedAlg.isJoseHpke) {
                val nonceForSessionInfo = expectedNonce?.takeIf { it.isNotEmpty() }
                    ?: throw IllegalArgumentException(
                        "expectedNonce is required when decrypting JOSE-HPKE OpenID4VP response"
                    )
                val sessionInfo = if (isDcApi) {
                    val cleanOrigin = origin?.takeIf { it.isNotBlank() }
                        ?: throw IllegalArgumentException(
                            "origin is required when decrypting a dc_api.jwt JOSE-HPKE response"
                        )
                    computeOpenID4VPDcApiHpkeSessionInfo(
                        origin = cleanOrigin,
                        nonce = nonceForSessionInfo,
                    )
                } else {
                    val cid = expectedClientId?.takeIf { it.isNotBlank() }
                        ?: throw IllegalArgumentException(
                            "expectedClientId is required when decrypting a direct_post.jwt JOSE-HPKE response"
                        )
                    val rUri = expectedResponseUri?.takeIf { it.isNotBlank() }
                        ?: throw IllegalArgumentException(
                            "expectedResponseUri is required when decrypting a direct_post.jwt JOSE-HPKE response"
                        )
                    computeOpenID4VPHpkeSessionInfo(
                        clientId = cid,
                        nonce = nonceForSessionInfo,
                        responseUri = rUri,
                    )
                }
                val allowedEnc = if (pinnedAlg.isJoseHpkeIntegrated) {
                    // OpenID4VP 1.1 Section 5.1: encrypted_response_enc_values_supported has no
                    // effect and MUST be ignored when JOSE-HPKE Integrated Encryption is used.
                    null
                } else {
                    clientMetadata?.resolvedAllowedEncAlgorithms() ?: defaultAllowedEncAlgorithms
                }
                JsonWebEncryption.decrypt(
                    encryptedJwt = encryptedResponse,
                    recipientKey = responseEncryptionKey,
                    maxDecompressedSize = maxDecompressedSize,
                    allowedEncAlgorithms = allowedEnc,
                    expectedKid = expectedKid,
                    expectedApv = nonceForSessionInfo.encodeToByteString(),
                    requireApv = false,
                    allowedAlgAlgorithms = setOf(pinnedAlg),
                    info = sessionInfo,
                )
            } else {
                JsonWebEncryption.decrypt(
                    encryptedJwt = encryptedResponse,
                    recipientKey = responseEncryptionKey,
                    maxDecompressedSize = maxDecompressedSize,
                    allowedEncAlgorithms = clientMetadata?.resolvedAllowedEncAlgorithms()
                        ?: defaultAllowedEncAlgorithms,
                    expectedKid = expectedKid,
                    expectedApv = expectedNonce?.encodeToByteString(),
                    requireApv = requireApv,
                    allowedAlgAlgorithms = setOf(Algorithm.ECDH_ES),
                )
            }
            val responseState = parseOptionalStateFromJson(
                obj = decrypted,
                fieldLabel = "'state' in response must be a non-empty string",
                envelopeError = envelopeError,
            )
            validateStateValue(
                hasState = decrypted.containsKey("state"),
                responseState = responseState,
                expectedState = expectedState,
                rejectUnexpectedState = rejectUnexpectedState,
                envelopeError = envelopeError,
            )
            if (outerHasState) {
                if (outerState.isNullOrEmpty() ||
                    outerState != responseState ||
                    (expectedState != null && outerState != expectedState)
                ) {
                    envelopeError("State mismatch")
                }
            }
            if (decrypted.containsKey("response")) {
                mutualExclusionError("Unexpected nested 'response' parameter inside decrypted payload")
            }
            if (decrypted.containsKey("error")) {
                if (decrypted.containsKey("vp_token")) {
                    mutualExclusionError("'error' and 'vp_token' cannot both be present in response")
                }
                return parseErrorFromJson(decrypted, responseState)
            }
            val vpTokenObj = decrypted["vp_token"] as? JsonObject
                ?: vpTokenTypeError("'vp_token' is missing or invalid")
            val vpToken = try {
                VpToken.fromJson(vpTokenObj)
            } catch (e: IllegalArgumentException) {
                vpTokenTypeError(e.message ?: "Invalid 'vp_token'")
            }
            return Success(vpToken = vpToken, state = responseState)
        }

        private fun parseOptionalStateFromJson(
            obj: JsonObject,
            fieldLabel: String = "'state' in response must be a non-empty string",
            envelopeError: ((String) -> Nothing)? = null,
        ): String? {
            if (!obj.containsKey("state")) {
                return null
            }
            val prim = obj["state"] as? JsonPrimitive
            if (prim == null || !prim.isString || prim.content.isEmpty()) {
                if (envelopeError != null && prim?.isString == true && prim.content.isEmpty()) {
                    // Empty string triggers envelope/state error cleanly.
                    envelopeError(fieldLabel)
                }
                throw IllegalArgumentException(fieldLabel)
            }
            return prim.content
        }

        private fun validateStateValue(
            hasState: Boolean,
            responseState: String?,
            expectedState: String?,
            rejectUnexpectedState: Boolean,
            envelopeError: (String) -> Nothing,
        ) {
            if (expectedState != null) {
                if (responseState != expectedState) {
                    envelopeError("State mismatch")
                }
            } else if (hasState) {
                if (responseState.isNullOrEmpty() || rejectUnexpectedState) {
                    envelopeError("Unexpected 'state' in response")
                }
            }
        }

        private fun parseErrorFromJson(obj: JsonObject, responseState: String?): Error {
            val errorPrim = obj["error"] as? JsonPrimitive
            require(errorPrim != null && errorPrim.isString) {
                "'error' in OpenID4VP response must be a string"
            }
            val errorDescription = if (obj.containsKey("error_description")) {
                val descPrim = obj["error_description"] as? JsonPrimitive
                require(descPrim != null && descPrim.isString) {
                    "'error_description' in OpenID4VP response must be a string"
                }
                descPrim.content
            } else {
                null
            }
            return Error(
                error = errorPrim.content,
                errorDescription = errorDescription,
                state = responseState,
            )
        }
    }
}
