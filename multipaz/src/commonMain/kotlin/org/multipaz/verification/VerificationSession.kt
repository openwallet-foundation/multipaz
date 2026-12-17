package org.multipaz.verification

import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.OpenID4VPErrorResponseException
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.openid.vp.AuthorizationResponse

import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.Hpke
import org.multipaz.crypto.HybridKemPrivateKey
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.MlKemPrivateKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url

/**
 * A serializable object that encapsulates all the information needed to process a verification
 * request, possibly using multiple protocols.
 *
 * Use [VerificationUtil.generateVerificationSessionForDcql] method to generate an instance of
 * this class that contains a set of requests. Verification requests can be used to ask for
 * credential presentment. Individual requests can be accessed using [find] method
 * (or [getDcRequest] helper method that creates DC API object that can contains requests in
 * several formats). The requests then should be sent to the credential holder, which will
 * generate a single response (also known as "presentation"). Then use an appropriate
 * "processXXXResponse" method to process the response and create a [PresentmentRecord].
 * [PresentmentRecord] then can then be verified either immediately or saved and verified
 * (or re-verified) later and used to extract presented documents and transaction
 * processing results.
 *
 * @param requests individual requests that are semantically equivalent, but formatted to be sent
 *  through various supported protocols
 */
@CborSerializable
class VerificationSession(
    val requests: List<Request>
) {
    /**
     * @return a request of type [T] from the list of [requests] or null if it cannot be found.
     */
    inline fun<reified T: Request> findOrNull(): T? =
        requests.find { it is T } as? T

    /**
     * @return a request of type [T] from the list of [requests]
     * @throws IllegalStateException if the request cannot be found.
     */
    inline fun<reified T: Request> find(): T =
        findOrNull<T>() ?: throw IllegalStateException("No request: ${T::class}")

    /**
     * Generate W3C DC API request.
     *
     * W3C DC API acts as a container layer. It carries one or more parallel requests
     * that are expressed to be processed through a variety of protocols. The credential
     * holder then picks the desired protocol and generates a response.
     *
     * This method generates the DC request that contains DC-API-compatible requests from
     * the [requests] list:
     * - [DcIso18013Request] for use with "org-iso-mdoc" protocol, and/or
     * - [DcOpenID4VPRequest] for use with "openid4vp-v1-signed", "openid4vp-v1-multisigned",
     *   or "openid4vp-v1-unsigned" protocols.
     *
     * @return a [JsonObject] containing the W3C Digital Credentials API request.
     */
    fun getDcRequest(): JsonObject = buildJsonObject {
        putJsonArray("requests") {
            findOrNull<DcIso18013Request>()?.let { request ->
                addJsonObject {
                    put("protocol", "org-iso-mdoc")
                    putJsonObject("data") {
                        put("deviceRequest", Cbor.encode(request.deviceRequest).toBase64Url())
                        put("encryptionInfo", Cbor.encode(request.encryptionInfo).toBase64Url())
                    }
                }
            }
            findOrNull<DcOpenID4VPRequest>()?.let { request ->
                add(request.parseAuthorizationRequest().toDcApiRequest())
            }
        }
    }

    /**
     * Builds an OpenID4VP authorization request launch URI
     * (`<scheme>://?client_id=...&request_uri=...`) for the [OpenID4VPUriSchemeRequest] stored in
     * this session.
     *
     * @param requestUri HTTPS `request_uri` where the verifier hosts the Request Object.
     * @param requestUriMethod optional `request_uri_method` (`"get"`, `"post"`, or `null` to omit).
     * @param scheme URI scheme to use. Defaults to `"openid4vp"`.
     * @return the formatted OpenID4VP launch URI.
     * @throws IllegalArgumentException if [requestUri] or [requestUriMethod] is invalid.
     * @throws IllegalStateException if this session has no [OpenID4VPUriSchemeRequest].
     */
    @Throws(IllegalArgumentException::class, IllegalStateException::class)
    fun buildOpenID4VPUriSchemeAuthorizationUri(
        requestUri: String,
        requestUriMethod: String? = null,
        scheme: String = "openid4vp",
    ): String {
        val request = find<OpenID4VPUriSchemeRequest>()
        return OpenID4VP.buildAuthorizationRequestUri(
            clientId = request.requestorId,
            requestUri = requestUri,
            requestUriMethod = requestUriMethod,
            scheme = scheme,
        )
    }

    /**
     * Builds a freshly signed compact JWS Request Object (`application/oauth-authz-req+jwt`) for
     * a `request_uri_method=post` request to the [OpenID4VPUriSchemeRequest] in this session,
     * intersecting `vp_formats_supported` with the wallet's `wallet_metadata` and embedding
     * `wallet_nonce` when provided.
     *
     * @param verifierIdentity the verifier signing key and `client_id` used to sign the response.
     * @param postedData form parameters received on the `request_uri` POST (`wallet_metadata`,
     *   `wallet_nonce`).
     * @param expiresIn expiration duration (`exp`) for the signed Request Object, or `null` to omit
     *   `exp`. Defaults to [OpenID4VP.DEFAULT_REQUEST_OBJECT_EXPIRES_IN].
     * @param audience `aud` claim value to set on the signed Request Object, or `null` to omit
     *   `aud`. Defaults to [OpenID4VP.DEFAULT_REQUEST_OBJECT_AUDIENCE].
     * @return compact JWS serialization (`application/oauth-authz-req+jwt`).
     * @throws IllegalArgumentException if [verifierIdentity], [postedData], [expiresIn],
     *   [audience], or the wallet's `wallet_metadata` is invalid or incompatible with this session.
     * @throws IllegalStateException if this session has no [OpenID4VPUriSchemeRequest].
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class,
    )
    suspend fun buildOpenID4VPUriSchemeRequestObject(
        verifierIdentity: VerifierIdentity,
        postedData: Map<String, String>,
        expiresIn: Duration? = OpenID4VP.DEFAULT_REQUEST_OBJECT_EXPIRES_IN,
        audience: String? = OpenID4VP.DEFAULT_REQUEST_OBJECT_AUDIENCE,
    ): String {
        val request = find<OpenID4VPUriSchemeRequest>()
        require(verifierIdentity.clientId == request.requestorId) {
            "verifierIdentity.clientId '${verifierIdentity.clientId}' does not match " +
                "session requestorId '${request.requestorId}'"
        }
        return request.parseAuthorizationRequest().forRequestUriPost(
            verifierIdentity = verifierIdentity,
            postedData = postedData,
            expiresIn = expiresIn,
            audience = audience,
        ).requestJwt!!
    }

    /**
     * Processes OpenID4VP response for URI scheme request.
     *
     * @param postedData decoded values for parameters posted to response endpoint.
     * @param maxDecompressedSize maximum allowed size in bytes for a compressed JWE response
     *   payload (`zip=DEF`). Defaults to [JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE].
     * @param requireApv if `true`, requires `ECDH-ES` encrypted JWE responses to include an `apv`
     *   header matching the request `nonce` (JOSE-HPKE responses bind `nonce` via OpenID4VP 1.1
     *   Section 8.3.1 `session_info`).
     * @return self-contained verifiable presentation record
     * @throws OpenID4VPErrorResponseException if the wallet returned an OpenID4VP 1.0 Section 8.5
     *   error response.
     * @throws InvalidRequestException if the response fails OpenID4VP protocol validation.
     * @throws IllegalArgumentException if the stored request, encryption key, or response parameters are invalid.
     * @throws IllegalStateException if this session has no [OpenID4VPUriSchemeRequest] or the response is in
     *   an invalid state.
     */
    @Throws(
        OpenID4VPErrorResponseException::class,
        InvalidRequestException::class,
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class,
    )
    suspend fun processOpenID4VPUriSchemeResponse(
        postedData: Map<String, String>,
        maxDecompressedSize: Int = JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE,
        requireApv: Boolean = false,
    ): PresentmentRecord {
        val request = find<OpenID4VPUriSchemeRequest>()
        val authRequest = request.parseAuthorizationRequest()
        val encryptionKey = request.responseEncryptionKey?.let { encryptionAsymmetricKey(it) }
        val response = AuthorizationResponse.fromDirectPostParams(
            params = postedData,
            authorizationRequest = authRequest,
            responseEncryptionKey = encryptionKey,
            maxDecompressedSize = maxDecompressedSize,
            requireApv = requireApv,
        )
        return when (response) {
            is AuthorizationResponse.Error -> throw response.toException()
            is AuthorizationResponse.Success -> buildOpenID4VPPresentmentRecord(
                request = request,
                authRequest = authRequest,
                vpTokenJson = response.vpToken.toJsonString(),
            )
        }
    }

    /**
     * Processes mdoc proximity presentation response.
     *
     * @param deviceResponse response from the device that hold the credential
     * @return [Iso18013PresentmentRecord] that can be verified and used to extract presented data
     *   and transaction data.
     */
    fun processIso18013ProximityResponse(
        deviceResponse: DataItem
    ): Iso18013PresentmentRecord {
        val request = find<Iso18013ProximityRequest>()
        val sessionTranscript = VerificationUtil.proximitySessionTranscript(
            deviceEngagement = request.deviceEngagement,
            handover = request.handover,
            eReaderKey = request.eDeviceKey.publicKey
        )
        return Iso18013PresentmentRecord(
            response = deviceResponse,
            request = request.deviceRequest,
            sessionTranscript = sessionTranscript,
            encryptionInfo = null,
            origin = null,
            eDeviceKey = request.eDeviceKey
        )
    }

    /**
     * Processes the [W3C Digital Credentials API](https://www.w3.org/TR/digital-credentials)
     * response.
     *
     * @param dcResponse W3C DC API response as JSON object
     * @param maxDecompressedSize maximum allowed size in bytes for a compressed JWE response
     *   payload (`zip=DEF`). Defaults to [JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE].
     * @param requireApv if `true`, requires `ECDH-ES` encrypted OpenID4VP JWE responses to include
     *   an `apv` header matching the request `nonce` (JOSE-HPKE responses bind `origin` and
     *   `nonce` via OpenID4VP 1.1 Section 8.3.1 `session_info`).
     * @return [PresentmentRecord] object that can be used to verify the presentation and extract
     *   requested claim values
     * @throws OpenID4VPErrorResponseException if the wallet returned an OpenID4VP 1.0 Section 8.5
     *   error response.
     * @throws InvalidRequestException if an OpenID4VP response fails protocol validation.
     * @throws IllegalArgumentException if the DC response `protocol` or `data` is missing, unknown, or malformed.
     * @throws IllegalStateException if the session has no matching request for the protocol or the response
     *   is in an invalid state.
     */
    @Throws(
        OpenID4VPErrorResponseException::class,
        InvalidRequestException::class,
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class,
    )
    suspend fun processDcResponse(
        dcResponse: JsonObject,
        maxDecompressedSize: Int = JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE,
        requireApv: Boolean = false,
    ): PresentmentRecord {
        val protocol = (dcResponse["protocol"] as? JsonPrimitive)?.content
            ?: throw IllegalArgumentException("'protocol' is missing or invalid in DC API response")
        val dcData = dcResponse["data"] as? JsonObject
            ?: throw IllegalArgumentException("'data' is missing or invalid in DC API response")
        return when (protocol) {
            "org-iso-mdoc" -> processDcIso18013Response(dcData)
            "openid4vp-v1-unsigned",
            "openid4vp-v1-signed",
            "openid4vp-v1-multisigned" -> processDcOpenID4VPResponse(
                dcData = dcData,
                request = find<DcOpenID4VPRequest>(),
                maxDecompressedSize = maxDecompressedSize,
                requireApv = requireApv,
            )
            else -> throw IllegalArgumentException("unknown protocol: '$protocol'")
        }
    }

    /**
     * Serializes this object to a string when serialization to a binary cannot be used.
     *
     * In most cases this class should be serialized as binary using [toCbor] method instead.
     *
     * It can be deserialized using [VerificationSession.deserializeFromString].
     *
     * @return string serialization
     */
    fun serializeToString() = toCbor().toBase64Url()

    /**
     * Describes available verification request types.
     *
     * When a [VerificationSession] is created, requests of one or more types are generated and
     * passed to a credential holder.
     */
    enum class RequestType {
        /**
         * Generates [DcIso18013Request] (typically accessed using
         * [VerificationSession.getDcRequest] method), use [VerificationSession.processDcResponse]
         * to process the response.
         */
        DC_ISO_18013,
        /**
         * Generates [DcOpenID4VPRequest] (typically accessed using
         * [VerificationSession.getDcRequest] method), use [VerificationSession.processDcResponse]
         * to process the response.
         *
         * The request is generated for OpenID4VP 1.0. The W3C DC API protocol value is
         * `openid4vp-v1-signed`, `openid4vp-v1-multisigned`, or `openid4vp-v1-unsigned`
         * depending on the request signing configuration.
         */
        DC_OPENID4VP,
        /**
         * Generates [OpenID4VPUriSchemeRequest], use
         * [VerificationSession.processOpenID4VPUriSchemeResponse] to process the response.
         */
        OPENID4VP_URI_SCHEME,
        /**
         * Generates [Iso18013ProximityRequest], use
         * [VerificationSession.processIso18013ProximityResponse] to process the response.
         */
        ISO_18013_PROXIMITY,
    }

    /**
     * Ready-to-use request of a particular type and auxiliary data required for the response
     * verification.
     */
    @CborSerializable
    sealed class Request {
        /**
         * Type of this request.
         */
        abstract val requestType: RequestType
        companion object
    }

    /**
     * Request of OpenID4VP family type.
     */
    sealed class OpenID4VPRequest: Request() {
        /**
         * Requestor id, should be set to origin for W3C DC API request and client id for
         * custom URI schema request.
         */
        abstract val requestorId: String

        /**
         * Private key to decrypt the response.
         */
        abstract val responseEncryptionKey: PrivateKey?

        /**
         * OpenID4VP request as serialized JSON.
         *
         * NB: when the request is signed, it is expressed as an object with the single key named
         * "request" and the value being signed JWT serialized as string.
         */
        abstract val openID4VPRequest: String

        /**
         * Parses [openID4VPRequest] into a strongly-typed [AuthorizationRequest].
         *
         * Note: For signed or multisigned requests, callers must call
         * [AuthorizationRequest.verifySignatures] before accessing
         * [AuthorizationRequest.requesterIdentities].
         *
         * @return the parsed [AuthorizationRequest].
         * @throws IllegalArgumentException if [openID4VPRequest] is malformed.
         */
        @Throws(IllegalArgumentException::class)
        fun parseAuthorizationRequest(): AuthorizationRequest {
            val parsedRequest = Json.parseToJsonElementBounded(openID4VPRequest).jsonObject
            return when {
                !isSignedRequest(parsedRequest) -> AuthorizationRequest.fromJson(parsedRequest)
                isMultisignedRequest(parsedRequest) -> AuthorizationRequest.fromMultisignedJws(parsedRequest)
                else -> {
                    val jwt = (parsedRequest["request"] as? JsonPrimitive)?.content
                        ?: throw IllegalArgumentException("Missing 'request' JWT in signed OpenID4VPRequest")
                    AuthorizationRequest.fromJwt(jwt)
                }
            }
        }

        companion object {
            /**
             * Heuristic to determine if the request was signed (or multi-signed).
             *
             * We want to have a single place where it is defined in case it needs to be tweaked.
             *
             * @param parsedRequest [OpenID4VPRequest.openID4VPRequest] parsed as JSON object
             * @return whether the request was signed
             */
            fun isSignedRequest(parsedRequest: JsonObject): Boolean =
                !parsedRequest.containsKey("dcql_query")

            /**
             * Heuristic to determine if the request was multi-signed.
             *
             * We want to have a single place where it is defined in case it needs to be tweaked.
             *
             * @param parsedRequest [OpenID4VPRequest.openID4VPRequest] parsed as JSON object
             * @return whether the request was signed
             */
            fun isMultisignedRequest(parsedRequest: JsonObject): Boolean =
                isSignedRequest(parsedRequest) && parsedRequest.containsKey("signatures")
        }
    }

    /**
     * Request of ISO/IEC 18013 family type.
     */
    sealed class Iso18013Request: Request() {
        /**
         * Private key to decrypt the response.
         */
        abstract val responseEncryptionKey: PrivateKey?

        /**
         * Request as CBOR data.
         */
        abstract val deviceRequest: DataItem
    }

    /**
     * ISO/IEC 18013 request using W3C DC API.
     *
     * @property origin server domain for web or app identifier for app-to-app presentations.
     * @param encryptionInfo ISO/IEC 18013 encryption info data
     */
    data class DcIso18013Request(
        val origin: String,
        override val responseEncryptionKey: EcPrivateKey,
        override val deviceRequest: DataItem,
        val encryptionInfo: DataItem
    ): Iso18013Request() {
        override val requestType: RequestType get() = RequestType.DC_ISO_18013
    }

    /**
     * OpenID4VP request using W3C DC API.
     */
    data class DcOpenID4VPRequest(
        override val requestorId: String,
        override val responseEncryptionKey: PrivateKey?,
        override val openID4VPRequest: String,
    ): OpenID4VPRequest() {
        override val requestType: RequestType get() = RequestType.DC_OPENID4VP
    }

    /**
     * OpenID4VP request using custom URI scheme.
     */
    data class OpenID4VPUriSchemeRequest(
        override val requestorId: String,
        override val responseEncryptionKey: PrivateKey?,
        override val openID4VPRequest: String,
    ): OpenID4VPRequest() {
        override val requestType: RequestType get() = RequestType.OPENID4VP_URI_SCHEME
    }


    /**
     * ISO/IEC 18013 proximity request.
     *
     * @param eDeviceKey proximity message encryption key
     * @param handover device handover data
     * @param deviceEngagement device engagement data
     */
    data class Iso18013ProximityRequest(
        val eDeviceKey: EcPrivateKey,
        val handover: DataItem,
        val deviceEngagement: ByteString,
        override val deviceRequest: DataItem
    ): Iso18013Request() {
        override val requestType: RequestType get() = RequestType.ISO_18013_PROXIMITY
        override val responseEncryptionKey: EcPrivateKey? get() = null

        /** Session transcript */
        val sessionTranscript: DataItem get() =
            VerificationUtil.proximitySessionTranscript(
                deviceEngagement = deviceEngagement,
                eReaderKey = eDeviceKey.publicKey,
                handover = handover
            )
    }

    private fun encryptionAsymmetricKey(privateKey: PrivateKey): AsymmetricKey = when (privateKey) {
        is EcPrivateKey -> AsymmetricKey.anonymous(
            privateKey = privateKey,
            algorithm = privateKey.curve.defaultKeyAgreementAlgorithm,
        )
        is MlKemPrivateKey -> AsymmetricKey.anonymous(
            privateKey = privateKey,
            algorithm = privateKey.algorithm,
        )
        is HybridKemPrivateKey -> AsymmetricKey.anonymous(
            privateKey = privateKey,
            algorithm = privateKey.algorithm,
        )
        else -> throw IllegalArgumentException(
            "Unsupported OpenID4VP response encryption private key type: ${privateKey::class.simpleName}"
        )
    }

    private suspend fun processDcOpenID4VPResponse(
        dcData: JsonObject,
        request: DcOpenID4VPRequest,
        maxDecompressedSize: Int = JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE,
        requireApv: Boolean = false,
    ): PresentmentRecord {
        val authRequest = request.parseAuthorizationRequest()
        val encryptionKey = request.responseEncryptionKey?.let { encryptionAsymmetricKey(it) }
        val response = AuthorizationResponse.fromDcApiData(
            data = dcData,
            authorizationRequest = authRequest,
            responseEncryptionKey = encryptionKey,
            maxDecompressedSize = maxDecompressedSize,
            requireApv = requireApv,
            origin = request.requestorId,
        )
        return when (response) {
            is AuthorizationResponse.Error -> throw response.toException()
            is AuthorizationResponse.Success -> buildOpenID4VPPresentmentRecord(
                request = request,
                authRequest = authRequest,
                vpTokenJson = response.vpToken.toJsonString(),
            )
        }
    }

    private suspend fun processDcIso18013Response(dcData: JsonObject): PresentmentRecord {
        val request = find<DcIso18013Request>()
        val response = dcData["response"]!!.jsonPrimitive.content.fromBase64Url()
        val array = Cbor.decode(response).asArray
        if (array.first().asTstr != "dcapi") {
            throw IllegalArgumentException("excepted dcapi as first array element")
        }
        val encryptionParameters = array[1].asMap
        val enc = encryptionParameters[Tstr("enc")]!!.asBstr
        val cipherText = encryptionParameters[Tstr("cipherText")]!!.asBstr

        val sessionTranscript = VerificationUtil.dcSessionTranscript(request.encryptionInfo, request.origin)

        val decrypter = Hpke.getDecrypter(
            cipherSuite = Hpke.CipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
            receiverPrivateKey = AsymmetricKey.AnonymousExplicit(request.responseEncryptionKey),
            encapsulatedKey = enc,
            info = Cbor.encode(sessionTranscript)
        )
        val deviceResponseRaw = decrypter.decrypt(ciphertext = cipherText, aad = ByteString())

        return Iso18013PresentmentRecord(
            response = Cbor.decode(deviceResponseRaw),
            request = request.deviceRequest,
            origin = request.origin,
            sessionTranscript = sessionTranscript,
            encryptionInfo = Cbor.encode(request.encryptionInfo),
            eDeviceKey = null
        )
    }

    private suspend fun buildOpenID4VPPresentmentRecord(
        request: OpenID4VPRequest,
        authRequest: AuthorizationRequest,
        vpTokenJson: String,
    ): PresentmentRecord {
        val rawClaims = authRequest.rawClaimsJson ?: authRequest.toJson()
        val hasMdoc = authRequest.dcqlQuery.credentialQueries.any {
            it.format == "mso_mdoc" || it.format == "mso_mdoc_zk"
        }
        val sessionTranscript = if (!hasMdoc) {
            null
        } else {
            authRequest.computeSessionTranscript(
                origin = if (request is DcOpenID4VPRequest) request.requestorId else null,
                clientId = if (request is OpenID4VPUriSchemeRequest) request.requestorId else authRequest.clientId,
                responseEncryptionKey = request.responseEncryptionKey?.publicKey,
            )
        }
        val expectedAudience = when (request) {
            is DcOpenID4VPRequest -> {
                if (!authRequest.expectedOrigins.isNullOrEmpty()) {
                    null
                } else {
                    "origin:${request.requestorId}"
                }
            }
            is OpenID4VPUriSchemeRequest -> request.requestorId
        }
        return OpenID4VPPresentmentRecord(
            vpToken = vpTokenJson,
            vpRequest = rawClaims.toString(),
            mdocSessionTranscript = sessionTranscript,
            expectedAudience = expectedAudience,
        )
    }

    companion object {

        /**
         * Deserializes [VerificationSession] from a string produced by
         * [VerificationSession.serializeToString].
         *
         * @param serialized base64url-encoded CBOR string produced by [VerificationSession.serializeToString].
         * @return deserialized [VerificationSession] object
         */
        fun deserializeFromString(serialized: String): VerificationSession =
            VerificationSession.fromCbor(serialized.fromBase64Url())
    }
}