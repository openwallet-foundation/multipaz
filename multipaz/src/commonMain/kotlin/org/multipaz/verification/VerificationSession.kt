package org.multipaz.verification

import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.OpenID4VPErrorResponseException
import org.multipaz.openid.extractOpenID4VPErrorFromJson
import org.multipaz.openid.extractOpenID4VPErrorFromParams

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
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
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import kotlin.collections.component1
import kotlin.collections.component2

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
                addJsonObject {
                    val parsedRequest =
                        Json.parseToJsonElementBounded(request.openID4VPRequest).jsonObject
                    put("protocol", if (!OpenID4VPRequest.isSignedRequest(parsedRequest)) {
                        "openid4vp-v1-unsigned"
                    } else if (OpenID4VPRequest.isMultisignedRequest(parsedRequest)) {
                        "openid4vp-v1-multisigned"
                    } else {
                        "openid4vp-v1-signed"
                    })
                    put("data", parsedRequest)
                }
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
        val baseRequest = Json.parseToJsonElementBounded(request.openID4VPRequest).jsonObject
        return OpenID4VP.buildRequestObjectForRequestUriPost(
            baseRequest = baseRequest,
            verifierIdentity = verifierIdentity,
            postedData = postedData,
            expiresIn = expiresIn,
            audience = audience,
        )
    }

    /**
     * Processes OpenID4VP response for URI scheme request.
     *
     * @param postedData decoded values for parameters posted to response endpoint.
     * @param maxDecompressedSize maximum allowed size in bytes for a compressed JWE response
     *   payload (`zip=DEF`). Defaults to [JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE].
     * @param requireApv if `true`, requires encrypted JWE responses to include an `apv` header
     *   matching the request `nonce`.
     * @return self-contained verifiable presentation record
     * @throws OpenID4VPErrorResponseException if the wallet returned an OpenID4VP 1.0 Section 8.5
     *   error response.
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
        return processOpenID4VPResponse(
            request = request,
            dcData = postedData,
            maxDecompressedSize = maxDecompressedSize,
            requireApv = requireApv,
        )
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
     * @param requireApv if `true`, requires encrypted OpenID4VP JWE responses to include an
     *   `apv` header matching the request `nonce`.
     * @return [PresentmentRecord] object that can be used to verify the presentation and extract
     *   requested claim values
     * @throws OpenID4VPErrorResponseException if the wallet returned an OpenID4VP 1.0 Section 8.5
     *   error response.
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
        abstract val responseEncryptionKey: EcPrivateKey?

        /**
         * OpenID4VP request as serialized JSON.
         *
         * NB: when the request is signed, it is expressed as an object with the single key named
         * "request" and the value being signed JWT serialized as string.
         */
        abstract val openID4VPRequest: String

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
        abstract val responseEncryptionKey: EcPrivateKey?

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
     * OpenID4VP 1.0 request using W3C DC API.
     */
    data class DcOpenID4VPRequest(
        override val requestorId: String,
        override val responseEncryptionKey: EcPrivateKey?,
        override val openID4VPRequest: String,
    ): OpenID4VPRequest() {
        override val requestType: RequestType get() = RequestType.DC_OPENID4VP
    }

    /**
     * OpenID4VP request using custom URI scheme.
     */
    data class OpenID4VPUriSchemeRequest(
        override val requestorId: String,
        override val responseEncryptionKey: EcPrivateKey?,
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

    private suspend fun processDcOpenID4VPResponse(
        dcData: JsonObject,
        request: OpenID4VPRequest,
        maxDecompressedSize: Int = JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE,
        requireApv: Boolean = false,
    ): PresentmentRecord {
        if (dcData.containsKey("response")) {
            val prim = dcData["response"] as? JsonPrimitive
            require(prim != null && prim.isString) {
                "'response' must be a string"
            }
        }
        if (dcData.containsKey("state")) {
            val prim = dcData["state"] as? JsonPrimitive
            require(prim != null && prim.isString) {
                "'state' must be a string"
            }
        }
        if (dcData.containsKey("vp_token")) {
            require(dcData["vp_token"] is JsonObject) {
                "'vp_token' must be a JSON object"
            }
        }
        if (dcData.containsKey("error")) {
            val prim = dcData["error"] as? JsonPrimitive
            require(prim != null && prim.isString) {
                "'error' must be a string"
            }
        }
        if (dcData.containsKey("error_description")) {
            val prim = dcData["error_description"] as? JsonPrimitive
            require(prim != null && prim.isString) {
                "'error_description' must be a string"
            }
        }
        return processOpenID4VPResponse(
            request = request,
            dcData = dcData.mapValues { (_, value) ->
                if (value is JsonPrimitive) {
                    value.content
                } else {
                    value.toString()
                }
            },
            maxDecompressedSize = maxDecompressedSize,
            requireApv = requireApv,
        )
    }

    private fun extractJsonRequest(request: OpenID4VPRequest): JsonObject {
        val parsedRequest = Json.parseToJsonElementBounded(request.openID4VPRequest).jsonObject
        val isSigned = OpenID4VPRequest.isSignedRequest(parsedRequest)
        return if (!isSigned) {
            parsedRequest
        } else {
            val payload = if (OpenID4VPRequest.isMultisignedRequest(parsedRequest)) {
                parsedRequest["payload"]!!.jsonPrimitive.content
            } else {
                // Single-signed request, extract JWT body
                parsedRequest["request"]!!.jsonPrimitive.content.split('.')[1]
            }
            Json.parseToJsonElementBounded(payload.fromBase64Url().decodeToString()).jsonObject
        }
    }

    private suspend fun processOpenID4VPResponse(
        request: OpenID4VPRequest,
        dcData: Map<String, String>,
        maxDecompressedSize: Int = JsonWebEncryption.DEFAULT_MAX_DECOMPRESSED_SIZE,
        requireApv: Boolean = false,
    ): PresentmentRecord {
        val jsonRequest = extractJsonRequest(request)
        val nonceFromRequest = jsonRequest["nonce"]!!.jsonPrimitive.content
        val expectedState = if (jsonRequest.containsKey("state")) {
            val statePrim = jsonRequest["state"] as? JsonPrimitive
            require(statePrim != null && statePrim.isString && statePrim.content.isNotEmpty()) {
                "'state' in request must be a non-empty string"
            }
            statePrim.content
        } else {
            null
        }
        val clientMetadata = jsonRequest["client_metadata"]?.let { elem ->
            val obj = elem as? JsonObject
                ?: throw IllegalArgumentException("'client_metadata' in request must be a JSON object")
            OpenID4VPClientMetadata.fromJson(obj)
        }
        val responseEncryptionKey = request.responseEncryptionKey
        val vpToken = if (responseEncryptionKey != null) {
            if (dcData.containsKey("response")) {
                require(!dcData.containsKey("error")) {
                    "'error' cannot be present alongside encrypted 'response'"
                }
                require(!dcData.containsKey("vp_token")) {
                    "'vp_token' cannot be present alongside encrypted 'response'"
                }
                val encryptedData = dcData["response"]!!
                val decryptedResponse = JsonWebEncryption.decrypt(
                    encryptedJwt = encryptedData,
                    recipientKey = AsymmetricKey.anonymous(
                        privateKey = responseEncryptionKey,
                        algorithm = responseEncryptionKey.curve.defaultKeyAgreementAlgorithm
                    ),
                    maxDecompressedSize = maxDecompressedSize,
                    allowedEncAlgorithms = clientMetadata?.resolvedAllowedEncAlgorithms()
                        ?: setOf(Algorithm.A128GCM),
                    expectedKid = clientMetadata?.findKidForKey(responseEncryptionKey.publicKey),
                    expectedApv = nonceFromRequest.encodeToByteString(),
                    requireApv = requireApv,
                )
                val responseState = if (decryptedResponse.containsKey("state")) {
                    val statePrim = decryptedResponse["state"] as? JsonPrimitive
                    require(statePrim != null && statePrim.isString && statePrim.content.isNotEmpty()) {
                        "'state' in response must be a non-empty string"
                    }
                    statePrim.content
                } else {
                    null
                }
                if (expectedState != null) {
                    if (responseState != expectedState) {
                        throw InvalidRequestException("State mismatch")
                    }
                } else if (responseState != null) {
                    throw InvalidRequestException("Unexpected 'state' in response")
                }
                if (dcData.containsKey("state")) {
                    if (expectedState == null || dcData["state"] != expectedState) {
                        throw InvalidRequestException("State mismatch")
                    }
                }
                if (decryptedResponse.containsKey("error")) {
                    require(!decryptedResponse.containsKey("vp_token")) {
                        "'error' and 'vp_token' cannot both be present in response"
                    }
                    extractOpenID4VPErrorFromJson(decryptedResponse, responseState)
                }
                val vpTokenObj = decryptedResponse["vp_token"] as? JsonObject
                    ?: throw IllegalArgumentException("'vp_token' is missing or invalid")
                vpTokenObj.toString()
            } else if (dcData.containsKey("error")) {
                require(!dcData.containsKey("vp_token")) {
                    "'error' and 'vp_token' cannot both be present in response"
                }
                val responseState = dcData["state"]
                if (expectedState != null) {
                    if (responseState != expectedState) {
                        throw InvalidRequestException("State mismatch")
                    }
                } else if (dcData.containsKey("state")) {
                    throw InvalidRequestException("Unexpected 'state' in response")
                }
                extractOpenID4VPErrorFromParams(dcData, responseState)
            } else {
                throw InvalidRequestException("'response' parameter is missing")
            }
        } else {
            if (dcData.containsKey("response")) {
                throw IllegalArgumentException(
                    "Unexpected 'response' parameter for unencrypted OpenID4VP response"
                )
            }
            if (dcData.containsKey("error")) {
                require(!dcData.containsKey("vp_token")) {
                    "'error' and 'vp_token' cannot both be present in response"
                }
                val responseState = dcData["state"]
                if (expectedState != null) {
                    if (responseState != expectedState) {
                        throw InvalidRequestException("State mismatch")
                    }
                } else if (dcData.containsKey("state")) {
                    throw InvalidRequestException("Unexpected 'state' in response")
                }
                extractOpenID4VPErrorFromParams(dcData, responseState)
            }
            val rawVpToken = dcData["vp_token"]
                ?: throw IllegalArgumentException("'vp_token' is missing or invalid")
            val vpTokenObj = Json.parseToJsonElementBounded(rawVpToken) as? JsonObject
                ?: throw IllegalArgumentException("'vp_token' is missing or invalid")
            if (expectedState != null) {
                if (dcData["state"] != expectedState) {
                    throw InvalidRequestException("State mismatch")
                }
            } else if (dcData.containsKey("state")) {
                throw InvalidRequestException("Unexpected 'state' in response")
            }
            vpTokenObj.toString()
        }
        return processOpenID4VPToken(request, vpToken, jsonRequest)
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
        val deviceResponseRaw = decrypter.decrypt(ciphertext = cipherText, aad = byteArrayOf())

        return Iso18013PresentmentRecord(
            response = Cbor.decode(deviceResponseRaw),
            request = request.deviceRequest,
            origin = request.origin,
            sessionTranscript = sessionTranscript,
            encryptionInfo = ByteString(Cbor.encode(request.encryptionInfo)),
            eDeviceKey = null
        )
    }

    private suspend fun processOpenID4VPToken(
        request: OpenID4VPRequest,
        vpToken: String,
        jsonRequest: JsonObject,
    ): PresentmentRecord {
        val queryData = QueryData.fromDcql(jsonRequest["dcql_query"]!!.jsonObject)
        val nonceFromRequest = jsonRequest["nonce"]!!.jsonPrimitive.content
        val sessionTranscript = if (queryData.find { it is MdocQueryData } == null) {
            // No mdocs, session transcript is not needed
            null
        } else {
            VerificationUtil.vpSessionTranscript(
                encryptionPrivateKey = request.responseEncryptionKey,
                requestorId = request.requestorId,
                nonce = nonceFromRequest,
                responseUri = jsonRequest["response_uri"]?.jsonPrimitive?.content
            )
        }
        val expectedOrigins = jsonRequest["expected_origins"] as? JsonArray
        val expectedAudience = when (request) {
            is DcOpenID4VPRequest -> {
                if (!expectedOrigins.isNullOrEmpty()) {
                    null
                } else {
                    "origin:${request.requestorId}"
                }
            }
            is OpenID4VPUriSchemeRequest -> request.requestorId
        }
        return OpenID4VPPresentmentRecord(
            vpToken = vpToken,
            vpRequest = jsonRequest.toString(),
            mdocSessionTranscript = sessionTranscript,
            expectedAudience = expectedAudience,
        )
    }

    companion object {

        /**
         * Deserializes [VerificationSession] from a string produced by
         * [VerificationSession.serializeToString].
         *
         * @return deserialized [VerificationSession] object
         */
        fun deserializeFromString(serialized: String): VerificationSession =
            VerificationSession.fromCbor(serialized.fromBase64Url())
    }
}