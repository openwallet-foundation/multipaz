package org.multipaz.presentment

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.addCborMap
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.Hpke
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.X509CertChain
import org.multipaz.document.Document
import org.multipaz.eventlogger.EventPresentmentDigitalCredentialsMdocApi
import org.multipaz.eventlogger.EventPresentmentDigitalCredentialsOpenID4VP
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.openid.OpenID4VP
import org.multipaz.prompt.PromptDismissedException
import org.multipaz.prompt.PromptModel
import org.multipaz.prompt.PromptModelNotAvailableException
import org.multipaz.prompt.PromptUiNotAvailableException
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.request.RequesterIdentity
import org.multipaz.util.Logger
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.fromBase64Url
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.toBase64Url
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.time.Clock

private const val TAG = "digitalCredentialsPresentment"

/**
 * Present credentials according to the [W3C Digital Credentials API](https://www.w3.org/TR/digital-credentials/).
 *
 * Note: this variant with [String] instead of [JsonObject] only exists for interoperability with Swift.
 *
 * @param protocol the `protocol` field in the [DigitalCredentialGetRequest](https://www.w3.org/TR/digital-credentials/#the-digitalcredentialgetrequest-dictionary) dictionary.
 * @param data a string with JSON from the `data` field in the [DigitalCredentialGetRequest](https://www.w3.org/TR/digital-credentials/#the-digitalcredentialgetrequest-dictionary) dictionary.
 * @param appId the id of the application making the request, if available, for example `com.example.app` on Android or `<teamId>.<bundleId>` on iOS.
 * @param origin the origin of the requester.
 * @param preselectedDocuments the list of documents the user may have preselected earlier (for
 *   example an OS-provided credential picker like Android's Credential Manager) or the empty list
 *   if the user didn't preselect.
 * @param source the source of truth used for presentment.
 * @param onDocumentsInFocus called with the documents currently selected for the user, including when
 *   first shown. If the user selects a different set of documents in the prompt, this will be called again.
 * @param onTelemetry callback invoked with the final [PresentmentTelemetry]. This is guaranteed to
 *   be called both before returning normally and before an exception is thrown.
 * @return a string with JSON with the result, this is a JSON object containing the `protocol` and `data` fields in [DigitalCredential](https://www.w3.org/TR/digital-credentials/#the-digitalcredential-interface) interface.
 * @throws PromptDismissedException if the user dismissed a prompt.
 * @throws PromptModelNotAvailableException if `coroutineContext` does not have [PromptModel].
 * @throws PromptUiNotAvailableException if the UI layer hasn't bound any UI for [PromptModel].
 * @throws IllegalArgumentException if the request is malformed, uses an unsupported `response_mode`,
 *   or fails origin/signature validation.
 * @throws AuthenticationFailedException if user authentication failed or was canceled.
 * @throws FaceNotMatchedException if face matching failed or was canceled.
 * @throws PresentmentCanceledException if the user canceled in a consent prompt.
 * @throws PresentmentCannotSatisfyRequestException if it's not possible to satisfy the request.
 */
@Throws(
    AuthenticationFailedException::class,
    CancellationException::class,
    Exception::class,
    FaceNotMatchedException::class,
    IllegalArgumentException::class,
    IllegalStateException::class,
    PresentmentCanceledException::class,
    PresentmentCannotSatisfyRequestException::class
)
suspend fun digitalCredentialsPresentment(
    protocol: String,
    data: String,
    appId: String?,
    origin: String,
    preselectedDocuments: List<Document>,
    source: PresentmentSource,
    onDocumentsInFocus: (documents: List<Document>) -> Unit = {},
    onTelemetry: (telemetry: PresentmentTelemetry) -> Unit = {},
): String {
    val response = digitalCredentialsPresentment(
        protocol = protocol,
        data = Json.decodeFromStringBounded(JsonObject.serializer(), data),
        appId = appId,
        origin = origin,
        preselectedDocuments = preselectedDocuments,
        source = source,
        onDocumentsInFocus = onDocumentsInFocus,
        onTelemetry = onTelemetry,
    )
    return Json.encodeToString(response)
}

/**
 * Present credentials according to the [W3C Digital Credentials API](https://www.w3.org/TR/digital-credentials/).
 *
 * @param protocol the `protocol` field in the [DigitalCredentialGetRequest](https://www.w3.org/TR/digital-credentials/#the-digitalcredentialgetrequest-dictionary) dictionary.
 * @param data the `data` field in the [DigitalCredentialGetRequest](https://www.w3.org/TR/digital-credentials/#the-digitalcredentialgetrequest-dictionary) dictionary.
 * @param appId the id of the application making the request, if available, for example `com.example.app` on Android or `<teamId>.<bundleId>` on iOS.
 * @param origin the origin of the requester.
 * @param preselectedDocuments the list of documents the user may have preselected earlier (for
 *   example an OS-provided credential picker like Android's Credential Manager) or the empty list
 *   if the user didn't preselect.
 * @param source the source of truth used for presentment.
 * @param onDocumentsInFocus called with the documents currently selected for the user, including when
 *   first shown. If the user selects a different set of documents in the prompt, this will be called again.
 * @param onTelemetry callback invoked with the final [PresentmentTelemetry]. This is guaranteed to
 *   be called both before returning normally and before an exception is thrown.
 * @return the result, this is a JSON object containing the `protocol` and `data` fields in [DigitalCredential](https://www.w3.org/TR/digital-credentials/#the-digitalcredential-interface) interface.
 * @throws PromptDismissedException if the user dismissed a prompt.
 * @throws PromptModelNotAvailableException if `coroutineContext` does not have [PromptModel].
 * @throws PromptUiNotAvailableException if the UI layer hasn't bound any UI for [PromptModel].
 * @throws IllegalArgumentException if the request is malformed, uses an unsupported `response_mode`,
 *   or fails origin/signature validation.
 * @throws AuthenticationFailedException if user authentication failed or was canceled.
 * @throws FaceNotMatchedException if face matching failed or was canceled.
 * @throws PresentmentCanceledException if the user canceled in a consent prompt.
 * @throws PresentmentCannotSatisfyRequestException if it's not possible to satisfy the request.
 */
@Throws(
    AuthenticationFailedException::class,
    CancellationException::class,
    Exception::class,
    FaceNotMatchedException::class,
    IllegalArgumentException::class,
    IllegalStateException::class,
    PresentmentCanceledException::class,
    PresentmentCannotSatisfyRequestException::class
)
suspend fun digitalCredentialsPresentment(
    protocol: String,
    data: JsonObject,
    appId: String?,
    origin: String,
    preselectedDocuments: List<Document>,
    source: PresentmentSource,
    onDocumentsInFocus: (documents: List<Document>) -> Unit = {},
    onTelemetry: (telemetry: PresentmentTelemetry) -> Unit = {},
): JsonObject {
    Logger.d(TAG, "Handling W3C DC request from origin $origin and appId ${appId ?: "<not set>"}")
    Logger.dJson(TAG, "Request", data)
    val response = when (protocol) {
        "openid4vp-v1-unsigned", "openid4vp-v1-signed", "openid4vp-v1-multisigned" -> {
            digitalCredentialsOpenID4VPProtocol(
                protocol = protocol,
                data = data,
                appId = appId,
                origin = origin,
                preselectedDocuments = preselectedDocuments,
                source = source,
                onDocumentsInFocus = onDocumentsInFocus,
                onTelemetry = onTelemetry,
            )
        }
        "org.iso.mdoc", "org-iso-mdoc" -> {
            digitalCredentialsMdocApiProtocol(
                protocol = protocol,
                data = data,
                appId = appId,
                origin = origin,
                preselectedDocuments = preselectedDocuments,
                source = source,
                onDocumentsInFocus = onDocumentsInFocus,
                onTelemetry = onTelemetry,
            )
        }
        else -> {
            throw IllegalStateException("Protocol $protocol is not supported")
        }
    }
    Logger.dJson(TAG, "Response", response)
    return response
}

@OptIn(ExperimentalEncodingApi::class)
private suspend fun digitalCredentialsOpenID4VPProtocol(
    protocol: String,
    data: JsonObject,
    appId: String?,
    origin: String,
    preselectedDocuments: List<Document>,
    source: PresentmentSource,
    onDocumentsInFocus: (documents: List<Document>) -> Unit,
    onTelemetry: (telemetry: PresentmentTelemetry) -> Unit,
): JsonObject {
    val startTime = Clock.System.now()
    val requestJson = Json.encodeToString(data)
    val requestSizeBytes = requestJson.encodeToByteArray().size
    try {
        require(origin.isNotBlank()) { "invalid_request: caller origin must not be blank" }
        val requesterIdentities = mutableListOf<RequesterIdentity>()
        val (req, requestJwt) = when (protocol) {
            "openid4vp-v1-unsigned" -> {
                require(
                    !data.containsKey("request") &&
                        !data.containsKey("signatures") &&
                        !data.containsKey("payload")
                ) {
                    "invalid_request: unsigned request must not contain 'request', 'signatures', or 'payload'"
                }
                data to null
            }
            "openid4vp-v1-signed" -> {
                parseSingleSignedOpenID4VPRequest(data["request"], requesterIdentities)
            }
            "openid4vp-v1-multisigned" -> {
                parseMultisignedOpenID4VPRequest(data, requesterIdentities)
            }
            else -> throw IllegalStateException("Unexpected protocol $protocol")
        }
        val responseObject = OpenID4VP.generateResponse(
            preselectedDocuments = preselectedDocuments,
            source = source,
            appId = appId,
            origin = origin,
            request = req,
            requesterIdentities = requesterIdentities,
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
            onDocumentsInFocus = onDocumentsInFocus,
            requestJwt = requestJwt,
        )

        val responseJsonStr = Json.encodeToString(responseObject.response)
        val telemetry = PresentmentTelemetry(
            protocol = PresentmentProtocol.W3C_DC_OPENID4VP,
            outcome = PresentmentOutcome.SUCCESS,
            requesterInTrustList = responseObject.eventData.trustMetadata != null,
            requestSizeBytes = requestSizeBytes,
            responseSizeBytes = responseJsonStr.encodeToByteArray().size,
            numRequestsServed = 1,
            numDocumentsPresented = responseObject.eventData.requestedDocuments.size,
            durationTotal = Clock.System.now() - startTime,
        )
        onTelemetry(telemetry)

        source.eventLogger?.addEventAsync(
            EventPresentmentDigitalCredentialsOpenID4VP(
                presentmentData = responseObject.eventData,
                appId = appId,
                origin = origin,
                protocol = protocol,
                requestJson = requestJson,
                responseJson = responseJsonStr,
                vpToken = Json.encodeToString(responseObject.vpToken),
                state = responseObject.state,
                telemetry = telemetry,
            )
        )

        return buildJsonObject {
            put("protocol", protocol)
            put("data", responseObject.response)
        }
    } catch (error: Throwable) {
        val telemetry = PresentmentTelemetry(
            protocol = PresentmentProtocol.W3C_DC_OPENID4VP,
            outcome = classifyPresentmentException(error),
            requestSizeBytes = requestSizeBytes,
            durationTotal = Clock.System.now() - startTime,
        )
        onTelemetry(telemetry)
        source.eventLogger?.addEventAsync(
            EventPresentmentDigitalCredentialsOpenID4VP(
                presentmentData = null,
                appId = appId,
                origin = origin,
                protocol = protocol,
                requestJson = requestJson,
                telemetry = telemetry,
            )
        )
        throw error
    }
}

private fun requireJwtType(headerObj: JsonObject) {
    val typPrimitive = headerObj["typ"] as? JsonPrimitive
    require(typPrimitive != null && typPrimitive.isString && typPrimitive.content == "oauth-authz-req+jwt") {
        "invalid_request: expected JWT type oauth-authz-req+jwt, got ${headerObj["typ"]}"
    }
}

private fun requireStringField(obj: JsonObject, name: String): String {
    val primitive = obj[name] as? JsonPrimitive
        ?: throw IllegalArgumentException("invalid_request: missing or invalid '$name'")
    require(primitive.isString && primitive.content.isNotEmpty()) {
        "invalid_request: '$name' must be a non-empty string"
    }
    return primitive.content
}

private suspend fun parseSingleSignedOpenID4VPRequest(
    requestElement: JsonElement?,
    requesterIdentities: MutableList<RequesterIdentity>,
): Pair<JsonObject, String> {
    val requestPrimitive = requestElement as? JsonPrimitive
        ?: throw IllegalArgumentException("invalid_request: 'request' must be a compact JWS string")
    require(requestPrimitive.isString && requestPrimitive.content.isNotEmpty()) {
        "invalid_request: 'request' must be a non-empty compact JWS string"
    }
    val jwsCompact = requestPrimitive.content
    val splits = jwsCompact.split(".")
    require(splits.size == 3) { "invalid_request: malformed JWS" }
    val headerObj = Json.parseToJsonElementBounded(
        splits[0].fromBase64Url().decodeToString()
    ) as? JsonObject ?: throw IllegalArgumentException("invalid_request: JWS header must be a JSON object")
    requireJwtType(headerObj)
    val info = JsonWebSignature.getInfo(jwsCompact)
    val x5c = info.x5c ?: throw IllegalArgumentException("invalid_request: 'x5c' missing in signed request JWS")
    require(x5c.certificates.isNotEmpty()) {
        "invalid_request: 'x5c' certificate chain must not be empty"
    }
    JsonWebSignature.verify(jwsCompact, x5c.certificates.first().publicKey)
    val clientId = requireStringField(info.claimsSet, "client_id")
    requesterIdentities.add(OpenID4VPRequesterIdentity.fromSignedRequest(x5c, clientId))
    x5c.validate()
    OpenID4VP.validateRequestObjectClaims(info.claimsSet)
    return info.claimsSet to jwsCompact
}

private suspend fun parseMultisignedOpenID4VPRequest(
    data: JsonObject,
    requesterIdentities: MutableList<RequesterIdentity>,
): Pair<JsonObject, String> {
    // OpenID4VP 1.0 Appendix A.3.2.2 does not say where in `data` the JWS JSON Serialization of a
    // multisigned request goes: read it both as `data` itself and as the value of `request`.
    val multisignedRequest = if (data.containsKey("request")) {
        data["request"] as? JsonObject
            ?: throw IllegalArgumentException(
                "invalid_request: 'request' must be a JSON object for openid4vp-v1-multisigned"
            )
    } else {
        data
    }
    val payload = requireStringField(multisignedRequest, "payload")
    val payloadObj = Json.parseToJsonElementBounded(
        payload.fromBase64Url().decodeToString()
    ) as? JsonObject ?: throw IllegalArgumentException(
        "invalid_request: multisigned payload must be a JSON object"
    )
    require(!payloadObj.containsKey("client_id")) {
        "invalid_request: 'client_id' must not be present in multisigned request payload"
    }
    val signatures = multisignedRequest["signatures"] as? JsonArray
        ?: throw IllegalArgumentException("invalid_request: 'signatures' is missing or invalid in multisigned request")
    require(signatures.isNotEmpty()) {
        "invalid_request: 'signatures' must not be empty in multisigned request"
    }
    for (item in signatures) {
        val sigObj = item as? JsonObject
            ?: throw IllegalArgumentException("invalid_request: 'signatures' entry must be a JSON object")
        val header = requireStringField(sigObj, "protected")
        val signature = requireStringField(sigObj, "signature")
        val headerObj = Json.parseToJsonElementBounded(
            header.fromBase64Url().decodeToString()
        ) as? JsonObject ?: throw IllegalArgumentException("invalid_request: protected header must be a JSON object")
        val rawClientId = (headerObj["client_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (rawClientId != null && (rawClientId.startsWith("origin:") || rawClientId.startsWith("web-origin:"))) {
            throw IllegalArgumentException(
                "invalid_request: reserved origin prefix in multisigned header client_id '$rawClientId'"
            )
        }
        if (!headerObj.containsKey("x5c")) {
            // we only support X509-certified keys, ignore others
            continue
        }
        requireJwtType(headerObj)
        val x5c = X509CertChain.fromX5c(headerObj["x5c"]!!)
        require(x5c.certificates.isNotEmpty()) {
            "invalid_request: 'x5c' certificate chain must not be empty"
        }
        JsonWebSignature.verify("$header.$payload.$signature", x5c.certificates.first().publicKey)
        val clientId = requireStringField(headerObj, "client_id")
        requesterIdentities.add(OpenID4VPRequesterIdentity.fromSignedRequest(x5c, clientId))
        x5c.validate()
    }
    require(requesterIdentities.isNotEmpty()) {
        "invalid_request: multisigned request contains no supported X.509 signatures"
    }
    OpenID4VP.validateRequestObjectClaims(payloadObj)
    return payloadObj to Json.encodeToString(JsonObject.serializer(), multisignedRequest)
}

@OptIn(ExperimentalEncodingApi::class)
private suspend fun digitalCredentialsMdocApiProtocol(
    protocol: String,
    data: JsonObject,
    appId: String?,
    origin: String,
    preselectedDocuments: List<Document>,
    source: PresentmentSource,
    onDocumentsInFocus: (documents: List<Document>) -> Unit,
    onTelemetry: (telemetry: PresentmentTelemetry) -> Unit,
): JsonObject {
    val startTime = Clock.System.now()
    val requestJson = Json.encodeToString(data)
    var requestSizeBytes: Int? = null
    try {
        require(origin.isNotBlank()) { "Caller origin must not be blank" }
        val deviceRequestBase64 = data["deviceRequest"]!!.jsonPrimitive.content
        val encryptionInfoBase64 = data["encryptionInfo"]!!.jsonPrimitive.content

        val encryptionInfo = Cbor.decode(encryptionInfoBase64.fromBase64Url())
        Logger.dCbor(TAG, "encryptionInfo", encryptionInfo)
        if (encryptionInfo.asArray[0].asTstr != "dcapi") {
            throw IllegalArgumentException("Malformed EncryptionInfo")
        }
        val recipientPublicKey = encryptionInfo.asArray[1].asMap[Tstr("recipientPublicKey")]!!
            .asCoseKey.ecPublicKey

        val dcapiInfo = buildCborArray {
            add(encryptionInfoBase64)
            add(origin)
        }

        Logger.dCbor(TAG, "dcapiInfo", dcapiInfo)
        val dcapiInfoDigest = Crypto.digest(Algorithm.SHA256, Cbor.encode(dcapiInfo))
        val sessionTranscript = buildCborArray {
            add(Simple.NULL) // DeviceEngagementBytes
            add(Simple.NULL) // EReaderKeyBytes
            addCborArray {
                add("dcapi")
                add(dcapiInfoDigest)
            }
        }
        Logger.dCbor(TAG, "SessionTranscript", sessionTranscript)

        val encodedDeviceRequest = deviceRequestBase64.fromBase64Url()
        requestSizeBytes = encodedDeviceRequest.size
        Logger.dCbor(TAG, "DeviceRequest", encodedDeviceRequest)
        val deviceRequest = DeviceRequest.fromDataItem(Cbor.decode(encodedDeviceRequest))
        deviceRequest.verifyReaderAuthentication(sessionTranscript)
        val responseObject = mdocPresentment(
            deviceRequest = deviceRequest,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = source,
            keyAgreementPossible = emptyList(),
            requesterAppId = appId,
            requesterOrigin = origin,
            preselectedDocuments = preselectedDocuments,
            onWaitingForUserInput = {},
            onDocumentsInFocus = onDocumentsInFocus,
        )

        val encryptStartTime = Clock.System.now()
        val encrypter = Hpke.getEncrypter(
            cipherSuite = Hpke.CipherSuite.DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM,
            receiverPublicKey = recipientPublicKey,
            info = Cbor.encode(sessionTranscript)
        )
        val encodedResponsePlaintext = Cbor.encode(responseObject.deviceResponse.toDataItem())
        val ciphertext = encrypter.encrypt(
            plaintext = encodedResponsePlaintext,
            aad = ByteArray(0),
        )
        val encryptedResponse =
            Cbor.encode(
                buildCborArray {
                    add("dcapi")
                    addCborMap {
                        put("enc", encrypter.encapsulatedKey.toByteArray())
                        put("cipherText", ciphertext)
                    }
                }
            )
        val durationResponseGeneration =
            responseObject.durationResponseGeneration + (Clock.System.now() - encryptStartTime)

        val responseData = buildJsonObject {
            put("response", encryptedResponse.toBase64Url())
        }
        val responseJsonStr = Json.encodeToString(responseData)

        val telemetry = PresentmentTelemetry(
            protocol = PresentmentProtocol.ISO_18013_7_ANNEX_C,
            outcome = PresentmentOutcome.SUCCESS,
            requesterInTrustList = responseObject.eventData.trustMetadata != null,
            requestSizeBytes = requestSizeBytes,
            responseSizeBytes = encodedResponsePlaintext.size,
            numRequestsServed = 1,
            numDocumentsPresented = responseObject.eventData.requestedDocuments.size,
            durationUserConsentAndAuth = responseObject.durationUserConsentAndAuth,
            durationResponseGeneration = durationResponseGeneration,
            durationTotal = Clock.System.now() - startTime,
        )
        onTelemetry(telemetry)

        source.eventLogger?.addEventAsync(
            EventPresentmentDigitalCredentialsMdocApi(
                presentmentData = responseObject.eventData,
                appId = appId,
                origin = origin,
                protocol = protocol,
                requestJson = requestJson,
                responseJson = responseJsonStr,
                deviceResponse = responseObject.deviceResponse.toDataItem(),
                telemetry = telemetry,
            )
        )

        return buildJsonObject {
            put("protocol", protocol)
            put("data", responseData)
        }
    } catch (error: Throwable) {
        val telemetry = PresentmentTelemetry(
            protocol = PresentmentProtocol.ISO_18013_7_ANNEX_C,
            outcome = classifyPresentmentException(error),
            requestSizeBytes = requestSizeBytes,
            durationTotal = Clock.System.now() - startTime,
        )
        onTelemetry(telemetry)
        source.eventLogger?.addEventAsync(
            EventPresentmentDigitalCredentialsMdocApi(
                presentmentData = null,
                appId = appId,
                origin = origin,
                protocol = protocol,
                requestJson = requestJson,
                telemetry = telemetry,
            )
        )
        throw error
    }
}
