package org.multipaz.presentment

import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.request.accept
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.Url
import io.ktor.http.contentType
import io.ktor.http.formUrlEncode
import io.ktor.http.parseUrlEncodedParameters
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.document.Document
import org.multipaz.eventlogger.EventPresentmentData
import org.multipaz.eventlogger.EventPresentmentIso18013AnnexA
import org.multipaz.eventlogger.EventPresentmentUriSchemeOpenID4VP
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.engagement.Capability
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.origininfo.OriginInfoDomain
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.OpenID4VPErrorCode
import org.multipaz.openid.OpenID4VPWalletMetadata
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.prompt.TransactionDataRendererNotAvailableException
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.util.Constants
import org.multipaz.util.Logger
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration

private const val TAG = "uriSchemePresentment"

private suspend fun parseRedirectUriResponse(
    httpResponse: HttpResponse,
    targetUri: String,
): String? {
    val bodyText = (httpResponse.body() as ByteArray).decodeToString()
    check(httpResponse.status == HttpStatusCode.OK) {
        val truncatedBody = bodyText.take(1024)
        "Unexpected HTTP response ${httpResponse.status} from $targetUri: $truncatedBody"
    }
    if (bodyText.isBlank()) {
        return null
    }
    val contentType = httpResponse.contentType()
    check(contentType != null && contentType.match(ContentType.Application.Json)) {
        "Expected ${ContentType.Application.Json}, got $contentType"
    }
    val postResponseBody = Json.decodeFromStringBounded(JsonObject.serializer(), bodyText)
    return postResponseBody["redirect_uri"]?.let { element ->
        val primitive = element as? JsonPrimitive
        require(primitive != null && primitive.isString && primitive.content.isNotEmpty()) {
            "redirect_uri must be a non-empty string"
        }
        OpenID4VP.requireHttpsUri(primitive.content, "redirect_uri")
        primitive.content
    }
}

private fun isVpFormatMismatch(requestObject: JsonObject): Boolean {
    return try {
        val clientMetaObj = requestObject["client_metadata"] as? JsonObject ?: return false
        val vpFormatsSupported = OpenID4VPClientMetadata.fromJson(clientMetaObj).vpFormatsSupported
            ?: return false
        val dcqlObj = requestObject["dcql_query"] as? JsonObject ?: return false
        val dcql = DcqlQuery.fromJson(dcqlObj)
        !OpenID4VP.hasSatisfiableFormat(dcql, vpFormatsSupported)
    } catch (_: IllegalArgumentException) {
        false
    }
}

private fun mapExceptionToOpenID4VPError(
    error: Exception,
    requestObject: JsonObject,
): String = when (error) {
    is PresentmentCanceledException,
    is AuthenticationFailedException,
    is FaceNotMatchedException -> OpenID4VPErrorCode.ACCESS_DENIED
    is PresentmentCannotSatisfyRequestException -> if (isVpFormatMismatch(requestObject)) {
        OpenID4VPErrorCode.VP_FORMATS_NOT_SUPPORTED
    } else {
        OpenID4VPErrorCode.ACCESS_DENIED
    }
    is IllegalStateException -> if (error.message?.startsWith("Problem processing transaction") == true) {
        OpenID4VPErrorCode.INVALID_TRANSACTION_DATA
    } else {
        OpenID4VPErrorCode.INVALID_REQUEST
    }
    is IllegalArgumentException -> if (error.message?.contains("transaction_data") == true) {
        OpenID4VPErrorCode.INVALID_TRANSACTION_DATA
    } else {
        OpenID4VPErrorCode.INVALID_REQUEST
    }
    else -> OpenID4VPErrorCode.INVALID_REQUEST
}

private suspend fun postOpenID4VPErrorBestEffort(
    httpClient: HttpClient,
    responseUri: String,
    requestObject: JsonObject,
    errorCode: String,
    onErrorRedirectUri: (redirectUri: String) -> Unit,
) {
    val state = (requestObject["state"] as? JsonPrimitive)
        ?.takeIf { it.isString && it.content.isNotEmpty() }?.content
    val errorBody = Parameters.build {
        append("error", errorCode)
        state?.let { append("state", it) }
    }.formUrlEncode().encodeToByteArray()
    try {
        val errorResponse = httpClient.post(responseUri) {
            contentType(ContentType.Application.FormUrlEncoded)
            setBody(errorBody)
        }
        parseRedirectUriResponse(errorResponse, responseUri)?.let { errRedirectUri ->
            onErrorRedirectUri(errRedirectUri)
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        Logger.w(TAG, "Failed posting OpenID4VP error '$errorCode' to $responseUri", e)
    }
}

/**
 * Parses the query component of [uri] into parameters.
 *
 * [parseUrlEncodedParameters] splits on `&` and then on the first `=`, so handing it a whole
 * URI folds the scheme into the first key: `openid4vp://?request_uri=...` yields the single key
 * `openid4vp://?request_uri`. Taking the substring after the first `?` keeps that from happening,
 * which matters because a signed request object carries `client_id` and a verifier may send
 * `request_uri` as the only query parameter.
 *
 * A URI with no `?` yields no parameters.
 */
internal fun parseQueryParameters(uri: String) = uri.substringAfter('?', "").parseUrlEncodedParameters()

/**
 * Present credentials according to OpenID4VP 1.0 w/ URI schemes.
 *
 * @param source the source of truth used for presentment.
 * @param uri the referrer.
 * @param appId the appId of the browser or app which invoked us, if known.
 * @param origin the origin, if known.
 * @param httpClientEngineFactory a [HttpClientEngineFactory].
 * @param onDocumentsInFocus called with the documents currently selected for the user, including when
 *   first shown. If the user selects a different set of documents in the prompt, this will be called again.
 * @param onTelemetry callback invoked with the final [PresentmentTelemetry]. This is guaranteed to
 *   be called both before returning normally and before an exception is thrown.
 * @param walletMetadata optional [OpenID4VPWalletMetadata] sent when `request_uri_method=post`;
 *   defaults to [OpenID4VPWalletMetadata.default] scoped to `source.zkSystemRepository`.
 * @param sendErrorResponse whether to POST OpenID4VP Section 8.5 error parameters (`error` and
 *   optional `state`) to the validated `response_uri` when request processing, satisfaction, or
 *   user consent fails after `response_uri` validation. Defaults to `true`.
 * @param onErrorRedirectUri optional callback invoked with a validated `https://` `redirect_uri`
 *   returned by `response_uri` in response to an OpenID4VP Section 8.5 error POST.
 * @param random source of randomness used to generate `wallet_nonce` for `request_uri_method=post`.
 * @return the redirect URI, caller should open this in the user's default browser.
 * @throws IllegalArgumentException if the launch URI or Request Object parameters are invalid.
 * @throws AuthenticationFailedException if user authentication failed or was canceled.
 * @throws FaceNotMatchedException if face matching failed or was canceled.
 * @throws PresentmentCanceledException if the user canceled in a consent prompt.
 * @throws PresentmentCannotSatisfyRequestException if it's not possible to satisfy the request.
 * @throws TransactionDataRendererNotAvailableException if [presentmentData] holds a transaction type
 *   with no renderer in [source]'s transaction data renderer repository.
 */
@Throws(
    AuthenticationFailedException::class,
    CancellationException::class,
    FaceNotMatchedException::class,
    IllegalArgumentException::class,
    IllegalStateException::class,
    PresentmentCanceledException::class,
    PresentmentCannotSatisfyRequestException::class,
    TransactionDataRendererNotAvailableException::class
)
suspend fun uriSchemePresentment(
    source: PresentmentSource,
    uri: String,
    appId: String?,
    origin: String?,
    httpClientEngineFactory: HttpClientEngineFactory<*>,
    onDocumentsInFocus: (documents: List<Document>) -> Unit = {},
    onTelemetry: (telemetry: PresentmentTelemetry) -> Unit = {},
    walletMetadata: OpenID4VPWalletMetadata? = null,
    sendErrorResponse: Boolean = true,
    onErrorRedirectUri: (redirectUri: String) -> Unit = {},
    random: Random = Crypto.secureRandom,
): String? {
    if (uri.startsWith("mdoc://")) {
        return mdocUriSchemePresentment(
            source = source,
            uri = uri,
            appId = appId,
            origin = origin,
            httpClientEngineFactory = httpClientEngineFactory,
            onDocumentsInFocus = onDocumentsInFocus,
            onTelemetry = onTelemetry
        )
    }
    val startTime = Clock.System.now()
    var outcome = PresentmentOutcome.SUCCESS
    var requestSizeBytes: Int? = null
    var responseSizeBytes: Int? = null
    var waitingForRequestTime: Duration? = null
    var responseGenerationTime: Duration? = null
    var sendingResponseTime: Duration? = null
    var reqJwt: String? = null
    var responseObject: OpenID4VP.OpenID4VPResponse? = null
    var redirectUri: String? = null
    var telemetry: PresentmentTelemetry? = null

    try {
        val parameters = parseQueryParameters(uri)
        // TODO: maybe also support `request` in addition to `request_uri`, that is, the case
        //   where the request is passed by value instead of reference
        val requestUri = parameters["request_uri"] ?: throw IllegalStateException("No request_uri")
        OpenID4VP.requireHttpsUri(requestUri, "request_uri")
        val requestUriMethod = parameters["request_uri_method"] ?: "get"

        val httpClient = HttpClient(httpClientEngineFactory) {
            followRedirects = false
            install(HttpTimeout)
        }
        val requestObjectMediaType = ContentType("application", "oauth-authz-req+jwt")
        var sentWalletNonce: String? = null
        val tBeforeFetch = Clock.System.now()
        val httpResponse = when (requestUriMethod) {
            "post" -> {
                val generatedNonce = random.nextBytes(16).toBase64Url()
                sentWalletNonce = generatedNonce
                val metadata = walletMetadata ?: OpenID4VPWalletMetadata.default(
                    includeMsoMdocZk = source.zkSystemRepository != null,
                )
                val postBody = Parameters.build {
                    append(
                        "wallet_metadata",
                        Json.encodeToString(JsonObject.serializer(), metadata.toJson()),
                    )
                    append("wallet_nonce", generatedNonce)
                }.formUrlEncode().encodeToByteArray()
                httpClient.post(requestUri) {
                    contentType(ContentType.Application.FormUrlEncoded)
                    accept(requestObjectMediaType)
                    setBody(postBody)
                }
            }
            "get" -> httpClient.get(requestUri) {
                accept(requestObjectMediaType)
            }
            else -> throw IllegalArgumentException("Unexpected method $requestUriMethod")
        }
        check(httpResponse.status == HttpStatusCode.OK) {
            "Unexpected HTTP response ${httpResponse.status} from $requestUri"
        }
        val requestContentType = httpResponse.contentType()
        check(requestContentType != null && requestContentType.match(requestObjectMediaType)) {
            "Expected $requestObjectMediaType, got $requestContentType"
        }

        val reqJwtBytes = httpResponse.body() as ByteArray
        waitingForRequestTime = Clock.System.now() - tBeforeFetch
        requestSizeBytes = reqJwtBytes.size
        reqJwt = reqJwtBytes.decodeToString()
        val info = JsonWebSignature.getInfo(reqJwt)
        val requestObject = info.claimsSet
        val clientIdPrimitive = requestObject["client_id"] as? JsonPrimitive
        val requestClientId = if (
            clientIdPrimitive != null && clientIdPrimitive.isString && clientIdPrimitive.content.isNotEmpty()
        ) {
            clientIdPrimitive.content
        } else {
            throw IllegalArgumentException("'client_id' is not given in the request")
        }
        val launchClientId = parameters["client_id"]
        require(launchClientId == null || launchClientId == requestClientId) {
            "Launch URI client_id '$launchClientId' does not match Request Object client_id '$requestClientId'"
        }
        val x5c = info.x5c ?: throw IllegalArgumentException("'x5c' missing in signed request")
        val requesterIdentity = OpenID4VPRequesterIdentity.fromSignedRequest(
            certChain = x5c,
            clientId = requestClientId
        )
        JsonWebSignature.verify(reqJwt, requesterIdentity.certChain.certificates.first().publicKey)
        requesterIdentity.certChain.validate()
        check(info.type == "oauth-authz-req+jwt") {
            "Expected JWT type oauth-authz-req+jwt, got ${info.type}"
        }
        OpenID4VP.validateRequestObjectClaims(requestObject)
        if (sentWalletNonce != null) {
            val returnedWalletNonce = (requestObject["wallet_nonce"] as? JsonPrimitive)
                ?.takeIf { it.isString && it.content.isNotEmpty() }?.content
                ?: throw IllegalArgumentException("Missing or invalid 'wallet_nonce' in Request Object")
            require(returnedWalletNonce == sentWalletNonce) {
                "Request Object 'wallet_nonce' does not match submitted 'wallet_nonce'"
            }
        } else if (requestObject.containsKey("wallet_nonce")) {
            val noncePrim = requestObject["wallet_nonce"] as? JsonPrimitive
            require(noncePrim != null && noncePrim.isString && noncePrim.content.isNotEmpty()) {
                "Invalid 'wallet_nonce' in Request Object"
            }
        }

        val responseUri = OpenID4VP.validateDirectPostResponseUri(
            source = source,
            request = requestObject,
            requesterIdentity = requesterIdentity,
            appId = appId,
            origin = origin,
        )
        val tBeforeGen = Clock.System.now()
        responseObject = try {
            OpenID4VP.generateResponse(
                preselectedDocuments = listOf(),
                source = source,
                appId = appId,
                origin = origin ?: "",
                request = requestObject,
                requesterIdentities = listOf(requesterIdentity),
                expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
                onDocumentsInFocus = onDocumentsInFocus,
                requestJwt = reqJwt,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (sendErrorResponse) {
                postOpenID4VPErrorBestEffort(
                    httpClient = httpClient,
                    responseUri = responseUri,
                    requestObject = requestObject,
                    errorCode = mapExceptionToOpenID4VPError(e, requestObject),
                    onErrorRedirectUri = onErrorRedirectUri,
                )
            }
            throw e
        }
        responseGenerationTime = Clock.System.now() - tBeforeGen
        val response = responseObject.response

        val postBodyBytes = when ((requestObject["response_mode"] as? JsonPrimitive)?.content) {
            "direct_post" -> {
                val vpTokenObj = response["vp_token"] as? JsonObject
                    ?: throw IllegalStateException("Missing 'vp_token' in direct_post response")
                Parameters.build {
                    append("vp_token", Json.encodeToString(JsonObject.serializer(), vpTokenObj))
                    responseObject.state?.let { append("state", it) }
                }.formUrlEncode().encodeToByteArray()
            }
            "direct_post.jwt" -> {
                val encryptedResponse = (response["response"] as? JsonPrimitive)
                    ?.takeIf { it.isString && it.content.isNotEmpty() }?.content
                    ?: throw IllegalStateException("Missing encrypted 'response' in direct_post.jwt response")
                // Per OpenID4VP 1.0 Section 8.3, `state` is inside the encrypted JWE payload,
                // not plaintext form data.
                Parameters.build {
                    append("response", encryptedResponse)
                }.formUrlEncode().encodeToByteArray()
            }
            else -> throw IllegalArgumentException("Unexpected response_mode")
        }
        responseSizeBytes = postBodyBytes.size

        val tBeforePost = Clock.System.now()
        val postResponseResponse = httpClient.post(responseUri) {
            contentType(ContentType.Application.FormUrlEncoded)
            setBody(postBodyBytes)
        }
        sendingResponseTime = Clock.System.now() - tBeforePost
        redirectUri = parseRedirectUriResponse(postResponseResponse, responseUri)
    } catch (e: Throwable) {
        outcome = classifyPresentmentException(e)
        throw e
    } finally {
        telemetry = PresentmentTelemetry(
            protocol = PresentmentProtocol.URI_SCHEME_OPENID4VP,
            outcome = outcome,
            requesterInTrustList = responseObject?.eventData?.let { it.trustMetadata != null },
            requestSizeBytes = requestSizeBytes,
            responseSizeBytes = responseSizeBytes,
            numRequestsServed = if (outcome == PresentmentOutcome.SUCCESS) 1 else 0,
            numDocumentsPresented = responseObject?.eventData?.requestedDocuments?.size ?: 0,
            durationConnectedToRequestReceived = waitingForRequestTime,
            durationResponseGeneration = responseGenerationTime,
            durationResponseTransmission = sendingResponseTime,
            durationTotal = Clock.System.now() - startTime,
        )
        onTelemetry(telemetry)
        source.eventLogger?.addEventAsync(
            EventPresentmentUriSchemeOpenID4VP(
                presentmentData = responseObject?.eventData,
                uri = uri,
                appId = appId,
                origin = origin,
                requestJwt = reqJwt,
                vpToken = responseObject?.let { Json.encodeToString(it.vpToken) },
                redirectUri = redirectUri,
                state = responseObject?.state,
                telemetry = telemetry
            )
        )
    }

    return redirectUri
}

private data class CompletedAnnexAExchange(
    val presentmentData: EventPresentmentData,
    val request: DataItem,
    val response: DataItem,
    val sessionTranscript: DataItem,
)

private suspend fun mdocUriSchemePresentment(
    source: PresentmentSource,
    uri: String,
    appId: String?,
    origin: String?,
    httpClientEngineFactory: HttpClientEngineFactory<*>,
    onDocumentsInFocus: (documents: List<Document>) -> Unit = {},
    onTelemetry: (telemetry: PresentmentTelemetry) -> Unit = {},
): String? {
    val startTime = Clock.System.now()
    var outcome = PresentmentOutcome.SUCCESS
    var requestSizeBytes: Int? = null
    var responseSizeBytes: Int? = null
    var waitingForRequestTime: Duration? = null
    var userInputTime: Duration? = null
    var responseGenerationTime: Duration? = null
    var sendingResponseTime: Duration? = null
    var numRequestsServed = 0
    var numDocumentsPresented = 0
    var requesterInTrustList: Boolean? = null
    var lastEventData: EventPresentmentData? = null
    var lastDeviceRequest: DataItem? = null
    var lastDeviceResponse: DataItem? = null
    var sessionTranscriptDataItem: DataItem? = null
    var readerEngagementDataItemLogged: DataItem? = null
    val completedExchanges = mutableListOf<CompletedAnnexAExchange>()
    var telemetry: PresentmentTelemetry? = null

    try {
        val url = Url(uri)
        val readerEngagementEncoded = url.host.fromBase64Url()
        val readerEngagementDataItem = Cbor.decode(readerEngagementEncoded)

        // ReaderEngagement is really the same as DeviceEngagement so just re-use the parser
        val readerEngagement = DeviceEngagement.fromDataItem(readerEngagementDataItem)
        readerEngagementDataItemLogged = readerEngagement.toDataItem()
        val eReaderKey = readerEngagement.eDeviceKey

        val httpRetrievalMethod = readerEngagement.connectionMethods
            .filterIsInstance<MdocConnectionMethod.Http>()
            .firstOrNull()
            ?: throw IllegalArgumentException("No MdocConnectionMethod.Http method found")
        val readerUrl = httpRetrievalMethod.uri
        OpenID4VP.requireHttpsUri(readerUrl, "reader_url")

        // TODO: handle this curve not being supported...
        val eDeviceKey = Crypto.createEcPrivateKey(eReaderKey.curve)
        val deviceEngagement = buildDeviceEngagement(
            eDeviceKey = eDeviceKey.publicKey,
        ) {
            addCapability(Capability.READER_AUTH_ALL_SUPPORT, Simple.TRUE)
            addCapability(Capability.EXTENDED_REQUEST_SUPPORT, Simple.TRUE)
            if (origin != null) {
                addOriginInfo(OriginInfoDomain(domain = Url(origin).host))
            } else {
                // From A.3.2:
                //
                //   The value of the “domain” element may be an empty string. This signifies that the mdoc did not
                //   receive the value of the domain, or did not receive it from a source trusted by the mdoc.
                //
                addOriginInfo(OriginInfoDomain(domain = ""))
            }
        }

        val httpClient = HttpClient(httpClientEngineFactory) {
            followRedirects = false
            install(HttpTimeout)
        }
        val deviceEngagementBytesDataItem = Tagged(
            tagNumber = Tagged.ENCODED_CBOR,
            taggedItem = Bstr(Cbor.encode(deviceEngagement.toDataItem()))
        )
        val deviceEngagementMessage = buildCborMap {
            put("deviceEngagementBytes", deviceEngagementBytesDataItem)
        }

        val engagementToApp = Bstr(
            Crypto.digest(Algorithm.SHA256, Cbor.encode(
                Tagged(
                    tagNumber = Tagged.ENCODED_CBOR,
                    taggedItem = Bstr(readerEngagementEncoded)
                ))
            )
        )

        val sessionTranscript = buildCborArray {
            add(deviceEngagementBytesDataItem)
            add(Cbor.decode(readerEngagement.eDeviceKeyBytes.toByteArray()))
            add(engagementToApp)
        }
        sessionTranscriptDataItem = sessionTranscript
        Logger.dCbor(TAG, "SessionTranscript", sessionTranscript)

        val sessionEncryption = SessionEncryption(
            role = MdocRole.MDOC,
            eSelfKey = eDeviceKey,
            remotePublicKey = eReaderKey,
            encodedSessionTranscript = Cbor.encode(sessionTranscript)
        )

        val tBeforeInitialPost = Clock.System.now()
        val initialResponse = httpClient.post(readerUrl) {
            contentType(ContentType.Application.Cbor)
            setBody(Cbor.encode(deviceEngagementMessage))
        }
        if (initialResponse.status != HttpStatusCode.OK) {
            throw IllegalStateException("Unexpected HTTP response ${initialResponse.status} from reader")
        }
        var sessionMessage = initialResponse.body<ByteArray>()
        waitingForRequestTime = Clock.System.now() - tBeforeInitialPost

        while (true) {
            val (messageFromReader, messageFromReaderStatus) =
                sessionEncryption.decryptMessage(sessionMessage)
            if (messageFromReaderStatus != null) {
                when (messageFromReaderStatus) {
                    Constants.SESSION_DATA_STATUS_SESSION_TERMINATION -> {
                        Logger.i(TAG, "Received session termination message")
                        break
                    }
                    else -> {
                        throw IllegalStateException("Unexpected status $messageFromReaderStatus")
                    }
                }
            }
            if (messageFromReader == null) {
                throw IllegalStateException("No data in message from reader")
            }
            requestSizeBytes = (requestSizeBytes ?: 0) + messageFromReader.size

            Logger.dCbor(TAG, "DeviceRequest", messageFromReader)
            val deviceRequest = DeviceRequest.fromDataItem(Cbor.decode(messageFromReader))
            val currentRequestDataItem = deviceRequest.toDataItem()
            lastDeviceRequest = currentRequestDataItem
            deviceRequest.verifyReaderAuthentication(sessionTranscript)

            val responseObject = mdocPresentment(
                deviceRequest = deviceRequest,
                eReaderKey = eReaderKey,
                sessionTranscript = sessionTranscript,
                source = source,
                keyAgreementPossible = emptyList(), // TODO: support MacKeys
                requesterAppId = appId,
                requesterOrigin = origin ?: "",
                preselectedDocuments = emptyList(),
                onWaitingForUserInput = {},
                onDocumentsInFocus = onDocumentsInFocus
            )
            userInputTime = (userInputTime ?: Duration.ZERO) + responseObject.durationUserConsentAndAuth

            lastEventData = responseObject.eventData
            val currentResponseDataItem = responseObject.deviceResponse.toDataItem()
            lastDeviceResponse = currentResponseDataItem
            requesterInTrustList = responseObject.eventData.trustMetadata != null

            val encryptStartTime = Clock.System.now()
            val responsePlaintext = Cbor.encode(currentResponseDataItem)
            responseSizeBytes = (responseSizeBytes ?: 0) + responsePlaintext.size
            val encryptedResponse = sessionEncryption.encryptMessage(
                messagePlaintext = responsePlaintext,
                statusCode = null
            )
            responseGenerationTime = (responseGenerationTime ?: Duration.ZERO) +
                responseObject.durationResponseGeneration + (Clock.System.now() - encryptStartTime)

            val tBeforeResponsePost = Clock.System.now()
            val postResponse = httpClient.post(readerUrl) {
                contentType(ContentType.Application.Cbor)
                setBody(encryptedResponse)
            }
            if (postResponse.status != HttpStatusCode.OK) {
                throw IllegalStateException("Unexpected HTTP response ${postResponse.status} from reader")
            }
            sessionMessage = postResponse.body<ByteArray>()
            sendingResponseTime = (sendingResponseTime ?: Duration.ZERO) + (Clock.System.now() - tBeforeResponsePost)

            numRequestsServed += 1
            numDocumentsPresented += responseObject.eventData.requestedDocuments.size
            completedExchanges.add(
                CompletedAnnexAExchange(
                    presentmentData = responseObject.eventData,
                    request = currentRequestDataItem,
                    response = currentResponseDataItem,
                    sessionTranscript = sessionTranscript,
                )
            )
        }
    } catch (e: Throwable) {
        outcome = classifyPresentmentException(e)
        throw e
    } finally {
        telemetry = PresentmentTelemetry(
            protocol = PresentmentProtocol.ISO_18013_7_ANNEX_A,
            outcome = outcome,
            requesterInTrustList = requesterInTrustList,
            requestSizeBytes = requestSizeBytes,
            responseSizeBytes = responseSizeBytes,
            numRequestsServed = numRequestsServed,
            numDocumentsPresented = numDocumentsPresented,
            durationConnectedToRequestReceived = waitingForRequestTime,
            durationUserConsentAndAuth = userInputTime,
            durationResponseGeneration = responseGenerationTime,
            durationResponseTransmission = sendingResponseTime,
            durationTotal = Clock.System.now() - startTime,
        )
        onTelemetry(telemetry)
        if (completedExchanges.isNotEmpty()) {
            for (exchange in completedExchanges) {
                source.eventLogger?.addEventAsync(
                    EventPresentmentIso18013AnnexA(
                        presentmentData = exchange.presentmentData,
                        uri = uri,
                        request = exchange.request,
                        response = exchange.response,
                        sessionTranscript = exchange.sessionTranscript,
                        appId = appId,
                        origin = origin,
                        readerEngagement = readerEngagementDataItemLogged,
                        telemetry = telemetry
                    )
                )
            }
        } else if (outcome != PresentmentOutcome.SUCCESS) {
            source.eventLogger?.addEventAsync(
                EventPresentmentIso18013AnnexA(
                    presentmentData = lastEventData,
                    uri = uri,
                    request = lastDeviceRequest,
                    response = lastDeviceResponse,
                    sessionTranscript = sessionTranscriptDataItem,
                    appId = appId,
                    origin = origin,
                    readerEngagement = readerEngagementDataItemLogged,
                    telemetry = telemetry
                )
            )
        }
    }

    return null
}
