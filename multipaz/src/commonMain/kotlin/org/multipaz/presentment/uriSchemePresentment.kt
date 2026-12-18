package org.multipaz.presentment

import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.plugins.HttpRequestTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.timeout
import io.ktor.client.request.accept
import io.ktor.client.request.prepareGet
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.Url
import io.ktor.http.contentType
import io.ktor.http.formUrlEncode
import io.ktor.http.parseUrlEncodedParameters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.bytestring.decodeToString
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
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.document.Document
import org.multipaz.eventlogger.EventPresentmentData
import org.multipaz.eventlogger.EventPresentmentIso18013AnnexA
import org.multipaz.eventlogger.EventPresentmentUriSchemeOpenID4VP
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.engagement.Capability
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.origininfo.OriginInfoDomain
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.OpenID4VPErrorCode
import org.multipaz.openid.OpenID4VPWalletMetadata
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.prompt.TransactionDataRendererNotAvailableException
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.openid.vp.AuthorizationResponse
import org.multipaz.util.Constants
import org.multipaz.util.Logger
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.fromBase64Url
import org.multipaz.util.readBodyBounded
import org.multipaz.util.readBodyPrefixBounded
import org.multipaz.util.toBase64UrlBytes
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

private const val TAG = "uriSchemePresentment"
private const val MAX_REQUEST_OBJECT_BYTES = 1 * 1024 * 1024
private const val MAX_REDIRECT_URI_RESPONSE_BYTES = 64 * 1024
private const val MAX_ERROR_BODY_SNIPPET_BYTES = 4 * 1024
private const val MAX_ANNEX_A_RESPONSE_BYTES = 1 * 1024 * 1024
private val DEFAULT_HTTP_TIMEOUT: Duration = 30.seconds
private val MAX_ERROR_POST_HTTP_TIMEOUT: Duration = 10.seconds

private suspend inline fun <T> executeBoundedHttpCall(
    httpTimeout: Duration,
    block: () -> T,
): T = try {
    block()
} catch (e: HttpRequestTimeoutException) {
    throw IllegalStateException("HTTP request timed out after $httpTimeout", e)
}

private suspend fun closeHttpClient(client: HttpClient?) {
    if (client == null) {
        return
    }
    try {
        client.close()
        // Ktor's HttpClient.close() marks clientJob completing and closes the engine asynchronously
        // once in-flight request-timeout coroutines finish unwinding on the engine dispatcher.
        // Switch to Dispatchers.Default so wall-clock timeout applies even inside runTest virtual time.
        withContext(NonCancellable + Dispatchers.Default) {
            withTimeoutOrNull(5.seconds) {
                client.coroutineContext[Job]?.join()
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        Logger.w(TAG, "Failed closing HttpClient", e)
    }
}

private suspend fun parseRedirectUriResponse(
    httpResponse: HttpResponse,
    targetUri: String,
): String? {
    if (httpResponse.status != HttpStatusCode.OK) {
        val truncatedBody = httpResponse
            .readBodyPrefixBounded(MAX_ERROR_BODY_SNIPPET_BYTES)
            .decodeToString()
            .take(1024)
        throw IllegalStateException(
            "Unexpected HTTP response ${httpResponse.status} from $targetUri: $truncatedBody"
        )
    }
    val bodyText = httpResponse
        .readBodyBounded(MAX_REDIRECT_URI_RESPONSE_BYTES, "OpenID4VP response_uri")
        .decodeToString()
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

private fun isVpFormatMismatch(authorizationRequest: AuthorizationRequest): Boolean {
    val vpFormatsSupported = authorizationRequest.clientMetadata?.vpFormatsSupported ?: return false
    return !OpenID4VP.hasSatisfiableFormat(authorizationRequest.dcqlQuery, vpFormatsSupported)
}

private fun mapExceptionToOpenID4VPError(
    error: Exception,
    authorizationRequest: AuthorizationRequest,
): String = when (error) {
    is PresentmentCanceledException,
    is AuthenticationFailedException,
    is FaceNotMatchedException,
    is TransactionDataRendererNotAvailableException -> OpenID4VPErrorCode.ACCESS_DENIED
    is PresentmentCannotSatisfyRequestException -> if (isVpFormatMismatch(authorizationRequest)) {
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

private fun Map<String, String>.toFormUrlEncodedBytes(): ByteArray =
    Parameters.build {
        for ((key, value) in this@toFormUrlEncodedBytes) {
            append(key, value)
        }
    }.formUrlEncode().encodeToByteArray()

private suspend fun postOpenID4VPErrorBestEffort(
    httpClient: HttpClient,
    responseUri: String,
    authorizationRequest: AuthorizationRequest,
    errorCode: String,
    httpTimeout: Duration,
    onErrorRedirectUri: (redirectUri: String) -> Unit,
) {
    val errorBody = AuthorizationResponse.Error(
        error = errorCode,
        state = authorizationRequest.state,
    ).toDirectPostParams().toFormUrlEncodedBytes()
    try {
        val errorTimeout = minOf(httpTimeout, MAX_ERROR_POST_HTTP_TIMEOUT)
        val errRedirectUri = httpClient.preparePost(responseUri) {
            timeout {
                requestTimeoutMillis = errorTimeout.inWholeMilliseconds
            }
            contentType(ContentType.Application.FormUrlEncoded)
            setBody(errorBody)
        }.execute { errorResponse ->
            parseRedirectUriResponse(errorResponse, responseUri)
        }
        errRedirectUri?.let { onErrorRedirectUri(it) }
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
 * Present credentials according to OpenID4VP 1.0 w/ URI schemes (or ISO/IEC TS 18013-7 Annex A
 * `mdoc://` URIs). Proximity Reader QR URIs (`mdocreader:...`) use BLE and are handled via
 * [Iso18013ReaderQrPresentment] rather than this function.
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
 *   user consent fails after `response_uri` validation. Defaults to `false` to satisfy OpenID4VP
 *   1.0 Section 15.4.1 and Section 15.9.2 so no response is sent without End-User interaction.
 *   When `true`, [onBeforeSendErrorResponse] must be provided.
 * @param onBeforeSendErrorResponse callback invoked and awaited before posting an OpenID4VP Section
 *   8.5 error response when failure occurs prior to End-User interaction in
 *   [PresentmentSource.showConsentPrompt] (for example, when the request cannot be satisfied, a
 *   transaction data renderer is unavailable, or request validation fails after `response_uri`
 *   validation). Callers must display user-visible feedback and wait for End-User interaction (such
 *   as dismissing a "Pass cannot be sent" prompt) before returning; if this callback throws an
 *   exception or is canceled, the error POST is suppressed. Not invoked when the user already
 *   interacted with the consent prompt (such as [PresentmentCanceledException]).
 * @param onErrorRedirectUri optional callback invoked with a validated `https://` `redirect_uri`
 *   returned by `response_uri` in response to an OpenID4VP Section 8.5 error POST.
 * @param random source of randomness used to generate `wallet_nonce` for `request_uri_method=post`.
 * @param httpTimeout timeout applied to each HTTP request. Must be finite and at least 1 ms.
 * @return the redirect URI, caller should open this in the user's default browser.
 * @throws IllegalArgumentException if [httpTimeout] is not finite or is less than 1 ms, if the
 *   launch URI or Request Object parameters are invalid, or if [sendErrorResponse] is `true`
 *   without [onBeforeSendErrorResponse].
 * @throws AuthenticationFailedException if user authentication failed or was canceled.
 * @throws FaceNotMatchedException if face matching failed or was canceled.
 * @throws PresentmentCanceledException if the user canceled in a consent prompt.
 * @throws PresentmentCannotSatisfyRequestException if it's not possible to satisfy the request.
 * @throws TransactionDataRendererNotAvailableException if the request holds a transaction type
 *   with no renderer in [source]'s transaction data renderer repository.
 * @throws IllegalStateException if the HTTP exchange fails, times out, or exceeds size limits, or
 *   if the request object or credential state is invalid.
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
    sendErrorResponse: Boolean = false,
    onBeforeSendErrorResponse: (suspend (error: Exception) -> Unit)? = null,
    onErrorRedirectUri: (redirectUri: String) -> Unit = {},
    random: Random = Crypto.secureRandom,
    httpTimeout: Duration = DEFAULT_HTTP_TIMEOUT,
): String? {
    require(httpTimeout.isFinite() && httpTimeout >= 1.milliseconds) {
        "httpTimeout must be finite and at least 1ms, got $httpTimeout"
    }
    require(!uri.startsWith(ReaderEngagement.QR_URI_PREFIX, ignoreCase = true)) {
        "Reader QR URIs ('${ReaderEngagement.QR_URI_PREFIX}...') use proximity BLE; " +
            "call Iso18013ReaderQrPresentment() instead"
    }
    require(!sendErrorResponse || onBeforeSendErrorResponse != null) {
        "onBeforeSendErrorResponse must be provided when sendErrorResponse is true so that " +
            "End-User interaction occurs before sending OpenID4VP error responses"
    }
    if (uri.startsWith("mdoc://")) {
        return mdocUriSchemePresentment(
            source = source,
            uri = uri,
            appId = appId,
            origin = origin,
            httpClientEngineFactory = httpClientEngineFactory,
            onDocumentsInFocus = onDocumentsInFocus,
            onTelemetry = onTelemetry,
            httpTimeout = httpTimeout,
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
    var createdHttpClient: HttpClient? = null

    try {
        val parameters = parseQueryParameters(uri)
        // TODO: maybe also support `request` in addition to `request_uri`, that is, the case
        //   where the request is passed by value instead of reference
        val requestUri = parameters["request_uri"] ?: throw IllegalStateException("No request_uri")
        OpenID4VP.requireHttpsUri(requestUri, "request_uri")
        val requestUriMethod = parameters["request_uri_method"] ?: "get"

        val httpClient = HttpClient(httpClientEngineFactory) {
            followRedirects = false
            install(HttpTimeout) {
                requestTimeoutMillis = httpTimeout.inWholeMilliseconds
            }
        }
        createdHttpClient = httpClient
        val requestObjectMediaType = ContentType("application", "oauth-authz-req+jwt")
        var sentWalletNonce: String? = null
        val tBeforeFetch = Clock.System.now()
        val requestStatement = when (requestUriMethod) {
            "post" -> {
                val generatedNonce = random.nextBytes(16).toBase64UrlBytes()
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
                httpClient.preparePost(requestUri) {
                    contentType(ContentType.Application.FormUrlEncoded)
                    accept(requestObjectMediaType)
                    setBody(postBody)
                }
            }
            "get" -> httpClient.prepareGet(requestUri) {
                accept(requestObjectMediaType)
            }
            else -> throw IllegalArgumentException("Unexpected method $requestUriMethod")
        }
        val reqJwtBytes = executeBoundedHttpCall(httpTimeout) {
            requestStatement.execute { httpResponse ->
                check(httpResponse.status == HttpStatusCode.OK) {
                    "Unexpected HTTP response ${httpResponse.status} from $requestUri"
                }
                val requestContentType = httpResponse.contentType()
                check(requestContentType != null && requestContentType.match(requestObjectMediaType)) {
                    "Expected $requestObjectMediaType, got $requestContentType"
                }
                httpResponse.readBodyBounded(
                    maxBytes = MAX_REQUEST_OBJECT_BYTES,
                    label = "OpenID4VP Request Object",
                )
            }
        }
        waitingForRequestTime = Clock.System.now() - tBeforeFetch
        requestSizeBytes = reqJwtBytes.size
        reqJwt = reqJwtBytes.decodeToString()
        val authRequest = AuthorizationRequest.fromJwt(reqJwt)
        val launchClientId = parameters["client_id"]
        val verifiedIdentities = authRequest.verifySignatures(
            expectedClientId = launchClientId,
            expectedWalletNonce = sentWalletNonce,
        )
        val requesterIdentity = verifiedIdentities.single()
        require(authRequest.responseMode.isDirectPost) {
            "invalid_request: response_mode '${authRequest.responseMode.wireValue}' is not allowed for DIRECT_POST"
        }

        val responseUri = OpenID4VP.validateDirectPostResponseUri(
            source = source,
            request = authRequest,
            requesterIdentity = requesterIdentity,
            appId = appId,
            origin = origin,
        )
        val tBeforeGen = Clock.System.now()
        var enteredShowConsentPrompt = false
        var userInteractedInConsent = false
        val trackedSource = source.withShowConsentPrompt { requester, trustedRequesterIdentity, presentmentData, preselectedDocuments, onDocsInFocus ->
            enteredShowConsentPrompt = true
            val selection = source.showConsentPrompt(
                requester = requester,
                trustedRequesterIdentity = trustedRequesterIdentity,
                presentmentData = presentmentData,
                preselectedDocuments = preselectedDocuments,
                onDocumentsInFocus = onDocsInFocus,
            )
            // Reached only when showConsentPrompt completed (user approved or canceled),
            // not when it threw before drawing UI (e.g. TransactionDataRendererNotAvailableException,
            // PromptUiNotAvailableException, or PromptModelNotAvailableException).
            userInteractedInConsent = true
            selection
        }
        responseObject = try {
            OpenID4VP.generateResponse(
                preselectedDocuments = listOf(),
                source = trackedSource,
                appId = appId,
                origin = origin ?: "",
                authorizationRequest = authRequest,
                expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
                onDocumentsInFocus = onDocumentsInFocus,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (sendErrorResponse) {
                val userInteracted = userInteractedInConsent ||
                    (enteredShowConsentPrompt && e is PresentmentCanceledException)
                var proceedWithErrorPost = userInteracted
                if (!userInteracted) {
                    try {
                        onBeforeSendErrorResponse!!(e)
                        proceedWithErrorPost = true
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (callbackError: Exception) {
                        Logger.w(
                            TAG,
                            "onBeforeSendErrorResponse failed; suppressing OpenID4VP error POST",
                            callbackError,
                        )
                        proceedWithErrorPost = false
                    }
                }
                if (proceedWithErrorPost) {
                    val errorCode = if (enteredShowConsentPrompt && !userInteracted) {
                        // Any failure thrown inside showConsentPrompt before user interaction
                        // (e.g., TransactionDataRendererNotAvailableException,
                        // PromptUiNotAvailableException, PromptModelNotAvailableException)
                        // happens after dcqlQuery.execute() succeeded; always map to
                        // access_denied so the error code cannot distinguish match vs mismatch.
                        OpenID4VPErrorCode.ACCESS_DENIED
                    } else {
                        mapExceptionToOpenID4VPError(e, authRequest)
                    }
                    postOpenID4VPErrorBestEffort(
                        httpClient = httpClient,
                        responseUri = responseUri,
                        authorizationRequest = authRequest,
                        errorCode = errorCode,
                        httpTimeout = httpTimeout,
                        onErrorRedirectUri = onErrorRedirectUri,
                    )
                }
            }
            throw e
        }
        responseGenerationTime = Clock.System.now() - tBeforeGen
        val response = responseObject.response

        val postBodyBytes = if (!authRequest.responseMode.isEncrypted) {
            responseObject.toAuthorizationResponse().toDirectPostParams().toFormUrlEncodedBytes()
        } else {
            val encryptedResponse = (response["response"] as? JsonPrimitive)
                ?.takeIf { it.isString && it.content.isNotEmpty() }?.content
                ?: throw IllegalStateException("Missing encrypted 'response' in direct_post.jwt response")
            // Per OpenID4VP 1.0 Section 8.3, `state` is inside the encrypted JWE payload,
            // not plaintext form data.
            mapOf("response" to encryptedResponse).toFormUrlEncodedBytes()
        }
        responseSizeBytes = postBodyBytes.size

        val tBeforePost = Clock.System.now()
        redirectUri = executeBoundedHttpCall(httpTimeout) {
            httpClient.preparePost(responseUri) {
                contentType(ContentType.Application.FormUrlEncoded)
                setBody(postBodyBytes)
            }.execute { postResponse ->
                parseRedirectUriResponse(postResponse, responseUri)
            }
        }
        sendingResponseTime = Clock.System.now() - tBeforePost
    } catch (e: Throwable) {
        outcome = classifyPresentmentException(e)
        throw e
    } finally {
        closeHttpClient(createdHttpClient)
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
    httpTimeout: Duration = DEFAULT_HTTP_TIMEOUT,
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
    var createdHttpClient: HttpClient? = null
    var createdEDeviceKey: EcPrivateKey? = null
    var createdSessionEncryption: SessionEncryption? = null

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
        createdEDeviceKey = eDeviceKey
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
            install(HttpTimeout) {
                requestTimeoutMillis = httpTimeout.inWholeMilliseconds
            }
        }
        createdHttpClient = httpClient
        val deviceEngagementBytesDataItem = Tagged(
            tagNumber = Tagged.ENCODED_CBOR,
            taggedItem = Bstr(Cbor.encode(deviceEngagement.toDataItem()))
        )
        val deviceEngagementMessage = buildCborMap {
            put("deviceEngagementBytes", deviceEngagementBytesDataItem)
        }

        val engagementToApp = Bstr(
            Crypto.digest(
                Algorithm.SHA256,
                Cbor.encode(
                    Tagged(
                        tagNumber = Tagged.ENCODED_CBOR,
                        taggedItem = Bstr(readerEngagementEncoded)
                    )
                )
            )
        )

        val sessionTranscript = buildCborArray {
            add(deviceEngagementBytesDataItem)
            add(Cbor.decode(readerEngagement.eDeviceKeyBytes))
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
        createdSessionEncryption = sessionEncryption

        val tBeforeInitialPost = Clock.System.now()
        var sessionMessage = executeBoundedHttpCall(httpTimeout) {
            httpClient.preparePost(readerUrl) {
                contentType(ContentType.Application.Cbor)
                setBody(Cbor.encode(deviceEngagementMessage).toByteArray())
            }.execute { initialResponse ->
                if (initialResponse.status != HttpStatusCode.OK) {
                    throw IllegalStateException("Unexpected HTTP response ${initialResponse.status} from reader")
                }
                initialResponse.readBodyBounded(
                    maxBytes = MAX_ANNEX_A_RESPONSE_BYTES,
                    label = "ISO 18013-7 Annex A",
                )
            }
        }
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
            sessionMessage = executeBoundedHttpCall(httpTimeout) {
                httpClient.preparePost(readerUrl) {
                    contentType(ContentType.Application.Cbor)
                    setBody(encryptedResponse.toByteArray())
                }.execute { postResponse ->
                    if (postResponse.status != HttpStatusCode.OK) {
                        throw IllegalStateException("Unexpected HTTP response ${postResponse.status} from reader")
                    }
                    postResponse.readBodyBounded(
                        maxBytes = MAX_ANNEX_A_RESPONSE_BYTES,
                        label = "ISO 18013-7 Annex A",
                    )
                }
            }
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
        try {
            createdSessionEncryption?.close()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Logger.w(TAG, "Failed closing SessionEncryption", e)
        }
        try {
            createdEDeviceKey?.close()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Logger.w(TAG, "Failed closing ephemeral device key", e)
        }
        closeHttpClient(createdHttpClient)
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
