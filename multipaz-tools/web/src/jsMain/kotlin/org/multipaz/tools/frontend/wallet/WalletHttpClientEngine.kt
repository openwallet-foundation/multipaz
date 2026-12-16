@file:OptIn(
    kotlin.js.ExperimentalWasmJsInterop::class,
    io.ktor.utils.io.InternalAPI::class,
)

package org.multipaz.tools.frontend.wallet

import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineBase
import io.ktor.client.engine.HttpClientEngineCapability
import io.ktor.client.engine.HttpClientEngineConfig
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.callContext
import io.ktor.client.plugins.HttpTimeoutCapability
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.http.parseUrlEncodedParameters
import io.ktor.util.date.GMTDate
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.close
import io.ktor.utils.io.toByteArray
import js.typedarrays.Int8Array
import js.typedarrays.toByteArray
import js.typedarrays.toUint8Array
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.await
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.util.fromBase64
import org.multipaz.util.toBase64
import org.w3c.fetch.RequestInit
import kotlin.js.js

/**
 * Trace record of an HTTP exchange executed by [WalletHttpClientEngine].
 */
data class WalletHttpTraceEntry(
    val method: String,
    val url: String,
    val relayed: Boolean,
    val statusCode: Int?,
    val requestBytes: Int,
    val responseBytes: Int,
    val contentType: String?,
    val unencryptedDirectPost: Boolean,
    val errorMessage: String? = null,
)

/**
 * Outgoing wire request passed to the same-origin `/api/wallet/http-relay` endpoint.
 */
internal data class WalletRelayFetchRequest(
    val method: String,
    val url: String,
    val accept: String? = null,
    val contentType: String? = null,
    val bodyBase64: String? = null,
)

/**
 * Response returned from the same-origin `/api/wallet/http-relay` endpoint or direct `fetch()`.
 */
internal data class WalletRelayFetchResponse(
    val status: Int,
    val contentType: String? = null,
    val bodyBase64: String? = null,
)

/**
 * Thrown when the Web Wallet attempts to contact a cross-origin verifier while the opt-in
 * CORS relay toggle is disabled.
 */
class WalletExternalRelayDisabledException(message: String) : IllegalStateException(message)

internal fun normalizeHttpOrigin(rawUrlOrOrigin: String): String {
    val url = Url(rawUrlOrOrigin.trim())
    val scheme = url.protocol.name.lowercase()
    val host = url.host.lowercase()
    require(host.isNotEmpty()) { "URL missing host: $rawUrlOrOrigin" }
    val port = if (url.specifiedPort != 0 && url.specifiedPort != url.protocol.defaultPort) {
        ":${url.specifiedPort}"
    } else {
        ""
    }
    return "$scheme://$host$port"
}

/**
 * Ktor [HttpClientEngineFactory] for [WalletHttpClientEngine].
 */
internal class WalletHttpClientEngineFactory(
    private val resolveCurrentOrigin: () -> String = { window.location.origin },
    private val allowExternalRelay: () -> Boolean = { false },
    private val onTrace: (WalletHttpTraceEntry) -> Unit = {},
    private val relayEndpointUrl: String = "/api/wallet/http-relay",
    private val directFetcher: suspend (WalletRelayFetchRequest) -> WalletRelayFetchResponse = ::fetchDirectly,
    private val relayFetcher: suspend (WalletRelayFetchRequest) -> WalletRelayFetchResponse = { req ->
        fetchViaWalletRelay(relayEndpointUrl, req)
    },
) : HttpClientEngineFactory<HttpClientEngineConfig> {

    override fun create(block: HttpClientEngineConfig.() -> Unit): HttpClientEngine {
        val config = HttpClientEngineConfig().apply(block)
        return WalletHttpClientEngine(
            config = config,
            resolveCurrentOrigin = resolveCurrentOrigin,
            allowExternalRelay = allowExternalRelay,
            onTrace = onTrace,
            directFetcher = directFetcher,
            relayFetcher = relayFetcher,
        )
    }
}

/**
 * Ktor [HttpClientEngineBase] that executes same-origin verifier calls directly via `window.fetch()`
 * and routes cross-origin `https://` calls through `/api/wallet/http-relay` only when [allowExternalRelay]
 * returns `true` (failing closed otherwise).
 */
internal class WalletHttpClientEngine(
    override val config: HttpClientEngineConfig = HttpClientEngineConfig(),
    private val resolveCurrentOrigin: () -> String = { window.location.origin },
    private val allowExternalRelay: () -> Boolean = { false },
    private val onTrace: (WalletHttpTraceEntry) -> Unit = {},
    private val directFetcher: suspend (WalletRelayFetchRequest) -> WalletRelayFetchResponse = ::fetchDirectly,
    private val relayFetcher: suspend (WalletRelayFetchRequest) -> WalletRelayFetchResponse = { req ->
        fetchViaWalletRelay("/api/wallet/http-relay", req)
    },
) : HttpClientEngineBase("wallet-http-relay") {

    override val supportedCapabilities: Set<HttpClientEngineCapability<*>> = setOf(HttpTimeoutCapability)

    override suspend fun execute(data: HttpRequestData): HttpResponseData {
        val context = callContext()
        val methodName = when (data.method) {
            HttpMethod.Get -> "GET"
            HttpMethod.Post -> "POST"
            else -> throw UnsupportedOperationException("Web Wallet HTTP client only supports GET and POST")
        }
        val targetUrl = data.url.toString()
        val parsedTarget = Url(targetUrl)
        val targetOrigin = normalizeHttpOrigin(targetUrl)
        val currentOrigin = normalizeHttpOrigin(resolveCurrentOrigin())
        val isSameOrigin = targetOrigin == currentOrigin

        val accept = data.headers[HttpHeaders.Accept]
        val contentType = data.body.contentType?.toString() ?: data.headers[HttpHeaders.ContentType]
        val bodyBytes = extractOutgoingBodyBytes(data.body)
        val unencryptedDirectPost = isUnencryptedOpenId4VpDirectPost(
            method = data.method,
            contentType = contentType,
            bodyBytes = bodyBytes,
        )

        if (!isSameOrigin) {
            if (parsedTarget.protocol != URLProtocol.HTTPS) {
                throw IllegalArgumentException(
                    "Cross-origin verifier requests require https:// (got ${parsedTarget.protocol.name}://)"
                )
            }
            if (!allowExternalRelay()) {
                val err = WalletExternalRelayDisabledException(
                    "Cross-origin request to $targetOrigin is blocked because the external CORS relay is off. " +
                        "Enable 'Use tools.multipaz.org CORS relay for external verifiers' to contact external verifiers."
                )
                onTrace(
                    WalletHttpTraceEntry(
                        method = methodName,
                        url = targetUrl,
                        relayed = false,
                        statusCode = null,
                        requestBytes = bodyBytes.size,
                        responseBytes = 0,
                        contentType = contentType,
                        unencryptedDirectPost = unencryptedDirectPost,
                        errorMessage = err.message,
                    )
                )
                throw err
            }
        }

        val req = WalletRelayFetchRequest(
            method = methodName,
            url = targetUrl,
            accept = accept,
            contentType = if (data.method == HttpMethod.Post) contentType else null,
            bodyBase64 = if (data.method == HttpMethod.Post) ByteString(bodyBytes).toBase64() else null,
        )

        val response = try {
            if (isSameOrigin) directFetcher(req) else relayFetcher(req)
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            onTrace(
                WalletHttpTraceEntry(
                    method = methodName,
                    url = targetUrl,
                    relayed = !isSameOrigin,
                    statusCode = null,
                    requestBytes = bodyBytes.size,
                    responseBytes = 0,
                    contentType = contentType,
                    unencryptedDirectPost = unencryptedDirectPost,
                    errorMessage = e.message ?: e::class.simpleName,
                )
            )
            throw e
        }

        val responseBytes = response.bodyBase64?.takeIf { it.isNotEmpty() }?.fromBase64()?.toByteArray() ?: ByteArray(0)
        onTrace(
            WalletHttpTraceEntry(
                method = methodName,
                url = targetUrl,
                relayed = !isSameOrigin,
                statusCode = response.status,
                requestBytes = bodyBytes.size,
                responseBytes = responseBytes.size,
                contentType = response.contentType,
                unencryptedDirectPost = unencryptedDirectPost,
            )
        )

        val headers = response.contentType?.takeIf { it.isNotBlank() }?.let { ct ->
            headersOf(HttpHeaders.ContentType, ct)
        } ?: Headers.Empty
        val bodyChannel = if (responseBytes.isEmpty()) ByteReadChannel.Empty else ByteReadChannel(responseBytes)
        return HttpResponseData(
            statusCode = HttpStatusCode.fromValue(response.status),
            requestTime = GMTDate(),
            headers = headers,
            version = HttpProtocolVersion.HTTP_1_1,
            body = bodyChannel,
            callContext = context,
        )
    }
}

private fun isUnencryptedOpenId4VpDirectPost(
    method: HttpMethod,
    contentType: String?,
    bodyBytes: ByteArray,
): Boolean {
    if (method != HttpMethod.Post || bodyBytes.isEmpty()) {
        return false
    }
    val baseMediaType = contentType?.substringBefore(';')?.trim()?.lowercase() ?: return false
    if (baseMediaType != "application/x-www-form-urlencoded") {
        return false
    }
    val params = bodyBytes.decodeToString().parseUrlEncodedParameters()
    return params["vp_token"] != null && params["response"] == null
}

private suspend fun extractOutgoingBodyBytes(content: OutgoingContent): ByteArray = when (content) {
    is OutgoingContent.NoContent -> ByteArray(0)
    is OutgoingContent.ByteArrayContent -> content.bytes()
    is OutgoingContent.ReadChannelContent -> content.readFrom().toByteArray()
    is OutgoingContent.WriteChannelContent -> {
        val channel = ByteChannel(autoFlush = true)
        coroutineScope {
            launch {
                content.writeTo(channel)
                channel.close()
            }
            channel.toByteArray()
        }
    }
    else -> throw UnsupportedOperationException("Unsupported HTTP request content type: ${content::class.simpleName}")
}

private val walletRelayJson = Json { ignoreUnknownKeys = true }

private suspend fun fetchDirectly(request: WalletRelayFetchRequest): WalletRelayFetchResponse {
    val init = js("({})").unsafeCast<RequestInit>()
    init.method = request.method
    init.asDynamic().redirect = "error"
    val headers = org.w3c.fetch.Headers()
    request.accept?.takeIf { it.isNotBlank() }?.let { headers.append("Accept", it) }
    if (request.method == "POST") {
        request.contentType?.takeIf { it.isNotBlank() }?.let { headers.append("Content-Type", it) }
        val rawBytes = request.bodyBase64?.fromBase64()?.toByteArray() ?: ByteArray(0)
        init.body = rawBytes.toUint8Array()
    }
    init.headers = headers

    val response = window.fetch(request.url, init).await()
    val buf = response.arrayBuffer().await()
    val bytes = Int8Array(buf.unsafeCast<js.buffer.ArrayBuffer>()).toByteArray()
    val contentType = response.headers.get("Content-Type")
    return WalletRelayFetchResponse(
        status = response.status.toInt(),
        contentType = contentType,
        bodyBase64 = if (bytes.isNotEmpty()) ByteString(bytes).toBase64() else null,
    )
}

private suspend fun fetchViaWalletRelay(
    endpointUrl: String,
    request: WalletRelayFetchRequest,
): WalletRelayFetchResponse {
    val init = js("({})").unsafeCast<RequestInit>()
    init.method = "POST"
    init.headers = org.w3c.fetch.Headers().apply {
        append("Content-Type", "application/json")
    }
    init.body = Json.encodeToString(
        buildJsonObject {
            put("method", request.method)
            put("url", request.url)
            request.accept?.let { put("accept", it) }
            request.contentType?.let { put("contentType", it) }
            request.bodyBase64?.let { put("bodyBase64", it) }
        }
    )
    val response = window.fetch(endpointUrl, init).await()
    val text = response.text().await()
    if (!response.ok) {
        val errMsg = try {
            val obj = walletRelayJson.parseToJsonElement(text).jsonObject
            obj["error"]?.jsonPrimitive?.content ?: obj["message"]?.jsonPrimitive?.content
        } catch (_: Exception) {
            null
        }
        throw IllegalStateException(errMsg ?: "Wallet HTTP relay failed (HTTP ${response.status})")
    }
    val obj = walletRelayJson.parseToJsonElement(text).jsonObject
    return WalletRelayFetchResponse(
        status = obj["status"]?.jsonPrimitive?.intOrNull
            ?: throw IllegalStateException("Malformed wallet HTTP relay response: missing status"),
        contentType = obj["contentType"]?.jsonPrimitive?.takeIf { it.isString }?.content,
        bodyBase64 = obj["bodyBase64"]?.jsonPrimitive?.takeIf { it.isString }?.content,
    )
}
