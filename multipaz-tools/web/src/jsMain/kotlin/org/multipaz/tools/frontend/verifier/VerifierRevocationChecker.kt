@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
    io.ktor.utils.io.InternalAPI::class,
)

package org.multipaz.tools.frontend.verifier

import io.ktor.client.engine.HttpClientEngineBase
import io.ktor.client.engine.HttpClientEngineCapability
import io.ktor.client.engine.HttpClientEngineConfig
import io.ktor.client.engine.callContext
import io.ktor.client.plugins.HttpTimeoutCapability
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.util.date.GMTDate
import io.ktor.utils.io.ByteReadChannel
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.await
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.crypto.X509Cert
import org.multipaz.revocation.RevocationAggregationResult
import org.multipaz.revocation.RevocationCheckResult
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.fromBase64
import org.w3c.fetch.RequestInit
import kotlin.time.Instant

internal data class RevocationProxyFetchRequest(
    val url: String,
    val accept: String? = null,
    val ifNoneMatch: String? = null,
    val ifModifiedSince: String? = null,
)

internal data class RevocationProxyFetchResponse(
    val status: Int,
    val contentType: String? = null,
    val etag: String? = null,
    val lastModified: String? = null,
    val bodyBase64: String? = null,
)

internal data class LiveRevocationCheckState(
    val isLoading: Boolean = false,
    val result: RevocationCheckResult? = null,
    val checkedAt: Instant? = null,
    val issuerAggregationUri: String? = null,
    val aggregationPrefetching: Boolean = false,
    val aggregationResult: RevocationAggregationResult? = null,
    val errorMessage: String? = null,
)

/**
 * Ktor [HttpClientEngineBase] that tunnels GET requests from [org.multipaz.revocation.CachingRevocationChecker]
 * through the same-origin `/api/verifier/revocation-fetch` SSRF-safe server proxy so issuers
 * without CORS headers remain checkable in-browser.
 */
internal class RevocationProxyHttpClientEngine(
    private val endpointUrl: String = "/api/verifier/revocation-fetch",
    private val fetcher: suspend (RevocationProxyFetchRequest) -> RevocationProxyFetchResponse = { req ->
        fetchViaWindowFetch(endpointUrl, req)
    },
) : HttpClientEngineBase("revocation-proxy") {
    override val config: HttpClientEngineConfig = HttpClientEngineConfig()
    override val supportedCapabilities: Set<HttpClientEngineCapability<*>> = setOf(HttpTimeoutCapability)

    override suspend fun execute(data: HttpRequestData): HttpResponseData {
        val context = callContext()
        if (data.method != HttpMethod.Get) {
            throw UnsupportedOperationException("Revocation proxy engine only supports GET requests")
        }
        val proxyRequest = RevocationProxyFetchRequest(
            url = data.url.toString(),
            accept = data.headers[HttpHeaders.Accept],
            ifNoneMatch = data.headers[HttpHeaders.IfNoneMatch],
            ifModifiedSince = data.headers[HttpHeaders.IfModifiedSince],
        )
        val proxyResponse = fetcher(proxyRequest)
        val headerMap = linkedMapOf<String, List<String>>()
        proxyResponse.contentType?.takeIf { it.isNotBlank() }?.let {
            headerMap[HttpHeaders.ContentType] = listOf(it)
        }
        proxyResponse.etag?.takeIf { it.isNotBlank() }?.let {
            headerMap[HttpHeaders.ETag] = listOf(it)
        }
        proxyResponse.lastModified?.takeIf { it.isNotBlank() }?.let {
            headerMap[HttpHeaders.LastModified] = listOf(it)
        }
        val headers = if (headerMap.isEmpty()) {
            Headers.Empty
        } else {
            headersOf(*headerMap.entries.map { it.key to it.value }.toTypedArray())
        }
        val bodyBytes = proxyResponse.bodyBase64?.takeIf { it.isNotEmpty() }?.fromBase64() ?: ByteArray(0)
        val bodyChannel = if (bodyBytes.isEmpty()) ByteReadChannel.Empty else ByteReadChannel(bodyBytes)
        return HttpResponseData(
            statusCode = HttpStatusCode.fromValue(proxyResponse.status),
            requestTime = GMTDate(),
            headers = headers,
            version = HttpProtocolVersion.HTTP_1_1,
            body = bodyChannel,
            callContext = context,
        )
    }

    companion object {
        private val proxyJson = Json { ignoreUnknownKeys = true }

        private suspend fun fetchViaWindowFetch(
            endpointUrl: String,
            request: RevocationProxyFetchRequest,
        ): RevocationProxyFetchResponse {
            val init = js("({})").unsafeCast<RequestInit>()
            init.method = "POST"
            init.headers = org.w3c.fetch.Headers().apply {
                append("Content-Type", "application/json")
            }
            init.body = Json.encodeToString(
                buildJsonObject {
                    put("url", request.url)
                    request.accept?.let { put("accept", it) }
                    request.ifNoneMatch?.let { put("ifNoneMatch", it) }
                    request.ifModifiedSince?.let { put("ifModifiedSince", it) }
                }
            )
            val response = window.fetch(endpointUrl, init).await()
            val text = response.text().await()
            if (!response.ok) {
                val errMsg = try {
                    val obj = proxyJson.parseToJsonElement(text).jsonObject
                    obj["error"]?.jsonPrimitive?.content ?: obj["message"]?.jsonPrimitive?.content
                } catch (_: Throwable) {
                    null
                }
                throw IllegalStateException(errMsg ?: "Revocation proxy failed (HTTP ${response.status})")
            }
            val obj = proxyJson.parseToJsonElement(text).jsonObject
            return RevocationProxyFetchResponse(
                status = obj["status"]?.jsonPrimitive?.intOrNull
                    ?: throw IllegalStateException("Malformed revocation proxy response: missing status"),
                contentType = obj["contentType"]?.jsonPrimitive?.takeIf { it.isString }?.content,
                etag = obj["etag"]?.jsonPrimitive?.takeIf { it.isString }?.content,
                lastModified = obj["lastModified"]?.jsonPrimitive?.takeIf { it.isString }?.content,
                bodyBase64 = obj["bodyBase64"]?.jsonPrimitive?.takeIf { it.isString }?.content,
            )
        }
    }
}

/**
 * Returns the trusted root CA [X509Cert] only when [trustResult] explicitly verified trust.
 *
 * Security invariant: never returns an untrusted chain root certificate, because passing an
 * untrusted root into [org.multipaz.revocation.CachingRevocationChecker] would cause it to verify
 * status-list signatures against that untrusted root and report `isTrusted = true`.
 */
internal fun resolveTrustedIssuerRootCert(trustResult: TrustResult?): X509Cert? {
    if (trustResult == null || !trustResult.isTrusted) {
        return null
    }
    return trustResult.trustPoints.firstOrNull()?.certificate
}

/**
 * Extracts `1.0.23220.4.2.1` (`revocationAggregationUri`) strictly from a verified trusted root
 * certificate, returning `null` if absent, malformed, or untrusted.
 */
internal fun extractTrustedIssuerAggregationUri(trustResult: TrustResult?): String? {
    val trustedRoot = resolveTrustedIssuerRootCert(trustResult) ?: return null
    return try {
        trustedRoot.revocationAggregationUri
    } catch (e: CancellationException) {
        throw e
    } catch (_: IllegalArgumentException) {
        null
    }
}
