package org.multipaz.tools.server

import io.ktor.http.HttpStatusCode
import io.netty.handler.codec.http.HttpHeaderNames
import io.netty.handler.codec.http.HttpMethod
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.Serializable
import org.multipaz.util.toBase64
import java.net.InetAddress

@Serializable
data class RevocationFetchRequest(
    val url: String,
    val accept: String? = null,
    val ifNoneMatch: String? = null,
    val ifModifiedSince: String? = null,
)

@Serializable
data class RevocationFetchResponse(
    val status: Int,
    val contentType: String? = null,
    val etag: String? = null,
    val lastModified: String? = null,
    val bodyBase64: String? = null,
)

class RevocationUpstreamException(
    val statusCode: HttpStatusCode,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * SSRF-hardened server-side HTTP/HTTPS fetcher used by the browser verifier tools to fetch
 * external token status lists, identifier lists, and revocation aggregation manifests when
 * upstream issuers do not send browser CORS headers.
 *
 * Security controls enforced on the initial target and every redirect hop:
 * - Only `https` targets on standard port 443 are permitted (unless [allowLoopbackHttpForTesting]
 *   is enabled for local test servers, in which case non-loopback private/reserved IPs are
 *   still blocked).
 * - URLs with userinfo (`@`), fragments, whitespace, control characters, or length above 2048
 *   are rejected.
 * - Hostnames are resolved once via [dnsResolver], every resolved address is verified to be
 *   globally routable, and Netty connects directly to the validated [InetAddress] while preserving
 *   TLS SNI and HTTPS hostname verification for the original hostname (prevents DNS rebinding).
 * - `Accept` is strictly allowlisted to revocation list / manifest media types, header values
 *   reject control characters, and `Accept-Encoding: identity` is forced.
 */
class RevocationProxyService(
    private val rateLimitPerMinute: Int = DEFAULT_RATE_LIMIT_PER_MINUTE,
    private val maxResponseBytes: Int = MAX_RESPONSE_BYTES,
    private val timeoutMillis: Long = DEFAULT_TIMEOUT_MILLIS,
    internal val allowLoopbackHttpForTesting: Boolean = false,
    private val dnsResolver: (String) -> Array<InetAddress> = InetAddress::getAllByName,
    nowMillis: () -> Long = System::currentTimeMillis,
) {
    private val rateLimiter = IpSlidingWindowRateLimiter(
        limitPerMinute = rateLimitPerMinute,
        nowMillis = nowMillis,
    )

    suspend fun fetch(request: RevocationFetchRequest, clientIp: String): RevocationFetchResponse {
        rateLimiter.checkAndRecord(
            clientIp = clientIp,
            errorMessage = "Revocation fetch rate limit exceeded (max $rateLimitPerMinute requests per minute)",
        )
        val acceptHeader = SsrfSafeHttpFetcher.sanitizeAcceptHeader(
            raw = request.accept,
            allowedMediaTypes = ALLOWED_ACCEPT_MEDIA_TYPES,
            defaultValue = DEFAULT_ACCEPT_HEADER,
        )
        val ifNoneMatchHeader = sanitizeConditionalHeader(request.ifNoneMatch, "ifNoneMatch")
        val ifModifiedSinceHeader = sanitizeConditionalHeader(request.ifModifiedSince, "ifModifiedSince")

        return withTimeoutOrNull(timeoutMillis) {
            var currentUrl = request.url
            var hop = 0
            while (true) {
                val target = SsrfSafeHttpFetcher.validateAndPinTarget(
                    rawUrl = currentUrl,
                    allowLoopbackHttpForTesting = allowLoopbackHttpForTesting,
                    dnsResolver = dnsResolver,
                    resourceLabel = "revocation",
                    upstreamErrorFactory = ::RevocationUpstreamException,
                )
                val headers = LinkedHashMap<CharSequence, String>().apply {
                    put(HttpHeaderNames.ACCEPT, acceptHeader)
                    if (ifNoneMatchHeader != null) {
                        put(HttpHeaderNames.IF_NONE_MATCH, ifNoneMatchHeader)
                    }
                    if (ifModifiedSinceHeader != null) {
                        put(HttpHeaderNames.IF_MODIFIED_SINCE, ifModifiedSinceHeader)
                    }
                }
                val rawResponse = SsrfSafeHttpFetcher.executePinnedHttpRequest(
                    target = target,
                    method = HttpMethod.GET,
                    headers = headers,
                    requestBody = null,
                    maxResponseBytes = maxResponseBytes,
                    timeoutMillis = timeoutMillis,
                    userAgent = "Multipaz-Verifier/1.0",
                    resourceLabel = "revocation",
                    upstreamErrorFactory = ::RevocationUpstreamException,
                )
                if (rawResponse.status in REDIRECT_STATUS_CODES) {
                    hop++
                    if (hop > MAX_REDIRECT_HOPS) {
                        throw IllegalArgumentException(
                            "Too many redirects while fetching revocation resource (max $MAX_REDIRECT_HOPS)"
                        )
                    }
                    val location = rawResponse.location
                        ?.takeIf { it.isNotEmpty() }
                        ?: throw RevocationUpstreamException(
                            HttpStatusCode.BadGateway,
                            "Upstream redirect response (${rawResponse.status}) missing Location header",
                        )
                    currentUrl = SsrfSafeHttpFetcher.resolveRedirectUrl(target.uri, location)
                    continue
                }
                val bodyBase64 = if (rawResponse.status == HttpStatusCode.OK.value) {
                    if (rawResponse.body.size > maxResponseBytes) {
                        throw RevocationUpstreamException(
                            HttpStatusCode.BadGateway,
                            "Upstream revocation response exceeds maximum allowed size ($maxResponseBytes bytes)",
                        )
                    }
                    rawResponse.body.toByteArray().toBase64()
                } else {
                    null
                }
                return@withTimeoutOrNull RevocationFetchResponse(
                    status = rawResponse.status,
                    contentType = rawResponse.contentType,
                    etag = rawResponse.etag,
                    lastModified = rawResponse.lastModified,
                    bodyBase64 = bodyBase64,
                )
            }
            @Suppress("UNREACHABLE_CODE")
            error("Unreachable")
        } ?: throw RevocationUpstreamException(
            HttpStatusCode.GatewayTimeout,
            "Timed out fetching revocation resource",
        )
    }

    private fun sanitizeConditionalHeader(raw: String?, fieldName: String): String? {
        if (raw == null) {
            return null
        }
        if (raw.length > SsrfSafeHttpFetcher.MAX_HEADER_LENGTH ||
            raw.any { !SsrfSafeHttpFetcher.isSingleLineAscii(it) }
        ) {
            throw IllegalArgumentException("Invalid $fieldName header")
        }
        return raw.trim().takeIf { it.isNotEmpty() }
    }

    companion object {
        const val MAX_REQUEST_BODY_BYTES = 8 * 1024
        const val MAX_RESPONSE_BYTES = 4 * 1024 * 1024
        private const val MAX_REDIRECT_HOPS = 3
        private const val DEFAULT_RATE_LIMIT_PER_MINUTE = 60
        private const val DEFAULT_TIMEOUT_MILLIS = 10_000L

        private val REDIRECT_STATUS_CODES = setOf(301, 302, 303, 307, 308)
        private val ALLOWED_ACCEPT_MEDIA_TYPES = setOf(
            "application/statuslist+cwt",
            "application/identifierlist+cwt",
            "application/statuslist+jwt",
            "application/json",
        )
        private const val DEFAULT_ACCEPT_HEADER =
            "application/statuslist+cwt, application/identifierlist+cwt;q=0.9, " +
                "application/statuslist+jwt;q=0.8, application/json;q=0.7"

        internal fun validateIpForTesting(
            addr: InetAddress,
            allowLoopback: Boolean = false,
        ) {
            SsrfSafeHttpFetcher.validateRoutableAddress(addr, allowLoopback)
        }
    }
}
