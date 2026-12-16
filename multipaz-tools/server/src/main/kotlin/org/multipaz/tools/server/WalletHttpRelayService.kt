package org.multipaz.tools.server

import io.ktor.http.HttpStatusCode
import io.netty.handler.codec.http.HttpHeaderNames
import io.netty.handler.codec.http.HttpMethod
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.bytestring.isNotEmpty
import kotlinx.serialization.Serializable
import org.multipaz.util.toBase64
import java.net.InetAddress
import java.util.Base64

/**
 * Request body sent to `POST /api/wallet/http-relay` when the opt-in Web Wallet contacts an
 * external cross-origin verifier over HTTPS without browser CORS headers.
 */
@Serializable
data class WalletHttpRelayRequest(
    val method: String,
    val url: String,
    val accept: String? = null,
    val contentType: String? = null,
    val bodyBase64: String? = null,
)

/**
 * Response body returned by `POST /api/wallet/http-relay`.
 */
@Serializable
data class WalletHttpRelayResponse(
    val status: Int,
    val contentType: String? = null,
    val bodyBase64: String? = null,
)

/**
 * Exception indicating an upstream transport, TLS, timeout, or response-limit failure in [WalletHttpRelayService].
 */
class WalletHttpRelayUpstreamException(
    val statusCode: HttpStatusCode,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * SSRF-hardened stateless HTTP/HTTPS relay used exclusively when the opt-in browser Web Wallet
 * communicates with cross-origin external verifiers that do not send browser CORS headers.
 *
 * Security invariants enforced on every call:
 * - Only `GET` and `POST` are permitted (`GET` forbids `contentType` and `bodyBase64`).
 * - Only `https` targets on standard port 443 are permitted (unless [allowLoopbackHttpForTesting]
 *   is enabled in JVM tests, in which case non-loopback private/reserved IPs remain blocked).
 * - Hostnames are resolved once via [dnsResolver], every resolved address is verified to be
 *   globally routable, and Netty connects directly to the pinned [InetAddress] with TLS SNI
 *   and HTTPS hostname verification.
 * - Redirects are NEVER followed (`followRedirects = false`): `3xx` statuses return immediately
 *   without issuing a follow-up request or forwarding `Location`/`Set-Cookie` headers.
 * - `Accept` and `Content-Type` headers are strictly allowlisted and stripped of control chars.
 * - `Cookie` and `Authorization` headers are never forwarded, `Accept-Encoding: identity` is
 *   forced, and request/response body sizes are strictly bounded.
 */
class WalletHttpRelayService(
    private val rateLimitPerMinute: Int = DEFAULT_RATE_LIMIT_PER_MINUTE,
    private val maxPostBodyBytes: Int = MAX_POST_BODY_BYTES,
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

    /**
     * Validates [request] against SSRF, method, media-type, and payload bounds, then executes
     * a single non-redirecting HTTPS call to the target verifier.
     *
     * @throws RateLimitExceededException if [clientIp] exceeds [rateLimitPerMinute].
     * @throws IllegalArgumentException if [request] violates method, URL, media-type, or size bounds.
     * @throws WalletHttpRelayUpstreamException if connecting to, reading from, or verifying TLS with
     *   the upstream verifier fails or exceeds [maxResponseBytes].
     */
    suspend fun relay(request: WalletHttpRelayRequest, clientIp: String): WalletHttpRelayResponse {
        rateLimiter.checkAndRecord(
            clientIp = clientIp,
            errorMessage = "Wallet HTTP relay rate limit exceeded (max $rateLimitPerMinute requests per minute)",
        )

        val normalizedMethod = request.method.trim().uppercase()
        val nettyMethod = when (normalizedMethod) {
            "GET" -> HttpMethod.GET
            "POST" -> HttpMethod.POST
            else -> throw IllegalArgumentException(
                "Unsupported relay HTTP method '${request.method}' (GET or POST required)"
            )
        }

        val acceptHeader = SsrfSafeHttpFetcher.sanitizeAcceptHeader(
            raw = request.accept,
            allowedMediaTypes = ALLOWED_ACCEPT_MEDIA_TYPES,
            defaultValue = DEFAULT_ACCEPT_HEADER,
        )

        val postContentType: String?
        val decodedBody: ByteArray?
        if (nettyMethod == HttpMethod.GET) {
            if (request.contentType != null || request.bodyBase64 != null) {
                throw IllegalArgumentException("GET relay requests must not include contentType or bodyBase64")
            }
            postContentType = null
            decodedBody = null
        } else {
            postContentType = sanitizePostContentType(request.contentType)
            decodedBody = decodeBoundedPostBody(request.bodyBase64)
        }

        return withTimeoutOrNull(timeoutMillis) {
            val target = SsrfSafeHttpFetcher.validateAndPinTarget(
                rawUrl = request.url,
                allowLoopbackHttpForTesting = allowLoopbackHttpForTesting,
                dnsResolver = dnsResolver,
                resourceLabel = "wallet relay",
                upstreamErrorFactory = ::WalletHttpRelayUpstreamException,
            )
            val headers = LinkedHashMap<CharSequence, String>().apply {
                put(HttpHeaderNames.ACCEPT, acceptHeader)
                if (postContentType != null) {
                    put(HttpHeaderNames.CONTENT_TYPE, postContentType)
                }
            }
            val rawResponse = SsrfSafeHttpFetcher.executePinnedHttpRequest(
                target = target,
                method = nettyMethod,
                headers = headers,
                requestBody = decodedBody,
                maxResponseBytes = maxResponseBytes,
                timeoutMillis = timeoutMillis,
                userAgent = "Multipaz-Web-Wallet/1.0",
                resourceLabel = "wallet relay",
                upstreamErrorFactory = ::WalletHttpRelayUpstreamException,
            )
            if (rawResponse.body.size > maxResponseBytes) {
                throw WalletHttpRelayUpstreamException(
                    HttpStatusCode.BadGateway,
                    "Upstream wallet relay response exceeds maximum allowed size ($maxResponseBytes bytes)",
                )
            }
            val sanitizedResponseContentType = rawResponse.contentType
                ?.trim()
                ?.takeIf {
                    it.isNotEmpty() &&
                        it.length <= SsrfSafeHttpFetcher.MAX_HEADER_LENGTH &&
                        it.all(SsrfSafeHttpFetcher::isSingleLineAscii)
                }
            val responseBodyBase64 = if (rawResponse.status !in 300..399 && rawResponse.body.isNotEmpty()) {
                rawResponse.body.toByteArray().toBase64()
            } else {
                null
            }
            WalletHttpRelayResponse(
                status = rawResponse.status,
                contentType = sanitizedResponseContentType,
                bodyBase64 = responseBodyBase64,
            )
        } ?: throw WalletHttpRelayUpstreamException(
            HttpStatusCode.GatewayTimeout,
            "Timed out relaying request to verifier",
        )
    }

    private fun sanitizePostContentType(raw: String?): String {
        if (raw == null ||
            raw.length > SsrfSafeHttpFetcher.MAX_HEADER_LENGTH ||
            raw.any { !SsrfSafeHttpFetcher.isSingleLineAscii(it) }
        ) {
            throw IllegalArgumentException("POST relay request requires a valid Content-Type header")
        }
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            throw IllegalArgumentException("POST relay request requires a non-empty Content-Type header")
        }
        val parts = trimmed.split(";")
        val mediaType = parts[0].trim().lowercase()
        if (mediaType !in ALLOWED_POST_CONTENT_TYPES) {
            throw IllegalArgumentException("Unsupported relay Content-Type '$mediaType'")
        }
        if (parts.size == 1) {
            return mediaType
        }
        if (parts.size > 2) {
            throw IllegalArgumentException("Unsupported Content-Type parameters")
        }
        val param = parts[1].trim()
        val match = CHARSET_PARAM_REGEX.matchEntire(param)
            ?: throw IllegalArgumentException("Unsupported Content-Type parameter '$param'")
        return "$mediaType; charset=${match.groupValues[1]}"
    }

    private fun decodeBoundedPostBody(rawBase64: String?): ByteArray {
        val raw = rawBase64
            ?: throw IllegalArgumentException("POST relay request requires bodyBase64")
        val trimmed = raw.trim()
        if (trimmed.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }) {
            throw IllegalArgumentException("bodyBase64 contains forbidden whitespace or control characters")
        }
        val maxBase64Chars = ((maxPostBodyBytes + 2) / 3) * 4 + 4
        if (trimmed.length > maxBase64Chars) {
            throw IllegalArgumentException(
                "POST bodyBase64 exceeds maximum allowed decoded size ($maxPostBodyBytes bytes)"
            )
        }
        val decoded = try {
            Base64.getDecoder().decode(trimmed)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Malformed bodyBase64 payload", e)
        }
        if (decoded.size > maxPostBodyBytes) {
            throw IllegalArgumentException(
                "Decoded POST body exceeds maximum allowed size ($maxPostBodyBytes bytes)"
            )
        }
        return decoded
    }

    companion object {
        const val MAX_REQUEST_JSON_BYTES = 1_536 * 1024
        const val MAX_POST_BODY_BYTES = 1 * 1024 * 1024
        const val MAX_RESPONSE_BYTES = 2 * 1024 * 1024
        private const val DEFAULT_RATE_LIMIT_PER_MINUTE = 60
        private const val DEFAULT_TIMEOUT_MILLIS = 15_000L

        private val ALLOWED_ACCEPT_MEDIA_TYPES = setOf(
            "application/oauth-authz-req+jwt",
            "application/cbor",
            "application/json",
            "application/jwt",
        )
        private val ALLOWED_POST_CONTENT_TYPES = setOf(
            "application/cbor",
            "application/x-www-form-urlencoded",
        )
        private const val DEFAULT_ACCEPT_HEADER =
            "application/oauth-authz-req+jwt, application/cbor;q=0.9, application/json;q=0.8, application/jwt;q=0.7"
        private val CHARSET_PARAM_REGEX = Regex("""^[cC][hH][aA][rR][sS][eE][tT]=([a-zA-Z0-9._-]{1,32})$""")
    }
}
