@file:Suppress("DEPRECATION")

package org.multipaz.tools.server

import io.ktor.http.HttpStatusCode
import io.netty.bootstrap.Bootstrap
import io.netty.buffer.Unpooled
import io.netty.channel.Channel
import io.netty.channel.ChannelFutureListener
import io.netty.channel.ChannelHandlerContext
import io.netty.channel.ChannelInitializer
import io.netty.channel.ChannelOption
import io.netty.channel.EventLoopGroup
import io.netty.channel.SimpleChannelInboundHandler
import io.netty.channel.nio.NioEventLoopGroup
import io.netty.channel.socket.SocketChannel
import io.netty.channel.socket.nio.NioSocketChannel
import io.netty.handler.codec.http.DefaultFullHttpRequest
import io.netty.handler.codec.http.FullHttpResponse
import io.netty.handler.codec.http.HttpClientCodec
import io.netty.handler.codec.http.HttpHeaderNames
import io.netty.handler.codec.http.HttpMethod
import io.netty.handler.codec.http.HttpObjectAggregator
import io.netty.handler.codec.http.HttpVersion
import io.netty.handler.ssl.SslContext
import io.netty.handler.ssl.SslContextBuilder
import io.netty.handler.timeout.ReadTimeoutHandler
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.Serializable
import org.multipaz.util.toBase64
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.net.URISyntaxException
import java.util.concurrent.ThreadFactory
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLHandshakeException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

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
    private val nowMillis: () -> Long = System::currentTimeMillis,
) {
    private val lock = Any()
    private val rateWindows = HashMap<String, RateWindow>()

    suspend fun fetch(request: RevocationFetchRequest, clientIp: String): RevocationFetchResponse {
        checkRateLimit(clientIp)
        val acceptHeader = sanitizeAcceptHeader(request.accept)
        val ifNoneMatchHeader = sanitizeConditionalHeader(request.ifNoneMatch, "ifNoneMatch")
        val ifModifiedSinceHeader = sanitizeConditionalHeader(request.ifModifiedSince, "ifModifiedSince")

        return withTimeoutOrNull(timeoutMillis) {
            var currentUrl = request.url
            var hop = 0
            while (true) {
                val target = validateAndPinTarget(currentUrl)
                val rawResponse = executeSingleRequest(
                    target = target,
                    accept = acceptHeader,
                    ifNoneMatch = ifNoneMatchHeader,
                    ifModifiedSince = ifModifiedSinceHeader,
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
                    currentUrl = resolveRedirectUrl(target.uri, location)
                    continue
                }
                val bodyBase64 = if (rawResponse.status == HttpStatusCode.OK.value) {
                    if (rawResponse.body.size > maxResponseBytes) {
                        throw RevocationUpstreamException(
                            HttpStatusCode.BadGateway,
                            "Upstream revocation response exceeds maximum allowed size ($maxResponseBytes bytes)",
                        )
                    }
                    rawResponse.body.toBase64()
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

    private fun checkRateLimit(clientIp: String) {
        val key = clientIp.trim().ifEmpty { "unknown" }
        val now = nowMillis()
        synchronized(lock) {
            if (rateWindows.size >= MAX_TRACKED_CLIENTS) {
                val iter = rateWindows.entries.iterator()
                while (iter.hasNext()) {
                    val entry = iter.next()
                    if (now - entry.value.windowStartMs >= RATE_WINDOW_MS) {
                        iter.remove()
                    }
                }
                while (rateWindows.size >= MAX_TRACKED_CLIENTS) {
                    val oldest = rateWindows.entries.minByOrNull { it.value.windowStartMs }?.key ?: break
                    rateWindows.remove(oldest)
                }
            }
            val current = rateWindows[key]
            if (current == null || now - current.windowStartMs >= RATE_WINDOW_MS) {
                rateWindows[key] = RateWindow(windowStartMs = now, count = 1)
                return
            }
            if (current.count >= rateLimitPerMinute) {
                throw RateLimitExceededException(
                    "Revocation fetch rate limit exceeded (max $rateLimitPerMinute requests per minute)"
                )
            }
            current.count++
        }
    }

    internal suspend fun validateAndPinTarget(rawUrl: String): PinnedTarget {
        if (rawUrl.isEmpty() || rawUrl.length > MAX_URL_LENGTH || rawUrl != rawUrl.trim()) {
            throw IllegalArgumentException("Invalid revocation URL")
        }
        if (rawUrl.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F || it == '\\' }) {
            throw IllegalArgumentException("Revocation URL contains forbidden characters")
        }
        val uri = try {
            URI(rawUrl)
        } catch (e: URISyntaxException) {
            throw IllegalArgumentException("Malformed revocation URL", e)
        }
        val scheme = uri.scheme?.lowercase()
            ?: throw IllegalArgumentException("Revocation URL must specify https scheme")
        val schemeAllowed = when (scheme) {
            "https" -> true
            "http" -> allowLoopbackHttpForTesting
            else -> false
        }
        if (!schemeAllowed) {
            throw IllegalArgumentException("Unsupported revocation URL scheme '$scheme' (https required)")
        }
        if (uri.rawUserInfo != null || uri.rawAuthority?.contains('@') == true) {
            throw IllegalArgumentException("Revocation URL must not contain userinfo")
        }
        if (uri.rawFragment != null || '#' in rawUrl) {
            throw IllegalArgumentException("Revocation URL must not contain a fragment")
        }
        val rawHost = uri.host
            ?.removePrefix("[")
            ?.removeSuffix("]")
            ?.takeIf { it.isNotBlank() && !it.startsWith(".") }
            ?: throw IllegalArgumentException("Revocation URL must contain a valid host")

        val explicitPort = uri.port
        val defaultPort = if (scheme == "http") 80 else 443
        val port = if (explicitPort == -1) defaultPort else explicitPort
        if (!allowLoopbackHttpForTesting && port != 443) {
            throw IllegalArgumentException("Revocation URL port $port is not permitted (must be 443)")
        }
        if (port !in 1..65535) {
            throw IllegalArgumentException("Revocation URL port out of range")
        }

        val resolved = try {
            withContext(Dispatchers.IO) {
                dnsResolver(rawHost)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw RevocationUpstreamException(
                HttpStatusCode.BadGateway,
                "Failed to resolve revocation host '$rawHost'",
                e,
            )
        }
        if (resolved.isEmpty()) {
            throw RevocationUpstreamException(
                HttpStatusCode.BadGateway,
                "DNS lookup returned no addresses for '$rawHost'",
            )
        }
        for (addr in resolved) {
            validateRoutableAddress(addr)
        }
        val pinned = resolved.first()
        val isHttps = scheme == "https"
        val hostHeader = buildHostHeader(rawHost, port, defaultPort)
        val path = uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
        val requestTarget = if (uri.rawQuery != null) "$path?${uri.rawQuery}" else path
        return PinnedTarget(
            uri = uri,
            isHttps = isHttps,
            host = rawHost,
            port = port,
            hostHeader = hostHeader,
            requestTarget = requestTarget,
            pinnedAddress = pinned,
        )
    }

    private fun validateRoutableAddress(addr: InetAddress) {
        val allowLoopback = allowLoopbackHttpForTesting
        if (addr.isAnyLocalAddress ||
            addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress ||
            addr.isMulticastAddress ||
            (!allowLoopback && addr.isLoopbackAddress)
        ) {
            throw IllegalArgumentException("Access to non-public IP address is blocked")
        }
        val bytes = addr.address
        when (bytes.size) {
            4 -> validateIpv4Bytes(bytes, allowLoopback)
            16 -> validateIpv6Bytes(bytes, allowLoopback)
            else -> throw IllegalArgumentException("Unsupported IP address format")
        }
    }

    private fun validateIpv4Bytes(bytes: ByteArray, allowLoopback: Boolean) {
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        val b2 = bytes[2].toInt() and 0xFF
        val blocked = when {
            b0 == 0 -> true // 0.0.0.0/8
            b0 == 10 -> true // 10.0.0.0/8
            b0 == 100 && b1 in 64..127 -> true // 100.64.0.0/10 CGNAT
            b0 == 127 -> !allowLoopback // 127.0.0.0/8 loopback
            b0 == 169 && b1 == 254 -> true // 169.254.0.0/16 link-local / metadata
            b0 == 172 && b1 in 16..31 -> true // 172.16.0.0/12
            b0 == 192 && b1 == 0 && b2 == 0 -> true // 192.0.0.0/24
            b0 == 192 && b1 == 0 && b2 == 2 -> true // 192.0.2.0/24 TEST-NET-1
            b0 == 192 && b1 == 88 && b2 == 99 -> true // 192.88.99.0/24 6to4 anycast
            b0 == 192 && b1 == 168 -> true // 192.168.0.0/16
            b0 == 198 && b1 in 18..19 -> true // 198.18.0.0/15 benchmarking
            b0 == 198 && b1 == 51 && b2 == 100 -> true // 198.51.100.0/24 TEST-NET-2
            b0 == 203 && b1 == 0 && b2 == 113 -> true // 203.0.113.0/24 TEST-NET-3
            b0 >= 224 -> true // multicast / reserved / broadcast
            else -> false
        }
        if (blocked) {
            throw IllegalArgumentException("Access to reserved or private IPv4 address is blocked")
        }
    }

    private fun validateIpv6Bytes(bytes: ByteArray, allowLoopback: Boolean) {
        fun zeroRange(from: Int, until: Int): Boolean = (from until until).all { bytes[it] == 0.toByte() }
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        val b2 = bytes[2].toInt() and 0xFF
        val b3 = bytes[3].toInt() and 0xFF

        // Unspecified ::
        if (zeroRange(0, 16)) {
            throw IllegalArgumentException("Access to unspecified IPv6 address is blocked")
        }
        // Loopback ::1
        if (zeroRange(0, 15) && bytes[15] == 1.toByte()) {
            if (!allowLoopback) {
                throw IllegalArgumentException("Access to IPv6 loopback address is blocked")
            }
            return
        }
        // IPv4-mapped ::ffff:0:0/96
        if (zeroRange(0, 10) && bytes[10] == 0xFF.toByte() && bytes[11] == 0xFF.toByte()) {
            validateIpv4Bytes(bytes.copyOfRange(12, 16), allowLoopback)
            return
        }
        // RFC 2765 IPv4-translated ::ffff:0:0:0/96
        if (zeroRange(0, 8) && bytes[8] == 0xFF.toByte() && bytes[9] == 0xFF.toByte() &&
            bytes[10] == 0.toByte() && bytes[11] == 0.toByte()
        ) {
            throw IllegalArgumentException("Access to IPv4-translated IPv6 address is blocked")
        }
        // IPv4-compatible ::/96
        if (zeroRange(0, 12)) {
            validateIpv4Bytes(bytes.copyOfRange(12, 16), allowLoopback)
            return
        }
        // ULA fc00::/7, link-local fe80::/10, site-local fec0::/10, multicast ff00::/8
        if ((b0 and 0xFE) == 0xFC ||
            (b0 == 0xFE && (b1 and 0xC0) == 0x80) ||
            (b0 == 0xFE && (b1 and 0xC0) == 0xC0) ||
            b0 == 0xFF
        ) {
            throw IllegalArgumentException("Access to non-global IPv6 address is blocked")
        }
        // NAT64 64:ff9b::/96 and local NAT64 64:ff9b:1::/48
        if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B) {
            throw IllegalArgumentException("Access to NAT64 IPv6 address is blocked")
        }
        // Documentation 2001:db8::/32, Teredo 2001:0000::/32, Benchmarking 2001:2::/48, 6to4 2002::/16, Discard 0100::/64
        if ((b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8) ||
            (b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x00) ||
            (b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x02) ||
            (b0 == 0x20 && b1 == 0x02) ||
            (b0 == 0x01 && b1 == 0x00 && zeroRange(2, 8))
        ) {
            throw IllegalArgumentException("Access to special-use IPv6 address is blocked")
        }
    }

    private fun resolveRedirectUrl(baseUri: URI, location: String): String {
        if (location.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F || it == '\\' }) {
            throw IllegalArgumentException("Redirect Location contains forbidden characters")
        }
        return try {
            baseUri.resolve(location).toASCIIString()
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Invalid redirect Location URI", e)
        }
    }

    private fun sanitizeAcceptHeader(raw: String?): String {
        if (raw == null) {
            return DEFAULT_ACCEPT_HEADER
        }
        if (raw.length > MAX_HEADER_LENGTH || raw.any { !isSingleLineAscii(it) }) {
            throw IllegalArgumentException("Invalid Accept header")
        }
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return DEFAULT_ACCEPT_HEADER
        }
        val parts = trimmed.split(",")
        val normalized = ArrayList<String>(parts.size)
        for (rawPart in parts) {
            val part = rawPart.trim()
            if (part.isEmpty()) {
                throw IllegalArgumentException("Empty entry in Accept header")
            }
            val segments = part.split(";")
            val mediaType = segments[0].trim().lowercase()
            if (mediaType !in ALLOWED_ACCEPT_MEDIA_TYPES) {
                throw IllegalArgumentException("Unsupported Accept media type '$mediaType'")
            }
            if (segments.size > 2) {
                throw IllegalArgumentException("Unsupported Accept header parameters")
            }
            if (segments.size == 2) {
                val qParam = segments[1].trim().lowercase()
                if (!Q_FACTOR_REGEX.matches(qParam)) {
                    throw IllegalArgumentException("Invalid Accept q-factor '$qParam'")
                }
                normalized += "$mediaType;$qParam"
            } else {
                normalized += mediaType
            }
        }
        return normalized.joinToString(", ")
    }

    private fun sanitizeConditionalHeader(raw: String?, fieldName: String): String? {
        if (raw == null) {
            return null
        }
        if (raw.length > MAX_HEADER_LENGTH || raw.any { !isSingleLineAscii(it) }) {
            throw IllegalArgumentException("Invalid $fieldName header")
        }
        return raw.trim().takeIf { it.isNotEmpty() }
    }

    private suspend fun executeSingleRequest(
        target: PinnedTarget,
        accept: String,
        ifNoneMatch: String?,
        ifModifiedSince: String?,
    ): NettyRawResponse = suspendCancellableCoroutine { cont ->
        val timeoutSeconds = ((timeoutMillis + 999L) / 1000L).coerceAtLeast(1L)
        val bootstrap = Bootstrap()
            .group(sharedEventLoopGroup)
            .channel(NioSocketChannel::class.java)
            .option(ChannelOption.CONNECT_TIMEOUT_MILLIS, timeoutMillis.coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
            .handler(object : ChannelInitializer<SocketChannel>() {
                override fun initChannel(ch: SocketChannel) {
                    val pipeline = ch.pipeline()
                    if (target.isHttps) {
                        val sslHandler = sharedSslContext.newHandler(ch.alloc(), target.host, target.port)
                        val sslParams = sslHandler.engine().sslParameters
                        sslParams.endpointIdentificationAlgorithm = "HTTPS"
                        if (!isIpLiteral(target.host)) {
                            sslParams.serverNames = listOf(SNIHostName(target.host))
                        }
                        sslHandler.engine().sslParameters = sslParams
                        pipeline.addLast("ssl", sslHandler)
                    }
                    pipeline.addLast("readTimeout", ReadTimeoutHandler(timeoutSeconds, TimeUnit.SECONDS))
                    pipeline.addLast("httpCodec", HttpClientCodec())
                    pipeline.addLast("aggregator", HttpObjectAggregator(maxResponseBytes + AGGREGATOR_HEADROOM_BYTES))
                    pipeline.addLast("handler", object : SimpleChannelInboundHandler<FullHttpResponse>() {
                        override fun channelRead0(ctx: ChannelHandlerContext, msg: FullHttpResponse) {
                            val bytes = ByteArray(msg.content().readableBytes())
                            msg.content().readBytes(bytes)
                            val resp = NettyRawResponse(
                                status = msg.status().code(),
                                contentType = msg.headers().get(HttpHeaderNames.CONTENT_TYPE),
                                etag = msg.headers().get(HttpHeaderNames.ETAG),
                                lastModified = msg.headers().get(HttpHeaderNames.LAST_MODIFIED),
                                location = msg.headers().get(HttpHeaderNames.LOCATION),
                                body = bytes,
                            )
                            ctx.close()
                            if (cont.isActive) {
                                cont.resume(resp)
                            }
                        }

                        override fun channelInactive(ctx: ChannelHandlerContext) {
                            if (cont.isActive) {
                                cont.resumeWithException(
                                    RevocationUpstreamException(
                                        HttpStatusCode.BadGateway,
                                        "Upstream revocation server closed connection before responding",
                                    )
                                )
                            }
                        }

                        override fun exceptionCaught(ctx: ChannelHandlerContext, cause: Throwable) {
                            ctx.close()
                            if (cont.isActive) {
                                val mapped = when {
                                    cause is SSLHandshakeException || cause.cause is SSLHandshakeException ->
                                        RevocationUpstreamException(
                                            HttpStatusCode.BadGateway,
                                            "TLS verification failed connecting to revocation server",
                                            cause,
                                        )
                                    cause is io.netty.handler.timeout.ReadTimeoutException ->
                                        RevocationUpstreamException(
                                            HttpStatusCode.GatewayTimeout,
                                            "Timed out reading from revocation server",
                                            cause,
                                        )
                                    cause is io.netty.handler.codec.TooLongFrameException ->
                                        RevocationUpstreamException(
                                            HttpStatusCode.BadGateway,
                                            "Upstream revocation response exceeds maximum allowed size",
                                            cause,
                                        )
                                    else ->
                                        RevocationUpstreamException(
                                            HttpStatusCode.BadGateway,
                                            "Failed fetching revocation resource: ${cause.message ?: cause::class.simpleName}",
                                            cause,
                                        )
                                }
                                cont.resumeWithException(mapped)
                            }
                        }
                    })
                }
            })

        val connectFuture = bootstrap.connect(InetSocketAddress(target.pinnedAddress, target.port))
        var activeChannel: Channel? = connectFuture.channel()
        cont.invokeOnCancellation {
            activeChannel?.close()
        }
        connectFuture.addListener(ChannelFutureListener { future ->
            if (!future.isSuccess) {
                val err = future.cause()
                if (cont.isActive) {
                    cont.resumeWithException(
                        RevocationUpstreamException(
                            HttpStatusCode.BadGateway,
                            "Failed connecting to revocation server: ${err?.message ?: "connect failed"}",
                            err,
                        )
                    )
                }
                return@ChannelFutureListener
            }
            val ch = future.channel()
            activeChannel = ch
            val httpReq = DefaultFullHttpRequest(
                HttpVersion.HTTP_1_1,
                HttpMethod.GET,
                target.requestTarget,
                Unpooled.EMPTY_BUFFER,
            )
            httpReq.headers()
                .set(HttpHeaderNames.HOST, target.hostHeader)
                .set(HttpHeaderNames.ACCEPT, accept)
                .set(HttpHeaderNames.ACCEPT_ENCODING, "identity")
                .set(HttpHeaderNames.USER_AGENT, "Multipaz-Verifier/1.0")
                .set(HttpHeaderNames.CONNECTION, "close")
            if (ifNoneMatch != null) {
                httpReq.headers().set(HttpHeaderNames.IF_NONE_MATCH, ifNoneMatch)
            }
            if (ifModifiedSince != null) {
                httpReq.headers().set(HttpHeaderNames.IF_MODIFIED_SINCE, ifModifiedSince)
            }
            ch.writeAndFlush(httpReq).addListener(ChannelFutureListener { writeFuture ->
                if (!writeFuture.isSuccess && cont.isActive) {
                    ch.close()
                    cont.resumeWithException(
                        RevocationUpstreamException(
                            HttpStatusCode.BadGateway,
                            "Failed sending request to revocation server",
                            writeFuture.cause(),
                        )
                    )
                }
            })
        })
    }

    private fun buildHostHeader(host: String, port: Int, defaultPort: Int): String {
        val formattedHost = if (':' in host) "[$host]" else host
        return if (port == defaultPort) formattedHost else "$formattedHost:$port"
    }

    private fun isSingleLineAscii(ch: Char): Boolean = ch.code in 0x20..0x7E

    private fun isIpLiteral(host: String): Boolean =
        IPV4_LITERAL_REGEX.matches(host) || ':' in host

    private data class RateWindow(
        var windowStartMs: Long,
        var count: Int,
    )

    internal data class PinnedTarget(
        val uri: URI,
        val isHttps: Boolean,
        val host: String,
        val port: Int,
        val hostHeader: String,
        val requestTarget: String,
        val pinnedAddress: InetAddress,
    )

    private data class NettyRawResponse(
        val status: Int,
        val contentType: String?,
        val etag: String?,
        val lastModified: String?,
        val location: String?,
        val body: ByteArray,
    )

    companion object {
        const val MAX_REQUEST_BODY_BYTES = 8 * 1024
        const val MAX_RESPONSE_BYTES = 4 * 1024 * 1024
        private const val AGGREGATOR_HEADROOM_BYTES = 64 * 1024
        private const val MAX_URL_LENGTH = 2048
        private const val MAX_HEADER_LENGTH = 256
        private const val MAX_REDIRECT_HOPS = 3
        private const val DEFAULT_RATE_LIMIT_PER_MINUTE = 60
        private const val DEFAULT_TIMEOUT_MILLIS = 10_000L
        private const val RATE_WINDOW_MS = 60_000L
        private const val MAX_TRACKED_CLIENTS = 10_000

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
        private val Q_FACTOR_REGEX = Regex("""^q=(?:1(?:\.0{1,3})?|0(?:\.[0-9]{1,3})?)$""")
        private val IPV4_LITERAL_REGEX = Regex("""^[0-9]+(?:\.[0-9]+){3}$""")

        private val threadCounter = AtomicInteger(1)
        @Suppress("DEPRECATION")
        private val sharedEventLoopGroup: EventLoopGroup by lazy {
            NioEventLoopGroup(
                2,
                ThreadFactory { runnable ->
                    Thread(runnable, "revocation-proxy-${threadCounter.getAndIncrement()}").apply {
                        isDaemon = true
                    }
                },
            )
        }
        private val sharedSslContext: SslContext by lazy {
            SslContextBuilder.forClient().build()
        }

        internal fun validateIpForTesting(
            addr: InetAddress,
            allowLoopback: Boolean = false,
        ) {
            RevocationProxyService(allowLoopbackHttpForTesting = allowLoopback).validateRoutableAddress(addr)
        }
    }
}
