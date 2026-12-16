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
import io.netty.handler.timeout.ReadTimeoutException
import io.netty.handler.timeout.ReadTimeoutHandler
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.unsafe.UnsafeByteStringApi
import kotlinx.io.bytestring.unsafe.UnsafeByteStringOperations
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

/**
 * Shared SSRF-hardened URL validation, DNS-pinned IP checking, bounded rate limiting, and Netty
 * HTTP/HTTPS client transport used by server-side proxy/relay endpoints in `multipaz-tools`.
 */
internal object SsrfSafeHttpFetcher {
    private const val MAX_URL_LENGTH = 2048
    private const val AGGREGATOR_HEADROOM_BYTES = 64 * 1024
    internal const val MAX_HEADER_LENGTH = 256
    private val IPV4_LITERAL_REGEX = Regex("""^[0-9]+(?:\.[0-9]+){3}$""")
    private val Q_FACTOR_REGEX = Regex("""^q=(?:1(?:\.0{1,3})?|0(?:\.[0-9]{1,3})?)$""")

    private val threadCounter = AtomicInteger(1)

    @Suppress("DEPRECATION")
    private val sharedEventLoopGroup: EventLoopGroup by lazy {
        NioEventLoopGroup(
            2,
            ThreadFactory { runnable ->
                Thread(runnable, "ssrf-safe-http-${threadCounter.getAndIncrement()}").apply {
                    isDaemon = true
                }
            },
        )
    }

    private val sharedSslContext: SslContext by lazy {
        SslContextBuilder.forClient().build()
    }

    data class PinnedTarget(
        val uri: URI,
        val isHttps: Boolean,
        val host: String,
        val port: Int,
        val hostHeader: String,
        val requestTarget: String,
        val pinnedAddress: InetAddress,
    )

    data class RawHttpResponse(
        val status: Int,
        val contentType: String?,
        val etag: String?,
        val lastModified: String?,
        val location: String?,
        val body: ByteString,
    )

    fun isSingleLineAscii(ch: Char): Boolean = ch.code in 0x20..0x7E

    fun sanitizeAcceptHeader(
        raw: String?,
        allowedMediaTypes: Set<String>,
        defaultValue: String,
    ): String {
        if (raw == null) {
            return defaultValue
        }
        if (raw.length > MAX_HEADER_LENGTH || raw.any { !isSingleLineAscii(it) }) {
            throw IllegalArgumentException("Invalid Accept header")
        }
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) {
            return defaultValue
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
            if (mediaType !in allowedMediaTypes) {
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

    suspend fun validateAndPinTarget(
        rawUrl: String,
        allowLoopbackHttpForTesting: Boolean,
        dnsResolver: (String) -> Array<InetAddress>,
        resourceLabel: String,
        upstreamErrorFactory: (HttpStatusCode, String, Throwable?) -> Exception,
    ): PinnedTarget {
        if (rawUrl.isEmpty() || rawUrl.length > MAX_URL_LENGTH || rawUrl != rawUrl.trim()) {
            throw IllegalArgumentException("Invalid $resourceLabel URL")
        }
        if (rawUrl.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F || it == '\\' }) {
            throw IllegalArgumentException("$resourceLabel URL contains forbidden characters")
        }
        val uri = try {
            URI(rawUrl)
        } catch (e: URISyntaxException) {
            throw IllegalArgumentException("Malformed $resourceLabel URL", e)
        }
        val scheme = uri.scheme?.lowercase()
            ?: throw IllegalArgumentException("$resourceLabel URL must specify https scheme")
        val schemeAllowed = when (scheme) {
            "https" -> true
            "http" -> allowLoopbackHttpForTesting
            else -> false
        }
        if (!schemeAllowed) {
            throw IllegalArgumentException("Unsupported $resourceLabel URL scheme '$scheme' (https required)")
        }
        if (uri.rawUserInfo != null || uri.rawAuthority?.contains('@') == true) {
            throw IllegalArgumentException("$resourceLabel URL must not contain userinfo")
        }
        if (uri.rawFragment != null || '#' in rawUrl) {
            throw IllegalArgumentException("$resourceLabel URL must not contain a fragment")
        }
        val rawHost = uri.host
            ?.removePrefix("[")
            ?.removeSuffix("]")
            ?.takeIf { it.isNotBlank() && !it.startsWith(".") }
            ?: throw IllegalArgumentException("$resourceLabel URL must contain a valid host")

        val explicitPort = uri.port
        val defaultPort = if (scheme == "http") 80 else 443
        val port = if (explicitPort == -1) defaultPort else explicitPort
        if (!allowLoopbackHttpForTesting && port != 443) {
            throw IllegalArgumentException("$resourceLabel URL port $port is not permitted (must be 443)")
        }
        if (port !in 1..65535) {
            throw IllegalArgumentException("$resourceLabel URL port out of range")
        }

        val resolved = try {
            withContext(Dispatchers.IO) {
                dnsResolver(rawHost)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw upstreamErrorFactory(
                HttpStatusCode.BadGateway,
                "Failed to resolve $resourceLabel host '$rawHost'",
                e,
            )
        }
        if (resolved.isEmpty()) {
            throw upstreamErrorFactory(
                HttpStatusCode.BadGateway,
                "DNS lookup returned no addresses for '$rawHost'",
                null,
            )
        }
        for (addr in resolved) {
            validateRoutableAddress(addr, allowLoopbackHttpForTesting)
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

    fun validateRoutableAddress(addr: InetAddress, allowLoopback: Boolean) {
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

    fun resolveRedirectUrl(baseUri: URI, location: String): String {
        if (location.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F || it == '\\' }) {
            throw IllegalArgumentException("Redirect Location contains forbidden characters")
        }
        return try {
            baseUri.resolve(location).toASCIIString()
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Invalid redirect Location URI", e)
        }
    }

    suspend fun executePinnedHttpRequest(
        target: PinnedTarget,
        method: HttpMethod,
        headers: Map<CharSequence, String>,
        requestBody: ByteArray?,
        maxResponseBytes: Int,
        timeoutMillis: Long,
        userAgent: String,
        resourceLabel: String,
        upstreamErrorFactory: (HttpStatusCode, String, Throwable?) -> Exception,
    ): RawHttpResponse = suspendCancellableCoroutine { cont ->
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
                        @OptIn(UnsafeByteStringApi::class)
                        override fun channelRead0(ctx: ChannelHandlerContext, msg: FullHttpResponse) {
                            val bytes = ByteArray(msg.content().readableBytes())
                            msg.content().readBytes(bytes)
                            val resp = RawHttpResponse(
                                status = msg.status().code(),
                                contentType = msg.headers().get(HttpHeaderNames.CONTENT_TYPE),
                                etag = msg.headers().get(HttpHeaderNames.ETAG),
                                lastModified = msg.headers().get(HttpHeaderNames.LAST_MODIFIED),
                                location = msg.headers().get(HttpHeaderNames.LOCATION),
                                body = UnsafeByteStringOperations.wrapUnsafe(bytes),
                            )
                            ctx.close()
                            if (cont.isActive) {
                                cont.resume(resp)
                            }
                        }

                        override fun channelInactive(ctx: ChannelHandlerContext) {
                            if (cont.isActive) {
                                cont.resumeWithException(
                                    upstreamErrorFactory(
                                        HttpStatusCode.BadGateway,
                                        "Upstream $resourceLabel server closed connection before responding",
                                        null,
                                    )
                                )
                            }
                        }

                        override fun exceptionCaught(ctx: ChannelHandlerContext, cause: Throwable) {
                            ctx.close()
                            if (cont.isActive) {
                                val mapped = when {
                                    cause is SSLHandshakeException || cause.cause is SSLHandshakeException ->
                                        upstreamErrorFactory(
                                            HttpStatusCode.BadGateway,
                                            "TLS verification failed connecting to $resourceLabel server",
                                            cause,
                                        )
                                    cause is ReadTimeoutException ->
                                        upstreamErrorFactory(
                                            HttpStatusCode.GatewayTimeout,
                                            "Timed out reading from $resourceLabel server",
                                            cause,
                                        )
                                    cause is io.netty.handler.codec.TooLongFrameException ->
                                        upstreamErrorFactory(
                                            HttpStatusCode.BadGateway,
                                            "Upstream $resourceLabel response exceeds maximum allowed size",
                                            cause,
                                        )
                                    else ->
                                        upstreamErrorFactory(
                                            HttpStatusCode.BadGateway,
                                            "Failed fetching $resourceLabel resource: ${cause.message ?: cause::class.simpleName}",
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
                        upstreamErrorFactory(
                            HttpStatusCode.BadGateway,
                            "Failed connecting to $resourceLabel server: ${err?.message ?: "connect failed"}",
                            err,
                        )
                    )
                }
                return@ChannelFutureListener
            }
            val ch = future.channel()
            activeChannel = ch
            val content = if (requestBody != null && requestBody.isNotEmpty()) {
                Unpooled.wrappedBuffer(requestBody)
            } else {
                Unpooled.EMPTY_BUFFER
            }
            val httpReq = DefaultFullHttpRequest(
                HttpVersion.HTTP_1_1,
                method,
                target.requestTarget,
                content,
            )
            httpReq.headers()
                .set(HttpHeaderNames.HOST, target.hostHeader)
                .set(HttpHeaderNames.ACCEPT_ENCODING, "identity")
                .set(HttpHeaderNames.USER_AGENT, userAgent)
                .set(HttpHeaderNames.CONNECTION, "close")
            for ((name, value) in headers) {
                httpReq.headers().set(name, value)
            }
            if (requestBody != null) {
                httpReq.headers().set(HttpHeaderNames.CONTENT_LENGTH, requestBody.size)
            }
            ch.writeAndFlush(httpReq).addListener(ChannelFutureListener { writeFuture ->
                if (!writeFuture.isSuccess && cont.isActive) {
                    ch.close()
                    cont.resumeWithException(
                        upstreamErrorFactory(
                            HttpStatusCode.BadGateway,
                            "Failed sending request to $resourceLabel server",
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

    private fun isIpLiteral(host: String): Boolean =
        IPV4_LITERAL_REGEX.matches(host) || ':' in host
}

/**
 * Bounded per-client-IP sliding-window rate limiter shared by server proxy endpoints.
 */
internal class IpSlidingWindowRateLimiter(
    private val limitPerMinute: Int,
    private val maxTrackedClients: Int = MAX_TRACKED_CLIENTS,
    private val nowMillis: () -> Long = System::currentTimeMillis,
) {
    private data class RateWindow(
        var windowStartMs: Long,
        var count: Int,
    )

    private val lock = Any()
    private val rateWindows = HashMap<String, RateWindow>()

    fun checkAndRecord(clientIp: String, errorMessage: String) {
        val key = clientIp.trim().ifEmpty { "unknown" }
        val now = nowMillis()
        synchronized(lock) {
            if (rateWindows.size >= maxTrackedClients) {
                val iter = rateWindows.entries.iterator()
                while (iter.hasNext()) {
                    val entry = iter.next()
                    if (now - entry.value.windowStartMs >= RATE_WINDOW_MS) {
                        iter.remove()
                    }
                }
                while (rateWindows.size >= maxTrackedClients) {
                    val oldest = rateWindows.entries.minByOrNull { it.value.windowStartMs }?.key ?: break
                    rateWindows.remove(oldest)
                }
            }
            val current = rateWindows[key]
            if (current == null || now - current.windowStartMs >= RATE_WINDOW_MS) {
                rateWindows[key] = RateWindow(windowStartMs = now, count = 1)
                return
            }
            if (current.count >= limitPerMinute) {
                throw RateLimitExceededException(errorMessage)
            }
            current.count++
        }
    }

    private companion object {
        const val RATE_WINDOW_MS = 60_000L
        const val MAX_TRACKED_CLIENTS = 10_000
    }
}
