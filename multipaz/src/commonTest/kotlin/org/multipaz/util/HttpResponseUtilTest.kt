package org.multipaz.util

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.prepareGet
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class HttpResponseUtilTest {

    @Test
    fun readBodyBoundedAllowsExactLimitAndRejectsOneByteOver() = runTest {
        val maxBytes = 1024
        val exactPayload = ByteArray(maxBytes) { (it % 127).toByte() }
        val overPayload = ByteArray(maxBytes + 1) { (it % 127).toByte() }

        val client = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/exact" -> respond(
                    content = exactPayload,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentLength, maxBytes.toString()),
                )
                "/over" -> respond(
                    content = overPayload,
                    status = HttpStatusCode.OK,
                )
                else -> respond("", HttpStatusCode.NotFound)
            }
        })

        try {
            val exactResult = client.prepareGet("https://example.test/exact").execute { response ->
                response.readBodyBounded(maxBytes = maxBytes, label = "Exact")
            }
            assertEquals(ByteString(exactPayload), exactResult)

            val overException = assertFailsWith<IllegalStateException> {
                client.prepareGet("https://example.test/over").execute { response ->
                    response.readBodyBounded(maxBytes = maxBytes, label = "Over")
                }
            }
            assertTrue(
                overException.message.orEmpty().contains("maximum size"),
                "Unexpected exception message: ${overException.message}",
            )
        } finally {
            client.close()
        }
    }

    @Test
    fun readBodyBoundedRejectsTruthfulOversizedContentLengthBeforeStreaming() = runTest {
        val maxBytes = 4096
        // Unclosed empty channel: any attempt to read body bytes would hang instead of failing fast.
        val openChannel = ByteChannel(autoFlush = true)

        val client = HttpClient(MockEngine {
            respond(
                content = openChannel,
                status = HttpStatusCode.OK,
                headers = headersOf(HttpHeaders.ContentLength, (1024 * 1024).toString()),
            )
        })

        try {
            val err = assertFailsWith<IllegalStateException> {
                client.prepareGet("https://example.test/oversized-header").execute { response ->
                    response.readBodyBounded(maxBytes = maxBytes, label = "HeaderCheck")
                }
            }
            assertTrue(err.message.orEmpty().contains("maximum size"))
            assertTrue(openChannel.isClosedForWrite)
        } finally {
            client.close()
        }
    }

    @Test
    fun readBodyBoundedRejectsDuplicateOversizedContentLengthBeforeStreaming() = runTest {
        val maxBytes = 4096
        val openChannel = ByteChannel(autoFlush = true)

        val client = HttpClient(MockEngine {
            respond(
                content = openChannel,
                status = HttpStatusCode.OK,
                headers = headersOf(
                    HttpHeaders.ContentLength,
                    listOf("128", (10 * 1024 * 1024).toString()),
                ),
            )
        })

        try {
            val err = assertFailsWith<IllegalStateException> {
                client.prepareGet("https://example.test/dup-cl").execute { response ->
                    response.readBodyBounded(maxBytes = maxBytes, label = "DuplicateHeader")
                }
            }
            assertTrue(err.message.orEmpty().contains("maximum size"))
            assertTrue(openChannel.isClosedForWrite)
        } finally {
            client.close()
        }
    }

    @Test
    fun readBodyBoundedAbortsHeaderlessAndSpoofedOversizedStreamsEarly() = runTest {
        val maxBytes = 128 * 1024
        val totalStreamBytes = 12 * 1024 * 1024L
        val chunkBytes = 32 * 1024
        var headerlessServed = 0L
        var spoofedServed = 0L

        val client = HttpClient(MockEngine { request ->
            val isSpoofed = request.url.encodedPath == "/spoofed"
            val ch = ByteChannel(autoFlush = true)
            backgroundScope.launch {
                val chunk = ByteArray(chunkBytes) { 0x42 }
                var written = 0L
                try {
                    while (written < totalStreamBytes) {
                        ch.writeFully(chunk)
                        written += chunk.size
                        if (isSpoofed) {
                            spoofedServed = written
                        } else {
                            headerlessServed = written
                        }
                        yield()
                    }
                    ch.close()
                } catch (_: Throwable) {
                    // Expected when bounded reader cancels the channel.
                }
            }
            val headers = if (isSpoofed) {
                headersOf(HttpHeaders.ContentLength, "64")
            } else {
                headersOf()
            }
            respond(content = ch, status = HttpStatusCode.OK, headers = headers)
        })

        try {
            val headerlessErr = assertFailsWith<IllegalStateException> {
                client.prepareGet("https://example.test/headerless").execute { response ->
                    response.readBodyBounded(maxBytes = maxBytes, label = "Headerless")
                }
            }
            assertTrue(headerlessErr.message.orEmpty().contains("maximum size"))
            assertTrue(
                headerlessServed <= maxBytes + 3 * 1024 * 1024L,
                "Expected early abort near $maxBytes, served $headerlessServed bytes",
            )

            val spoofedErr = assertFailsWith<IllegalStateException> {
                client.prepareGet("https://example.test/spoofed").execute { response ->
                    response.readBodyBounded(maxBytes = maxBytes, label = "Spoofed")
                }
            }
            assertTrue(spoofedErr.message.orEmpty().contains("maximum size"))
            assertTrue(
                spoofedServed <= maxBytes + 3 * 1024 * 1024L,
                "Expected early abort near $maxBytes, served $spoofedServed bytes",
            )
        } finally {
            client.close()
        }
    }

    @Test
    fun readBodyBoundedRejectsNegativeMaxBytes() = runTest {
        val client = HttpClient(MockEngine { respond("ok", HttpStatusCode.OK) })
        try {
            assertFailsWith<IllegalArgumentException> {
                client.prepareGet("https://example.test/neg").execute { response ->
                    response.readBodyBounded(maxBytes = -1, label = "Neg")
                }
            }
        } finally {
            client.close()
        }
    }

    @Test
    fun readBodyPrefixBoundedReturnsPrefixAndCancelsStreamEarly() = runTest {
        val chunkBytes = 16 * 1024
        val totalStreamBytes = 8 * 1024 * 1024L
        var largeServed = 0L
        val zeroOpenChannel = ByteChannel(autoFlush = true)

        val client = HttpClient(MockEngine { request ->
            when (request.url.encodedPath) {
                "/short" -> respond("hello", HttpStatusCode.InternalServerError)
                "/large" -> {
                    val ch = ByteChannel(autoFlush = true)
                    backgroundScope.launch {
                        val chunk = ByteArray(chunkBytes) { 'E'.code.toByte() }
                        var written = 0L
                        try {
                            while (written < totalStreamBytes) {
                                ch.writeFully(chunk)
                                written += chunk.size
                                largeServed = written
                                yield()
                            }
                            ch.close()
                        } catch (_: Throwable) {
                            // Expected when prefix reader cancels the channel.
                        }
                    }
                    respond(content = ch, status = HttpStatusCode.BadRequest)
                }
                "/zero" -> respond(content = zeroOpenChannel, status = HttpStatusCode.BadGateway)
                else -> respond("", HttpStatusCode.NotFound)
            }
        })

        try {
            val shortPrefix = client.prepareGet("https://example.test/short").execute { response ->
                response.readBodyPrefixBounded(maxBytes = 1024)
            }
            assertEquals("hello", shortPrefix.decodeToString())

            val largePrefix = client.prepareGet("https://example.test/large").execute { response ->
                response.readBodyPrefixBounded(maxBytes = 4096)
            }
            assertEquals(4096, largePrefix.size)
            assertTrue(largePrefix.decodeToString().all { it == 'E' })
            assertTrue(
                largeServed <= 3 * 1024 * 1024L,
                "Expected prefix reader to abort stream early, served $largeServed bytes",
            )

            val zeroPrefix = client.prepareGet("https://example.test/zero").execute { response ->
                response.readBodyPrefixBounded(maxBytes = 0)
            }
            assertEquals(0, zeroPrefix.size)
            assertTrue(zeroOpenChannel.isClosedForWrite)

            assertFailsWith<IllegalArgumentException> {
                client.prepareGet("https://example.test/short").execute { response ->
                    response.readBodyPrefixBounded(maxBytes = -1)
                }
            }
        } finally {
            client.close()
        }
    }
}
