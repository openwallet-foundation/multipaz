package org.multipaz.rpc.transport

import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineConfig
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockEngineConfig
import io.ktor.client.engine.mock.respond
import io.ktor.client.plugins.HttpTimeout
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import kotlinx.io.bytestring.encodeToByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class KtorHttpTransportTest {

    private fun mockEngineFactory(
        engine: MockEngine,
    ): HttpClientEngineFactory<MockEngineConfig> = object : HttpClientEngineFactory<MockEngineConfig> {
        override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = engine
    }

    @Test
    fun postReturnsValidResponseWithinLimit() = runTest {
        val expected = "rpc-ok".encodeToByteString()
        val transport = KtorHttpTransport(
            engine = mockEngineFactory(
                MockEngine {
                    respond(
                        content = expected.toByteArray(),
                        status = HttpStatusCode.OK,
                    )
                }
            ),
            baseUrl = "https://rpc.example",
        )
        val actual = transport.post("method", "req".encodeToByteString())
        assertEquals(expected, actual)
    }

    @Test
    fun postRejectsNonPositiveMaxResponseBytes() {
        val engine = mockEngineFactory(MockEngine { respond("", HttpStatusCode.OK) })
        assertFailsWith<IllegalArgumentException> {
            KtorHttpTransport(engine = engine, baseUrl = "https://rpc.example", maxResponseBytes = 0)
        }
        assertFailsWith<IllegalArgumentException> {
            KtorHttpTransport(engine = engine, baseUrl = "https://rpc.example", maxResponseBytes = -10)
        }
    }

    @Test
    fun postRejectsOversizedStreamingResponsesEarlyAndSkipsBodyOnErrors() = runTest {
        var headerlessServed = 0L
        var defaultLimitServed = 0L
        val errorOpenChannels = mutableListOf<ByteChannel>()
        val chunkBytes = 64 * 1024

        val engine = mockEngineFactory(
            MockEngine { request ->
                when (request.url.encodedPath) {
                    "/oversized-header" -> respond(
                        content = ByteArray(1024),
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentLength, (32 * 1024 * 1024).toString()),
                    )
                    "/oversized-small-limit" -> {
                        val ch = ByteChannel(autoFlush = true)
                        backgroundScope.launch {
                            val chunk = ByteArray(chunkBytes) { 0x41 }
                            try {
                                repeat(128) {
                                    ch.writeFully(chunk)
                                    headerlessServed += chunk.size
                                    yield()
                                }
                                ch.close()
                            } catch (_: Throwable) {
                                // Expected when bounded reader cancels the channel.
                            }
                        }
                        respond(content = ch, status = HttpStatusCode.OK)
                    }
                    "/oversized-default-limit" -> {
                        val ch = ByteChannel(autoFlush = true)
                        backgroundScope.launch {
                            val chunk = ByteArray(chunkBytes) { 0x42 }
                            try {
                                // Stream up to 28 MiB (> 16 MiB default limit) without allocating 28 MiB upfront.
                                repeat(448) {
                                    ch.writeFully(chunk)
                                    defaultLimitServed += chunk.size
                                    yield()
                                }
                                ch.close()
                            } catch (_: Throwable) {
                                // Expected when bounded reader cancels the channel.
                            }
                        }
                        respond(content = ch, status = HttpStatusCode.OK)
                    }
                    "/not-found", "/method-not-allowed", "/server-error" -> {
                        val ch = ByteChannel(autoFlush = true)
                        errorOpenChannels.add(ch)
                        val status = when (request.url.encodedPath) {
                            "/not-found" -> HttpStatusCode.NotFound
                            "/method-not-allowed" -> HttpStatusCode.MethodNotAllowed
                            else -> HttpStatusCode.InternalServerError
                        }
                        respond(content = ch, status = status)
                    }
                    else -> respond("", HttpStatusCode.NotFound)
                }
            }
        )

        val smallLimitTransport = KtorHttpTransport(
            engine = engine,
            baseUrl = "https://rpc.example",
            maxResponseBytes = 4096,
        )
        val headerErr = assertFailsWith<IllegalStateException> {
            smallLimitTransport.post("oversized-header", "req".encodeToByteString())
        }
        assertTrue(headerErr.message.orEmpty().contains("maximum size"))

        val streamErr = assertFailsWith<IllegalStateException> {
            smallLimitTransport.post("oversized-small-limit", "req".encodeToByteString())
        }
        assertTrue(streamErr.message.orEmpty().contains("maximum size"))
        assertTrue(headerlessServed <= 3 * 1024 * 1024L, "Served $headerlessServed bytes")

        val defaultLimitTransport = KtorHttpTransport(
            engine = engine,
            baseUrl = "https://rpc.example",
        )
        val defaultErr = assertFailsWith<IllegalStateException> {
            defaultLimitTransport.post("oversized-default-limit", "req".encodeToByteString())
        }
        assertTrue(defaultErr.message.orEmpty().contains("maximum size"))
        assertTrue(
            defaultLimitServed <= KtorHttpTransport.DEFAULT_MAX_RESPONSE_BYTES + 3 * 1024 * 1024L,
            "Served $defaultLimitServed bytes",
        )

        assertFailsWith<UnsupportedOperationException> {
            defaultLimitTransport.post("not-found", "req".encodeToByteString())
        }
        assertFailsWith<IllegalStateException> {
            defaultLimitTransport.post("method-not-allowed", "req".encodeToByteString())
        }
        assertFailsWith<HttpTransport.RemoteException> {
            defaultLimitTransport.post("server-error", "req".encodeToByteString())
        }
        assertEquals(3, errorOpenChannels.size)
        assertTrue(errorOpenChannels.all { it.isClosedForWrite })
    }

    @Test
    fun secondaryConstructorWithHttpClientEnforcesBounds() = runTest {
        val expected = "rpc-client-ok".encodeToByteString()
        var oversizedServed = 0L
        val chunkBytes = 64 * 1024
        val client = HttpClient(
            MockEngine { request ->
                when (request.url.encodedPath) {
                    "/ok" -> respond(content = expected.toByteArray(), status = HttpStatusCode.OK)
                    "/oversized" -> {
                        val ch = ByteChannel(autoFlush = true)
                        backgroundScope.launch {
                            val chunk = ByteArray(chunkBytes) { 0x44 }
                            try {
                                repeat(128) {
                                    ch.writeFully(chunk)
                                    oversizedServed += chunk.size
                                    yield()
                                }
                                ch.close()
                            } catch (_: Throwable) {
                                // Expected when bounded reader cancels the channel.
                            }
                        }
                        respond(content = ch, status = HttpStatusCode.OK)
                    }
                    else -> respond("", HttpStatusCode.NotFound)
                }
            }
        ) {
            install(HttpTimeout) {
                requestTimeoutMillis = 30.seconds.inWholeMilliseconds
            }
        }
        try {
            assertFailsWith<IllegalArgumentException> {
                KtorHttpTransport(httpClient = client, baseUrl = "https://rpc.example", maxResponseBytes = 0)
            }
            val transport = KtorHttpTransport(
                httpClient = client,
                baseUrl = "https://rpc.example",
                maxResponseBytes = 4096,
            )
            assertEquals(expected, transport.post("ok", "req".encodeToByteString()))

            val err = assertFailsWith<IllegalStateException> {
                transport.post("oversized", "req".encodeToByteString())
            }
            assertTrue(err.message.orEmpty().contains("maximum size"))
            assertTrue(oversizedServed <= 3 * 1024 * 1024L, "Served $oversizedServed bytes")
        } finally {
            client.close()
        }
    }
}
