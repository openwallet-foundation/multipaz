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
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.util.StreamingByteReadChannel
import org.multipaz.util.respondStreamingBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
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
        var headerlessStream: StreamingByteReadChannel? = null
        var defaultLimitStream: StreamingByteReadChannel? = null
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
                    "/oversized-small-limit" -> respondStreamingBytes(
                        totalBytes = 8 * 1024 * 1024L,
                        chunkSize = chunkBytes,
                        fillByte = 0x41,
                    ) { headerlessStream = it }
                    // Stream up to 28 MiB (> 16 MiB default limit) without allocating 28 MiB upfront.
                    "/oversized-default-limit" -> respondStreamingBytes(
                        totalBytes = 28 * 1024 * 1024L,
                        chunkSize = chunkBytes,
                        fillByte = 0x42,
                    ) { defaultLimitStream = it }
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
        assertNotNull(headerlessStream).assertAbortedEarly(4096L, "RPC small-limit")

        val defaultLimitTransport = KtorHttpTransport(
            engine = engine,
            baseUrl = "https://rpc.example",
        )
        val defaultErr = assertFailsWith<IllegalStateException> {
            defaultLimitTransport.post("oversized-default-limit", "req".encodeToByteString())
        }
        assertTrue(defaultErr.message.orEmpty().contains("maximum size"))
        assertNotNull(defaultLimitStream).assertAbortedEarly(
            KtorHttpTransport.DEFAULT_MAX_RESPONSE_BYTES.toLong(),
            "RPC default-limit",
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
        var oversizedStream: StreamingByteReadChannel? = null
        val chunkBytes = 64 * 1024
        val client = HttpClient(
            MockEngine { request ->
                when (request.url.encodedPath) {
                    "/ok" -> respond(content = expected.toByteArray(), status = HttpStatusCode.OK)
                    "/oversized" -> respondStreamingBytes(
                        totalBytes = 8 * 1024 * 1024L,
                        chunkSize = chunkBytes,
                        fillByte = 0x44,
                    ) { oversizedStream = it }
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
            assertNotNull(oversizedStream).assertAbortedEarly(4096L, "RPC client-constructor")
        } finally {
            client.close()
        }
    }
}
