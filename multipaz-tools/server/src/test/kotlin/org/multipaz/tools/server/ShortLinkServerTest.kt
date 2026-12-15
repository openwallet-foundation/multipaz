@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import io.ktor.client.plugins.cookies.HttpCookies
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.server.testing.testApplication
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class ShortLinkServerTest {

    private class MutableClock(var current: Instant) : Clock {
        override fun now(): Instant = current
        fun advanceBy(duration: Duration) {
            current += duration
        }
    }

    private fun Storage.withFailingInsert(message: String): Storage {
        val delegate = this
        return object : Storage by delegate {
            override suspend fun getTable(spec: StorageTableSpec): StorageTable {
                val inner = delegate.getTable(spec)
                return object : StorageTable by inner {
                    override suspend fun insert(
                        key: String?,
                        data: ByteString,
                        partitionId: String?,
                        expiration: Instant
                    ): String {
                        throw IllegalStateException(message)
                    }
                }
            }
        }
    }

    @Test
    fun testValidShortenDeduplicatesAndRedirectsSafely() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_700_000_000L))
        val store = ShortLinkStore.create(EphemeralStorage(clock = clock), clock = clock)
        application {
            configureShortLinkRouting(
                store = store,
                trustedProxies = emptySet(),
                enableSpaStatic = false,
            )
        }
        val noRedirectClient = createClient {
            followRedirects = false
            install(HttpCookies)
        }

        val resp1 = noRedirectClient.post("/api/shorten") {
            contentTypeJson()
            setBody("""{"path":"/viewer?data=abc123"}""")
        }
        assertEquals(HttpStatusCode.OK, resp1.status)
        val code1 = Json.decodeFromString<ShortenResponse>(resp1.bodyAsText()).shortCode
        assertEquals(6, code1.length)

        // Advance past rate limit and ensure same path deduplicates to the same code.
        clock.advanceBy(11.seconds)
        val resp2 = noRedirectClient.post("/api/shorten") {
            contentTypeJson()
            setBody("""{"path":"/viewer?data=abc123"}""")
        }
        assertEquals(HttpStatusCode.OK, resp2.status)
        val code2 = Json.decodeFromString<ShortenResponse>(resp2.bodyAsText()).shortCode
        assertEquals(code1, code2)

        val redirectResp = noRedirectClient.get("/s/$code1")
        assertEquals(HttpStatusCode.Found, redirectResp.status)
        assertEquals("/viewer?data=abc123", redirectResp.headers[HttpHeaders.Location])
    }

    @Test
    fun testRejectsUnsafeRedirectPathsAndPoisonedDbRows() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_700_000_000L))
        val storage = EphemeralStorage(clock = clock)
        val table = storage.getTable(ShortLinkStore.tableSpec)
        val poisonedRecord = ShortLinkRecord(
            id = "bad123",
            path = "//evil.example/phish",
            createdAt = clock.now(),
            lastAccessedAt = clock.now(),
        )
        table.insert(
            key = poisonedRecord.id,
            data = ByteString(Json.encodeToString(poisonedRecord).toByteArray())
        )

        val store = ShortLinkStore.create(storage, clock = clock)
        assertNull(store.getShortLink("bad123"))
        assertNull(table.get("bad123"))

        application {
            configureShortLinkRouting(
                store = store,
                trustedProxies = emptySet(),
                enableSpaStatic = false,
            )
        }
        val noRedirectClient = createClient { followRedirects = false }

        val invalidPaths = listOf(
            "//evil.example/x",
            "/\\evil.example",
            "/foo\\bar",
            "/foo\r\nSet-Cookie: a=b",
            "/foo\u0000bar",
            "https://evil.example",
            "",
        )
        for (badPath in invalidPaths) {
            val encoded = Json.encodeToString(mapOf("path" to badPath))
            val resp = noRedirectClient.post("/api/shorten") {
                contentTypeJson()
                setBody(encoded)
            }
            assertEquals(HttpStatusCode.BadRequest, resp.status, "Expected 400 for path=$badPath")
        }

        // Poison in-memory table simulation on direct lookup via GET /s/{code} falls back to '/'.
        val missingRedirect = noRedirectClient.get("/s/bad123")
        assertEquals(HttpStatusCode.Found, missingRedirect.status)
        assertEquals("/", missingRedirect.headers[HttpHeaders.Location])
    }

    @Test
    fun testRejectsOversizedBodiesWithAndWithoutContentLength() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_700_000_000L))
        val store = ShortLinkStore.create(EphemeralStorage(clock = clock), clock = clock)
        application {
            configureShortLinkRouting(
                store = store,
                trustedProxies = emptySet(),
                enableSpaStatic = false,
            )
        }

        val oversizedPath = "/" + "a".repeat(MAX_SHORTEN_BODY_BYTES + 1024)
        val oversizedJson = """{"path":"$oversizedPath"}"""

        // 1. With Content-Length header
        val withLengthResp = client.post("/api/shorten") {
            contentTypeJson()
            setBody(oversizedJson)
        }
        assertEquals(HttpStatusCode.PayloadTooLarge, withLengthResp.status)

        // 2. Streaming body without Content-Length header (chunked)
        val payloadBytes = oversizedJson.toByteArray()
        val streamingResp = client.post("/api/shorten") {
            contentTypeJson()
            setBody(object : OutgoingContent.WriteChannelContent() {
                override val contentType: ContentType = ContentType.Application.Json
                override suspend fun writeTo(channel: ByteWriteChannel) {
                    channel.writeFully(payloadBytes, 0, payloadBytes.size)
                }
            })
        }
        assertEquals(HttpStatusCode.PayloadTooLarge, streamingResp.status)
    }

    @Test
    fun testTrustedProxiesGateOnXForwardedFor() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_700_000_000L))
        val storeUntrusted = ShortLinkStore.create(EphemeralStorage(clock = clock), clock = clock)
        application {
            configureShortLinkRouting(
                store = storeUntrusted,
                trustedProxies = emptySet(),
                enableSpaStatic = false,
            )
        }

        // Direct client cannot spoof X-Forwarded-For to bypass rate limiting.
        assertEquals(
            HttpStatusCode.OK,
            client.post("/api/shorten") {
                contentTypeJson()
                header("X-Forwarded-For", "1.1.1.1")
                setBody("""{"path":"/one"}""")
            }.status
        )
        assertEquals(
            HttpStatusCode.TooManyRequests,
            client.post("/api/shorten") {
                contentTypeJson()
                header("X-Forwarded-For", "2.2.2.2")
                setBody("""{"path":"/two"}""")
            }.status
        )

        // Trusted proxy resolver unit checks and testApplication integration.
        assertEquals(
            "198.51.100.2",
            resolveClientIp(
                remoteHost = "127.0.0.1",
                xForwardedFor = "1.2.3.4, 198.51.100.2, 10.0.0.1",
                trustedProxies = parseTrustedProxies("127.0.0.1, 10.0.0.1"),
            )
        )
        assertEquals(
            "203.0.113.9",
            resolveClientIp(
                remoteHost = "203.0.113.9",
                xForwardedFor = "1.2.3.4",
                trustedProxies = parseTrustedProxies("127.0.0.1"),
            )
        )
    }

    @Test
    fun testTrustedProxyAllowsDistinctClientsOverSameTestOrigin() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_700_000_000L))
        val store = ShortLinkStore.create(EphemeralStorage(clock = clock), clock = clock)
        application {
            configureShortLinkRouting(
                store = store,
                trustedProxies = setOf("localhost"),
                enableSpaStatic = false,
            )
        }

        // First forwarded IP 198.51.100.10 succeeds; second from same proxy with same IP hits 429,
        // while a distinct rightmost untrusted IP 198.51.100.11 succeeds.
        assertEquals(
            HttpStatusCode.OK,
            client.post("/api/shorten") {
                contentTypeJson()
                header("X-Forwarded-For", "9.9.9.9, 198.51.100.10")
                setBody("""{"path":"/client1"}""")
            }.status
        )
        assertEquals(
            HttpStatusCode.TooManyRequests,
            client.post("/api/shorten") {
                contentTypeJson()
                header("X-Forwarded-For", "8.8.8.8, 198.51.100.10")
                setBody("""{"path":"/client1b"}""")
            }.status
        )
        assertEquals(
            HttpStatusCode.OK,
            client.post("/api/shorten") {
                contentTypeJson()
                header("X-Forwarded-For", "9.9.9.9, 198.51.100.11")
                setBody("""{"path":"/client2"}""")
            }.status
        )
    }

    @Test
    fun testTtlExpirationAndCapacityEviction() = runTest {
        val clock = MutableClock(Instant.fromEpochSeconds(1_700_000_000L))
        val storage = EphemeralStorage(clock = clock)
        val store = ShortLinkStore.create(storage = storage, clock = clock, maxEntries = 2)

        val codeA = store.createShortLink("/a", "10.0.0.1")
        clock.advanceBy(1.seconds)
        val codeB = store.createShortLink("/b", "10.0.0.2")

        // Touch A so B is least-recently accessed; inserting C should evict B.
        clock.advanceBy(1.seconds)
        assertNotNull(store.getShortLink(codeA))
        clock.advanceBy(1.seconds)
        val codeC = store.createShortLink("/c", "10.0.0.3")

        assertNull(store.getShortLink(codeB))
        assertNotNull(store.getShortLink(codeA))
        assertNotNull(store.getShortLink(codeC))

        // Advancing 30 days expires C; loading a new store from the same storage prunes expired entries too.
        clock.advanceBy(30.days)
        assertNull(store.getShortLink(codeC))

        val reloaded = ShortLinkStore.create(storage = storage, clock = clock, maxEntries = 2)
        assertNull(reloaded.getShortLink(codeA))
    }

    @Test
    fun testMalformedJsonAndGenericServerErrorWithoutLeakingDetails() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_700_000_000L))
        val failingStorage = EphemeralStorage(clock = clock).withFailingInsert(
            "secret-internal-sqlite-error"
        )
        val store = ShortLinkStore.create(storage = failingStorage, clock = clock)
        application {
            configureShortLinkRouting(
                store = store,
                trustedProxies = emptySet(),
                enableSpaStatic = false,
            )
        }

        val malformedResp = client.post("/api/shorten") {
            contentTypeJson()
            setBody("{not json")
        }
        assertEquals(HttpStatusCode.BadRequest, malformedResp.status)

        val nonStringPathResp = client.post("/api/shorten") {
            contentTypeJson()
            setBody("""{"path":123}""")
        }
        assertEquals(HttpStatusCode.BadRequest, nonStringPathResp.status)

        val internalErrorResp = client.post("/api/shorten") {
            contentTypeJson()
            setBody("""{"path":"/valid"}""")
        }
        assertEquals(HttpStatusCode.InternalServerError, internalErrorResp.status)
        val errorBody = internalErrorResp.bodyAsText()
        assertEquals("""{"error":"Internal server error"}""", errorBody)
        assertTrue("secret-internal-sqlite-error" !in errorBody)
    }

    @Test
    fun testSensitiveKeyAndPkcs12RoutesRejectedAndSecurityHeadersSent() = testApplication {
        val clock = MutableClock(Instant.fromEpochSeconds(1_700_000_000L))
        val storage = EphemeralStorage(clock = clock)
        val store = ShortLinkStore.create(storage = storage, clock = clock)
        application {
            configureShortLinkRouting(
                store = store,
                trustedProxies = emptySet(),
                enableSpaStatic = false,
            )
        }

        val sensitivePaths = listOf(
            "/pkcs12#deadbeef",
            "/pkcs12/#secret",
            "/PKCS12?foo=bar",
            "/PKCS12#secret",
            "/p12#secret",
            "/pkcs12-decode#secret",
            "/key-decoder#secret",
            "/keydecoder/sub#secret",
            "/./pkcs12#secret",
            "/foo/../pkcs12#secret",
            "/%70kcs12#secret",
            "/%2e/pkcs12#secret",
            "/%2570kcs12#secret",
            "/p12%2fsub#secret",
            "/key-decoder/..%2fpkcs12#secret",
            "/wallet#secret",
            "/WALLET?uri=foo",
            "/web-wallet#secret",
            "/%77allet#secret",
            "/./wallet/sub#secret",
            "/redirect/org.multipaz.testapp/?code=secret&state=123",
            "/REDIRECT?code=secret",
            "/%72edirect/org.multipaz.testapp/?code=secret",
            "/landing/?code=secret",
            "/./landing/foo?code=secret",
            "/.well-known/assetlinks.json",
            "/verifier%00#abc",
            "/verifier%5cfoo",
            "/verifier%ZZ",
        )
        for (badPath in sensitivePaths) {
            assertFalse(ShortLinkStore.isValidShortLinkPath(badPath), "Expected false for $badPath")
            val resp = client.post("/api/shorten") {
                contentTypeJson()
                setBody(Json.encodeToString(ShortenRequest.serializer(), ShortenRequest(badPath)))
            }
            assertEquals(HttpStatusCode.BadRequest, resp.status, "Expected 400 for $badPath")
            assertEquals("nosniff", resp.headers["X-Content-Type-Options"])
            assertEquals("DENY", resp.headers["X-Frame-Options"])
            assertEquals("no-referrer", resp.headers["Referrer-Policy"])
            assertTrue(resp.headers["Content-Security-Policy"]?.contains("default-src 'self'") == true)
        }

        // Redirect response also includes security headers for positive controls.
        val noFollowClient = createClient { followRedirects = false }
        for (goodPath in listOf("/verifier#template=abc", "/cbor#a1", "/x509#cert")) {
            assertTrue(ShortLinkStore.isValidShortLinkPath(goodPath), "Expected true for $goodPath")
            val okCreate = client.post("/api/shorten") {
                contentTypeJson()
                setBody(Json.encodeToString(ShortenRequest.serializer(), ShortenRequest(goodPath)))
            }
            assertEquals(HttpStatusCode.OK, okCreate.status, "Expected 200 for $goodPath")
            val code = Json.decodeFromString(ShortenResponse.serializer(), okCreate.bodyAsText()).shortCode
            val redirectResp = noFollowClient.get("/s/$code")
            assertEquals(HttpStatusCode.Found, redirectResp.status)
            assertEquals(goodPath, redirectResp.headers[HttpHeaders.Location])
            assertEquals("nosniff", redirectResp.headers["X-Content-Type-Options"])
            assertEquals("DENY", redirectResp.headers["X-Frame-Options"])
            clock.advanceBy(11.seconds)
        }
    }

    private fun io.ktor.client.request.HttpRequestBuilder.contentTypeJson() {
        header(HttpHeaders.ContentType, ContentType.Application.Json.toString())
    }
}
