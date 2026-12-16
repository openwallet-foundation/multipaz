@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import com.sun.net.httpserver.HttpServer
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.fromBase64
import java.net.InetAddress
import java.net.InetSocketAddress
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RevocationProxyServerTest {
    private val json = Json { ignoreUnknownKeys = false }

    private suspend fun testDeps(): Pair<ShortLinkStore, ReaderCaService> {
        val storage = EphemeralStorage()
        val store = ShortLinkStore.create(storage)
        val readerCa = ReaderCaService.create(
            storage = storage,
            dnsName = "tools.example.org",
            envProvider = { null },
        )
        return store to readerCa
    }

    @Test
    fun ssrfVectorsAndBadInputsAreBlocked() = testApplication {
        val (store, readerCa) = testDeps()
        val fakeDns = { host: String ->
            when (host) {
                "mixed.example.com" -> arrayOf(
                    InetAddress.getByAddress("mixed.example.com", byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34)),
                    InetAddress.getByAddress("mixed.example.com", byteArrayOf(10, 0, 0, 5)),
                )
                "public.example.com" -> arrayOf(
                    InetAddress.getByAddress("public.example.com", byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34)),
                )
                else -> arrayOf(InetAddress.getByName(host))
            }
        }
        val service = RevocationProxyService(dnsResolver = fakeDns)

        application {
            configureToolsRouting(
                store = store,
                readerCaService = readerCa,
                annexARelayService = AnnexARelayService(),
                enableSpaStatic = false,
                revocationProxyService = service,
            )
        }

        val blockedUrls = listOf(
            "http://public.example.com/status.jwt",
            "file:///etc/passwd",
            "ftp://public.example.com/status.jwt",
            "https://user:pass@public.example.com/status.jwt",
            "https://public.example.com/status.jwt#fragment",
            "https://public.example.com:8443/status.jwt",
            "https://127.0.0.1/status.jwt",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://172.16.0.1/internal",
            "https://192.168.1.1/internal",
            "https://100.64.0.1/cgnat",
            "https://[::1]/loopback",
            "https://[::ffff:127.0.0.1]/mapped",
            "https://[fc00::1]/ula",
            "https://[fe80::1]/link-local",
            "https://[2001:db8::1]/doc",
            "https://mixed.example.com/dual-dns",
            "https://public.example.com/with space",
        )
        for (url in blockedUrls) {
            val resp = client.post("/api/verifier/revocation-fetch") {
                contentType(ContentType.Application.Json)
                setBody(json.encodeToString(RevocationFetchRequest.serializer(), RevocationFetchRequest(url = url)))
            }
            assertEquals(HttpStatusCode.BadRequest, resp.status, "Expected 400 for blocked URL: $url")
            assertTrue(
                resp.headers[HttpHeaders.CacheControl]?.contains("no-store") == true,
                "Expected Cache-Control: no-store header",
            )
        }

        // Additional raw IPv4-mapped IPv6 and NAT64 byte vectors
        val mapped127 = InetAddress.getByAddress(
            byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF.toByte(), 0xFF.toByte(), 127, 0, 0, 1)
        )
        val nat64 = InetAddress.getByAddress(
            byteArrayOf(0x00, 0x64, 0xFF.toByte(), 0x9B.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1)
        )
        val ipv4TranslatedLoopback = InetAddress.getByAddress(
            byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0xFF.toByte(), 0xFF.toByte(), 0, 0, 127, 0, 0, 1)
        )
        val ipv4TranslatedPublic = InetAddress.getByAddress(
            byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0xFF.toByte(), 0xFF.toByte(), 0, 0, 93.toByte(), 184.toByte(), 216.toByte(), 34)
        )
        assertFailsWith<IllegalArgumentException> { RevocationProxyService.validateIpForTesting(mapped127) }
        assertFailsWith<IllegalArgumentException> { RevocationProxyService.validateIpForTesting(nat64) }
        assertFailsWith<IllegalArgumentException> { RevocationProxyService.validateIpForTesting(ipv4TranslatedLoopback) }
        assertFailsWith<IllegalArgumentException> { RevocationProxyService.validateIpForTesting(ipv4TranslatedPublic) }

        // Header injection & invalid Accept rejected
        val badHeaders = listOf(
            RevocationFetchRequest(url = "https://public.example.com/list", accept = "text/html"),
            RevocationFetchRequest(
                url = "https://public.example.com/list",
                accept = "application/json, */*",
            ),
            RevocationFetchRequest(
                url = "https://public.example.com/list",
                accept = "application/json\r\nX-Injected: true",
            ),
            RevocationFetchRequest(
                url = "https://public.example.com/list",
                ifNoneMatch = "\"abc\"\nEvil: 1",
            ),
            RevocationFetchRequest(
                url = "https://public.example.com/list",
                ifModifiedSince = "Wed, 21 Oct 2015 07:28:00 GMT\r\n",
            ),
        )
        for (req in badHeaders) {
            val resp = client.post("/api/verifier/revocation-fetch") {
                contentType(ContentType.Application.Json)
                setBody(json.encodeToString(RevocationFetchRequest.serializer(), req))
            }
            assertEquals(HttpStatusCode.BadRequest, resp.status)
        }

        // Oversized request JSON rejected with 413 Payload Too Large
        val oversized = """{"url":"https://public.example.com/${"a".repeat(9000)}"}"""
        val tooLargeResp = client.post("/api/verifier/revocation-fetch") {
            contentType(ContentType.Application.Json)
            setBody(oversized)
        }
        assertEquals(HttpStatusCode.PayloadTooLarge, tooLargeResp.status)

        // CORS-simple Content-Type (text/plain) and missing Content-Type must fail with 415
        val textPlainResp = client.post("/api/verifier/revocation-fetch") {
            contentType(ContentType.Text.Plain)
            setBody("""{"url":"https://public.example.com/crl"}""")
        }
        assertEquals(HttpStatusCode.UnsupportedMediaType, textPlainResp.status)
        val noContentTypeResp = client.post("/api/verifier/revocation-fetch") {
            setBody("""{"url":"https://public.example.com/crl"}""")
        }
        assertEquals(HttpStatusCode.UnsupportedMediaType, noContentTypeResp.status)
    }

    @Test
    fun rateLimitingReturns429() = testApplication {
        val (store, readerCa) = testDeps()
        val service = RevocationProxyService(rateLimitPerMinute = 2)
        application {
            configureToolsRouting(
                store = store,
                readerCaService = readerCa,
                annexARelayService = AnnexARelayService(),
                enableSpaStatic = false,
                revocationProxyService = service,
            )
        }
        val reqBody = json.encodeToString(
            RevocationFetchRequest.serializer(),
            RevocationFetchRequest(url = "https://10.0.0.1/status"),
        )
        repeat(2) {
            val resp = client.post("/api/verifier/revocation-fetch") {
                contentType(ContentType.Application.Json)
                setBody(reqBody)
            }
            assertEquals(HttpStatusCode.BadRequest, resp.status)
        }
        val limited = client.post("/api/verifier/revocation-fetch") {
            contentType(ContentType.Application.Json)
            setBody(reqBody)
        }
        assertEquals(HttpStatusCode.TooManyRequests, limited.status)
    }

    @Test
    fun fetchesBinaryPayload304RedirectsAndRejectsUnsafeRedirectsAndOversizedBodies() = testApplication {
        val binaryPayload = byteArrayOf(0xD2.toByte(), 0x84.toByte(), 0x43, 0xA1.toByte(), 0x01, 0x26, 0x00, 0x01)
        val server = HttpServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
        val port = server.address.port
        var observedAccept: String? = null
        var observedAcceptEncoding: String? = null
        var observedIfNoneMatch: String? = null
        server.createContext("/status.cwt") { exchange ->
            observedAccept = exchange.requestHeaders.getFirst("Accept")
            observedAcceptEncoding = exchange.requestHeaders.getFirst("Accept-Encoding")
            observedIfNoneMatch = exchange.requestHeaders.getFirst("If-None-Match")
            if (observedIfNoneMatch == "\"v1\"") {
                exchange.responseHeaders.add("ETag", "\"v1\"")
                exchange.sendResponseHeaders(304, -1)
                exchange.close()
                return@createContext
            }
            exchange.responseHeaders.add("Content-Type", "application/statuslist+cwt")
            exchange.responseHeaders.add("ETag", "\"v1\"")
            exchange.responseHeaders.add("Last-Modified", "Wed, 21 Oct 2015 07:28:00 GMT")
            exchange.sendResponseHeaders(200, binaryPayload.size.toLong())
            exchange.responseBody.use { it.write(binaryPayload) }
        }
        server.createContext("/redirect-ok") { exchange ->
            exchange.responseHeaders.add("Location", "http://127.0.0.1:$port/status.cwt")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        server.createContext("/redirect-private") { exchange ->
            exchange.responseHeaders.add("Location", "https://10.0.0.1/secret")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        server.createContext("/redirect-loop") { exchange ->
            exchange.responseHeaders.add("Location", "/redirect-loop")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        server.createContext("/not-found") { exchange ->
            val errHtml = "<html>secret internal error</html>".toByteArray()
            exchange.responseHeaders.add("Content-Type", "text/html")
            exchange.sendResponseHeaders(404, errHtml.size.toLong())
            exchange.responseBody.use { it.write(errHtml) }
        }
        server.createContext("/too-big") { exchange ->
            val big = ByteArray(2048) { 0x41 }
            exchange.responseHeaders.add("Content-Type", "application/statuslist+jwt")
            exchange.sendResponseHeaders(200, big.size.toLong())
            exchange.responseBody.use { it.write(big) }
        }
        server.start()
        try {
            val (store, readerCa) = testDeps()
            val service = RevocationProxyService(
                maxResponseBytes = 1024,
                allowLoopbackHttpForTesting = true,
            )
            application {
                configureToolsRouting(
                    store = store,
                    readerCaService = readerCa,
                    annexARelayService = AnnexARelayService(),
                    enableSpaStatic = false,
                    revocationProxyService = service,
                )
            }

            // 1. Positive 200 fetch preserves binary payload & headers and forces Accept-Encoding: identity
            val okResp = client.post("/api/verifier/revocation-fetch") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        RevocationFetchRequest.serializer(),
                        RevocationFetchRequest(
                            url = "http://127.0.0.1:$port/status.cwt",
                            accept = "application/statuslist+cwt, application/statuslist+jwt;q=0.9",
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, okResp.status)
            assertTrue(okResp.headers[HttpHeaders.CacheControl]?.contains("no-store") == true)
            val okBody = json.decodeFromString(RevocationFetchResponse.serializer(), okResp.bodyAsText())
            assertEquals(200, okBody.status)
            assertEquals("application/statuslist+cwt", okBody.contentType)
            assertEquals("\"v1\"", okBody.etag)
            assertEquals("Wed, 21 Oct 2015 07:28:00 GMT", okBody.lastModified)
            assertContentEquals(binaryPayload, okBody.bodyBase64!!.fromBase64().toByteArray())
            assertEquals("application/statuslist+cwt, application/statuslist+jwt;q=0.9", observedAccept)
            assertEquals("identity", observedAcceptEncoding)

            // 2. Conditional 304 Not Modified returns null bodyBase64
            val notModResp = client.post("/api/verifier/revocation-fetch") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        RevocationFetchRequest.serializer(),
                        RevocationFetchRequest(
                            url = "http://127.0.0.1:$port/status.cwt",
                            ifNoneMatch = "\"v1\"",
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, notModResp.status)
            val notModBody = json.decodeFromString(RevocationFetchResponse.serializer(), notModResp.bodyAsText())
            assertEquals(304, notModBody.status)
            assertNull(notModBody.bodyBase64)
            assertEquals("\"v1\"", observedIfNoneMatch)

            // 3. Upstream 404 returns status=404 with null bodyBase64 (does not leak error body)
            val notFoundResp = client.post("/api/verifier/revocation-fetch") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        RevocationFetchRequest.serializer(),
                        RevocationFetchRequest(url = "http://127.0.0.1:$port/not-found"),
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, notFoundResp.status)
            val notFoundBody = json.decodeFromString(RevocationFetchResponse.serializer(), notFoundResp.bodyAsText())
            assertEquals(404, notFoundBody.status)
            assertNull(notFoundBody.bodyBase64)

            // 4. Safe loopback redirect succeeds, redirect to 10.0.0.1 & redirect loop fail with 400
            val redirectOk = client.post("/api/verifier/revocation-fetch") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        RevocationFetchRequest.serializer(),
                        RevocationFetchRequest(url = "http://127.0.0.1:$port/redirect-ok"),
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, redirectOk.status)
            val redirectOkBody = json.decodeFromString(RevocationFetchResponse.serializer(), redirectOk.bodyAsText())
            assertContentEquals(binaryPayload, redirectOkBody.bodyBase64!!.fromBase64().toByteArray())

            val redirectPrivate = client.post("/api/verifier/revocation-fetch") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        RevocationFetchRequest.serializer(),
                        RevocationFetchRequest(url = "http://127.0.0.1:$port/redirect-private"),
                    )
                )
            }
            assertEquals(HttpStatusCode.BadRequest, redirectPrivate.status)

            val redirectLoop = client.post("/api/verifier/revocation-fetch") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        RevocationFetchRequest.serializer(),
                        RevocationFetchRequest(url = "http://127.0.0.1:$port/redirect-loop"),
                    )
                )
            }
            assertEquals(HttpStatusCode.BadRequest, redirectLoop.status)

            // 5. Upstream response exceeding maxResponseBytes is rejected with 502 Bad Gateway
            val tooBig = client.post("/api/verifier/revocation-fetch") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        RevocationFetchRequest.serializer(),
                        RevocationFetchRequest(url = "http://127.0.0.1:$port/too-big"),
                    )
                )
            }
            assertEquals(HttpStatusCode.BadGateway, tooBig.status)
        } finally {
            server.stop(0)
        }
    }
}
