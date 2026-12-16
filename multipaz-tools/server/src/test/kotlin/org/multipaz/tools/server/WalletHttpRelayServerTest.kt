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
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.fromBase64
import org.multipaz.util.toBase64
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WalletHttpRelayServerTest {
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
    fun ssrfVectorsAndInvalidMethodsOrHeadersAreBlocked() = testApplication {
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
        val service = WalletHttpRelayService(dnsResolver = fakeDns)

        application {
            configureToolsRouting(
                store = store,
                readerCaService = readerCa,
                annexARelayService = AnnexARelayService(),
                enableSpaStatic = false,
                walletHttpRelayService = service,
            )
        }

        val blockedUrls = listOf(
            "http://public.example.com/request",
            "file:///etc/passwd",
            "ftp://public.example.com/request",
            "https://user:pass@public.example.com/request",
            "https://public.example.com/request#fragment",
            "https://public.example.com:8443/request",
            "https://127.0.0.1/request",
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
            val resp = client.post("/api/wallet/http-relay") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        WalletHttpRelayRequest.serializer(),
                        WalletHttpRelayRequest(method = "GET", url = url),
                    )
                )
            }
            assertEquals(HttpStatusCode.BadRequest, resp.status, "Expected 400 for blocked URL: $url")
            assertTrue(
                resp.headers[HttpHeaders.CacheControl]?.contains("no-store") == true,
                "Expected Cache-Control: no-store header",
            )
        }

        val badRequests = listOf(
            WalletHttpRelayRequest(method = "PUT", url = "https://public.example.com/resp"),
            WalletHttpRelayRequest(method = "DELETE", url = "https://public.example.com/resp"),
            WalletHttpRelayRequest(
                method = "GET",
                url = "https://public.example.com/req",
                bodyBase64 = "AQID",
            ),
            WalletHttpRelayRequest(
                method = "GET",
                url = "https://public.example.com/req",
                contentType = "application/cbor",
            ),
            WalletHttpRelayRequest(
                method = "POST",
                url = "https://public.example.com/resp",
                contentType = null,
                bodyBase64 = "AQID",
            ),
            WalletHttpRelayRequest(
                method = "POST",
                url = "https://public.example.com/resp",
                contentType = "application/json",
                bodyBase64 = "e30=",
            ),
            WalletHttpRelayRequest(
                method = "POST",
                url = "https://public.example.com/resp",
                contentType = "multipart/form-data; boundary=xyz",
                bodyBase64 = "AQID",
            ),
            WalletHttpRelayRequest(
                method = "POST",
                url = "https://public.example.com/resp",
                contentType = "application/cbor",
                bodyBase64 = null,
            ),
            WalletHttpRelayRequest(
                method = "POST",
                url = "https://public.example.com/resp",
                contentType = "application/cbor",
                bodyBase64 = "not valid base64!!",
            ),
            WalletHttpRelayRequest(
                method = "POST",
                url = "https://public.example.com/resp",
                contentType = "application/cbor",
                bodyBase64 = "AQI D",
            ),
            WalletHttpRelayRequest(
                method = "GET",
                url = "https://public.example.com/req",
                accept = "text/html",
            ),
            WalletHttpRelayRequest(
                method = "GET",
                url = "https://public.example.com/req",
                accept = "application/json\r\nX-Injected: true",
            ),
            WalletHttpRelayRequest(
                method = "POST",
                url = "https://public.example.com/resp",
                contentType = "application/cbor\r\nX-Injected: true",
                bodyBase64 = "AQID",
            ),
        )
        for (req in badRequests) {
            val resp = client.post("/api/wallet/http-relay") {
                contentType(ContentType.Application.Json)
                setBody(json.encodeToString(WalletHttpRelayRequest.serializer(), req))
            }
            assertEquals(HttpStatusCode.BadRequest, resp.status, "Expected 400 for bad request: $req")
        }

        // Oversized outer JSON payload rejected with 413 Payload Too Large
        val oversizedJson = """{"method":"GET","url":"https://public.example.com/${"a".repeat(WalletHttpRelayService.MAX_REQUEST_JSON_BYTES)}"}"""
        val tooLargeResp = client.post("/api/wallet/http-relay") {
            contentType(ContentType.Application.Json)
            setBody(oversizedJson)
        }
        assertEquals(HttpStatusCode.PayloadTooLarge, tooLargeResp.status)

        // CORS-simple Content-Type (e.g. text/plain) and missing Content-Type must fail with 415
        val textPlainResp = client.post("/api/wallet/http-relay") {
            contentType(ContentType.Text.Plain)
            setBody("""{"method":"GET","url":"https://public.example.com/req"}""")
        }
        assertEquals(HttpStatusCode.UnsupportedMediaType, textPlainResp.status)
        val noContentTypeResp = client.post("/api/wallet/http-relay") {
            setBody("""{"method":"GET","url":"https://public.example.com/req"}""")
        }
        assertEquals(HttpStatusCode.UnsupportedMediaType, noContentTypeResp.status)
    }

    @Test
    fun rateLimitingReturns429() = testApplication {
        val (store, readerCa) = testDeps()
        val service = WalletHttpRelayService(rateLimitPerMinute = 2)
        application {
            configureToolsRouting(
                store = store,
                readerCaService = readerCa,
                annexARelayService = AnnexARelayService(),
                enableSpaStatic = false,
                walletHttpRelayService = service,
            )
        }
        val reqBody = json.encodeToString(
            WalletHttpRelayRequest.serializer(),
            WalletHttpRelayRequest(method = "GET", url = "https://10.0.0.1/req"),
        )
        repeat(2) {
            val resp = client.post("/api/wallet/http-relay") {
                contentType(ContentType.Application.Json)
                setBody(reqBody)
            }
            assertEquals(HttpStatusCode.BadRequest, resp.status)
        }
        val limited = client.post("/api/wallet/http-relay") {
            contentType(ContentType.Application.Json)
            setBody(reqBody)
        }
        assertEquals(HttpStatusCode.TooManyRequests, limited.status)
    }

    @Test
    fun relaysGetPostDoesNotFollowRedirectsAndBoundsPayloads() = testApplication {
        val server = HttpServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
        val port = server.address.port
        val secretTargetHits = AtomicInteger(0)
        val cborRequestEcho = AtomicInteger(0)

        server.createContext("/request-jwt") { exchange ->
            assertEquals("GET", exchange.requestMethod)
            assertEquals("identity", exchange.requestHeaders.getFirst("Accept-Encoding"))
            assertEquals("application/oauth-authz-req+jwt", exchange.requestHeaders.getFirst("Accept"))
            assertNull(exchange.requestHeaders.getFirst("Cookie"))
            val jwt = "eyJhbGciOiJFUzI1NiJ9.eyJub25jZSI6IjEyMyJ9.sig".toByteArray()
            exchange.responseHeaders.add("Content-Type", "application/oauth-authz-req+jwt")
            exchange.responseHeaders.add("Set-Cookie", "session=secret-cookie; HttpOnly")
            exchange.sendResponseHeaders(200, jwt.size.toLong())
            exchange.responseBody.use { it.write(jwt) }
        }
        server.createContext("/direct-post") { exchange ->
            assertEquals("POST", exchange.requestMethod)
            assertEquals("application/x-www-form-urlencoded; charset=UTF-8", exchange.requestHeaders.getFirst("Content-Type"))
            val body = exchange.requestBody.readAllBytes().decodeToString()
            assertTrue(body.contains("response=eyJ"))
            val reply = """{"redirect_uri":"https://rp.example/cb"}""".toByteArray()
            exchange.responseHeaders.add("Content-Type", "application/json")
            exchange.sendResponseHeaders(200, reply.size.toLong())
            exchange.responseBody.use { it.write(reply) }
        }
        server.createContext("/annex-a") { exchange ->
            assertEquals("POST", exchange.requestMethod)
            assertEquals("application/cbor", exchange.requestHeaders.getFirst("Content-Type"))
            val reqBytes = exchange.requestBody.readAllBytes()
            cborRequestEcho.set(reqBytes.size)
            val respBytes = byteArrayOf(0xA1.toByte(), 0x61, 0x61, 0x01) + reqBytes
            exchange.responseHeaders.add("Content-Type", "application/cbor")
            exchange.sendResponseHeaders(200, respBytes.size.toLong())
            exchange.responseBody.use { it.write(respBytes) }
        }
        server.createContext("/redirect") { exchange ->
            exchange.responseHeaders.add("Location", "http://127.0.0.1:$port/secret-target")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
        }
        server.createContext("/secret-target") { exchange ->
            secretTargetHits.incrementAndGet()
            exchange.sendResponseHeaders(200, -1)
            exchange.close()
        }
        server.createContext("/too-big") { exchange ->
            val big = ByteArray(2048) { 0x42 }
            exchange.responseHeaders.add("Content-Type", "application/json")
            exchange.sendResponseHeaders(200, big.size.toLong())
            exchange.responseBody.use { it.write(big) }
        }
        server.start()
        try {
            val (store, readerCa) = testDeps()
            val service = WalletHttpRelayService(
                maxPostBodyBytes = 512,
                maxResponseBytes = 1024,
                allowLoopbackHttpForTesting = true,
            )
            application {
                configureToolsRouting(
                    store = store,
                    readerCaService = readerCa,
                    annexARelayService = AnnexARelayService(),
                    enableSpaStatic = false,
                    walletHttpRelayService = service,
                )
            }

            // 1. GET Request Object JWT
            val getResp = client.post("/api/wallet/http-relay") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        WalletHttpRelayRequest.serializer(),
                        WalletHttpRelayRequest(
                            method = "GET",
                            url = "http://127.0.0.1:$port/request-jwt",
                            accept = "application/oauth-authz-req+jwt",
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, getResp.status)
            assertTrue(getResp.headers[HttpHeaders.CacheControl]?.contains("no-store") == true)
            val getText = getResp.bodyAsText()
            assertTrue("secret-cookie" !in getText)
            val getParsed = json.decodeFromString(WalletHttpRelayResponse.serializer(), getText)
            assertEquals(200, getParsed.status)
            assertEquals("application/oauth-authz-req+jwt", getParsed.contentType)
            assertEquals(
                "eyJhbGciOiJFUzI1NiJ9.eyJub25jZSI6IjEyMyJ9.sig",
                getParsed.bodyBase64!!.fromBase64().decodeToString(),
            )

            // 2. POST form-urlencoded (OpenID4VP direct_post / direct_post.jwt)
            val formBytes = "response=eyJabc&state=xyz".encodeToByteString()
            val postFormResp = client.post("/api/wallet/http-relay") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        WalletHttpRelayRequest.serializer(),
                        WalletHttpRelayRequest(
                            method = "POST",
                            url = "http://127.0.0.1:$port/direct-post",
                            accept = "application/json",
                            contentType = "application/x-www-form-urlencoded; charset=UTF-8",
                            bodyBase64 = formBytes.toBase64(),
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, postFormResp.status)
            val formParsed = json.decodeFromString(WalletHttpRelayResponse.serializer(), postFormResp.bodyAsText())
            assertEquals(200, formParsed.status)
            assertEquals("application/json", formParsed.contentType)
            assertEquals("""{"redirect_uri":"https://rp.example/cb"}""", formParsed.bodyBase64!!.fromBase64().decodeToString())

            // 3. POST binary CBOR (Annex A)
            val cborIn = byteArrayOf(0x01, 0x02, 0x03, 0x04)
            val postCborResp = client.post("/api/wallet/http-relay") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        WalletHttpRelayRequest.serializer(),
                        WalletHttpRelayRequest(
                            method = "POST",
                            url = "http://127.0.0.1:$port/annex-a",
                            accept = "application/cbor",
                            contentType = "application/cbor",
                            bodyBase64 = ByteString(cborIn).toBase64(),
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, postCborResp.status)
            assertEquals(4, cborRequestEcho.get())
            val cborParsed = json.decodeFromString(WalletHttpRelayResponse.serializer(), postCborResp.bodyAsText())
            assertEquals(200, cborParsed.status)
            assertEquals("application/cbor", cborParsed.contentType)
            assertContentEquals(
                byteArrayOf(0xA1.toByte(), 0x61, 0x61, 0x01) + cborIn,
                cborParsed.bodyBase64!!.fromBase64().toByteArray(),
            )

            // 4. 302 Redirect is NOT followed
            val redirectResp = client.post("/api/wallet/http-relay") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        WalletHttpRelayRequest.serializer(),
                        WalletHttpRelayRequest(
                            method = "GET",
                            url = "http://127.0.0.1:$port/redirect",
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, redirectResp.status)
            val redirectParsed = json.decodeFromString(WalletHttpRelayResponse.serializer(), redirectResp.bodyAsText())
            assertEquals(302, redirectParsed.status)
            assertEquals(0, secretTargetHits.get())

            // 5. Decoded POST body exceeding maxPostBodyBytes is rejected with 400
            val oversizedPostBody = ByteArray(513) { 0x07 }
            val oversizedPostResp = client.post("/api/wallet/http-relay") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        WalletHttpRelayRequest.serializer(),
                        WalletHttpRelayRequest(
                            method = "POST",
                            url = "http://127.0.0.1:$port/annex-a",
                            contentType = "application/cbor",
                            bodyBase64 = ByteString(oversizedPostBody).toBase64(),
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.BadRequest, oversizedPostResp.status)

            // 6. Upstream response exceeding maxResponseBytes is rejected with 502
            val tooBigResp = client.post("/api/wallet/http-relay") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        WalletHttpRelayRequest.serializer(),
                        WalletHttpRelayRequest(
                            method = "GET",
                            url = "http://127.0.0.1:$port/too-big",
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.BadGateway, tooBigResp.status)
        } finally {
            server.stop(0)
        }
    }
}
