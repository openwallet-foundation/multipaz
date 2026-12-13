@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock

class HealthEndpointTest {

    @Test
    fun testHealthzReturnsBuildMetadataAndSecurityHeaders() = testApplication {
        val storage = EphemeralStorage(clock = Clock.System)
        val shortLinkStore = ShortLinkStore.create(storage = storage, clock = Clock.System)
        val readerCaService = ReaderCaService.create(
            storage = storage,
            dnsName = "tools.multipaz.org",
            clock = Clock.System,
            envProvider = { null },
        )
        val expectedBuildInfo = BuildInfo(
            version = "0.104.0-pre.1.abcdef12",
            gitSha = "0123456789abcdef0123456789abcdef01234567",
            builtAt = "2026-12-13T12:00:00Z",
        )

        application {
            configureToolsRouting(
                store = shortLinkStore,
                readerCaService = readerCaService,
                annexARelayService = AnnexARelayService(clock = Clock.System),
                trustedProxies = emptySet(),
                enableSpaStatic = false,
                buildInfo = expectedBuildInfo,
            )
        }

        val resp = client.get("/healthz")
        assertEquals(HttpStatusCode.OK, resp.status)
        assertTrue(resp.headers[HttpHeaders.ContentType]?.startsWith(ContentType.Application.Json.toString()) == true)
        assertEquals("nosniff", resp.headers["X-Content-Type-Options"])
        assertEquals("DENY", resp.headers["X-Frame-Options"])
        assertEquals("no-referrer", resp.headers["Referrer-Policy"])
        assertTrue(resp.headers["Content-Security-Policy"]?.contains("default-src 'self'") == true)
        assertEquals("no-store", resp.headers[HttpHeaders.CacheControl])
        assertEquals("no-cache", resp.headers[HttpHeaders.Pragma])

        val body = Json.decodeFromString(HealthResponse.serializer(), resp.bodyAsText())
        assertEquals("ok", body.status)
        assertEquals(expectedBuildInfo.version, body.version)
        assertEquals(expectedBuildInfo.gitSha, body.gitSha)
        assertEquals(expectedBuildInfo.builtAt, body.builtAt)
    }

    @Test
    fun testBuildInfoLoadReadsGeneratedResource() {
        val buildInfo = BuildInfo.load()
        assertTrue(buildInfo.version.isNotBlank())
        assertNotEquals("unknown", buildInfo.version)
        assertTrue(buildInfo.gitSha.matches(Regex("^[0-9a-f]{40}$")), "Unexpected gitSha: ${buildInfo.gitSha}")
        assertTrue(buildInfo.builtAt.isNotBlank())
        assertNotEquals("unknown", buildInfo.builtAt)
    }

    @Test
    fun testStaticAndShortLinkCacheControlHeaders() = testApplication {
        val storage = EphemeralStorage(clock = Clock.System)
        val shortLinkStore = ShortLinkStore.create(storage = storage, clock = Clock.System)
        val readerCaService = ReaderCaService.create(
            storage = storage,
            dnsName = "tools.multipaz.org",
            clock = Clock.System,
            envProvider = { null },
        )

        application {
            configureToolsRouting(
                store = shortLinkStore,
                readerCaService = readerCaService,
                annexARelayService = AnnexARelayService(clock = Clock.System),
                trustedProxies = emptySet(),
                enableSpaStatic = false,
            )
            routing {
                get("/") {
                    call.respondText("<html>ok</html>", ContentType.Text.Html)
                }
                get("/multipaz-tools.js") {
                    call.respondText("console.log('ok');", ContentType.Application.JavaScript)
                }
            }
        }

        val indexResp = client.get("/")
        assertEquals(HttpStatusCode.OK, indexResp.status)
        assertEquals("no-cache", indexResp.headers[HttpHeaders.CacheControl])

        val jsResp = client.get("/multipaz-tools.js")
        assertEquals(HttpStatusCode.OK, jsResp.status)
        assertEquals("no-cache", jsResp.headers[HttpHeaders.CacheControl])

        val noFollowClient = createClient { followRedirects = false }
        val shortResp = noFollowClient.get("/s/nonexistent")
        assertEquals(HttpStatusCode.Found, shortResp.status)
        assertNull(shortResp.headers[HttpHeaders.CacheControl])

        val annexResp = client.post("/api/annex-a/sessions") {
            setBody("{}")
        }
        assertEquals("no-store", annexResp.headers[HttpHeaders.CacheControl])
    }

    @Test
    fun testParseBindHostAndPortValidation() {
        assertEquals("0.0.0.0", parseBindHost(null))
        assertEquals("0.0.0.0", parseBindHost("   "))
        assertEquals("127.0.0.1", parseBindHost(" 127.0.0.1 "))

        assertEquals(8012, parseBindPort(null))
        assertEquals(8012, parseBindPort(""))
        assertEquals(8080, parseBindPort(" 8080 "))
        assertEquals(1, parseBindPort("1"))
        assertEquals(65535, parseBindPort("65535"))

        assertFailsWith<IllegalArgumentException> { parseBindPort("0") }
        assertFailsWith<IllegalArgumentException> { parseBindPort("65536") }
        assertFailsWith<IllegalArgumentException> { parseBindPort("abc") }
    }
}
