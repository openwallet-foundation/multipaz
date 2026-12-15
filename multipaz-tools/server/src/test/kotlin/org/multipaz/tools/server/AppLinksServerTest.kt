@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.storage.ephemeral.EphemeralStorage
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Locale
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Clock

class AppLinksServerTest {

    private val expectedTestAppDevKeySha256 =
        "9F:DE:77:EF:62:E3:6D:79:21:10:18:CF:B2:5B:C9:27:DB:16:C4:29:3B:AE:F1:4C:37:90:2C:7A:C5:73:01:5A"

    private fun resolveTestAppDevKeystore(): Path {
        val candidates = listOf(
            Paths.get("samples/testapp/devkey.keystore"),
            Paths.get("../../samples/testapp/devkey.keystore"),
        )
        return candidates.firstOrNull { Files.isRegularFile(it) }
            ?: error("Unable to locate samples/testapp/devkey.keystore from ${Paths.get("").toAbsolutePath()}")
    }

    private fun readKeystoreSha256(keystorePath: Path): String {
        val ks = KeyStore.getInstance("PKCS12")
        Files.newInputStream(keystorePath).use { input ->
            ks.load(input, "devkey".toCharArray())
        }
        val cert = ks.getCertificate("devkey-alias")
            ?: error("Missing alias 'devkey-alias' in $keystorePath")
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        return digest.joinToString(":") { b -> "%02X".format(Locale.ROOT, b.toInt() and 0xFF) }
    }

    @Test
    fun defaultBundledConfigMatchesTestAppDevKeystoreAndServesEndpoints() = testApplication {
        val keystoreSha256 = readKeystoreSha256(resolveTestAppDevKeystore())
        assertEquals(expectedTestAppDevKey256(), keystoreSha256)

        val service = AppLinksService.createDefault(
            envProvider = { null },
            defaultFilePath = "/nonexistent/applinks.json",
        )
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
                appLinksService = service,
            )
            routing {
                // Verify App Links routes win over any catch-all fallback route.
                get("/{...}") {
                    call.respondText("SPA fallback", ContentType.Text.Html, HttpStatusCode.OK)
                }
            }
        }

        val assetLinksResp = client.get("/.well-known/assetlinks.json")
        assertEquals(HttpStatusCode.OK, assetLinksResp.status)
        assertTrue(assetLinksResp.headers[HttpHeaders.ContentType]?.startsWith(ContentType.Application.Json.toString()) == true)
        assertEquals("no-cache", assetLinksResp.headers[HttpHeaders.CacheControl])
        assertEquals("nosniff", assetLinksResp.headers["X-Content-Type-Options"])
        assertEquals("DENY", assetLinksResp.headers["X-Frame-Options"])

        val assetLinksArray = Json.parseToJsonElement(assetLinksResp.bodyAsText()).jsonArray
        assertEquals(2, assetLinksArray.size)
        val byPackage = assetLinksArray.associateBy {
            it.jsonObject["target"]!!.jsonObject["package_name"]!!.jsonPrimitive.content
        }
        assertEquals(setOf("org.multipaz.testapp", "org.multipaz.testapp.red"), byPackage.keys)
        for (pkg in byPackage.keys) {
            val entry = byPackage[pkg]!!.jsonObject
            assertEquals(
                listOf("delegate_permission/common.handle_all_urls"),
                entry["relation"]!!.jsonArray.map { it.jsonPrimitive.content },
            )
            val target = entry["target"]!!.jsonObject
            assertEquals("android_app", target["namespace"]!!.jsonPrimitive.content)
            assertEquals(
                listOf(keystoreSha256),
                target["sha256_cert_fingerprints"]!!.jsonArray.map { it.jsonPrimitive.content },
            )
        }

        val aasaResp = client.get("/.well-known/apple-app-site-association")
        assertEquals(HttpStatusCode.OK, aasaResp.status)
        assertTrue(aasaResp.headers[HttpHeaders.ContentType]?.startsWith(ContentType.Application.Json.toString()) == true)
        assertEquals("no-cache", aasaResp.headers[HttpHeaders.CacheControl])
        val aasaObj = Json.parseToJsonElement(aasaResp.bodyAsText()).jsonObject
        val expectedAppIds = listOf(
            "VKE2G3K56V.org.multipaz.testapp",
            "74HWMG89B3.com.sorotokin.multipaz.testapp",
            "YW5ANF5L9G.org.multipaz.testapp.koukarine2",
        )
        val details = aasaObj["applinks"]!!.jsonObject["details"]!!.jsonArray.single().jsonObject
        assertEquals(expectedAppIds, details["appIDs"]!!.jsonArray.map { it.jsonPrimitive.content })
        assertEquals(
            listOf("/redirect/", "/redirect/*", "/landing/", "/landing/*"),
            details["components"]!!.jsonArray.map { it.jsonObject["/"]!!.jsonPrimitive.content },
        )
        assertEquals(
            expectedAppIds,
            aasaObj["webcredentials"]!!.jsonObject["apps"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
    }

    private fun expectedTestAppDevKey256(): String = expectedTestAppDevKeySha256

    @Test
    fun redirectAndLandingFallbackPagesDoNotCacheOrReflectQueryParams() = testApplication {
        val service = AppLinksService.createDefault(
            envProvider = { null },
            defaultFilePath = "/nonexistent/applinks.json",
        )
        application {
            configureAppLinksRouting(appLinksService = service)
        }

        val paths = listOf(
            "/redirect?code=SENSITIVE_CODE_1&state=SENSITIVE_STATE_1",
            "/redirect/?code=SENSITIVE_CODE_2&state=SENSITIVE_STATE_2",
            "/redirect/org.multipaz.testapp/?code=SENSITIVE_CODE_3&state=SENSITIVE_STATE_3",
            "/redirect/org.multipaz.testapp.red/?code=SENSITIVE_CODE_4&state=SENSITIVE_STATE_4",
            "/landing?code=SENSITIVE_CODE_5&state=SENSITIVE_STATE_5",
            "/landing/?code=SENSITIVE_CODE_6&state=SENSITIVE_STATE_6",
            "/landing/extra?code=SENSITIVE_CODE_7&state=SENSITIVE_STATE_7",
        )
        for (path in paths) {
            val resp = client.get(path)
            assertEquals(HttpStatusCode.OK, resp.status, "Failed for $path")
            assertTrue(resp.headers[HttpHeaders.ContentType]?.startsWith(ContentType.Text.Html.toString()) == true)
            assertEquals("no-store", resp.headers[HttpHeaders.CacheControl], "Expected no-store for $path")
            assertEquals("no-cache", resp.headers[HttpHeaders.Pragma], "Expected no-cache for $path")
            assertEquals("nosniff", resp.headers["X-Content-Type-Options"])
            assertEquals("DENY", resp.headers["X-Frame-Options"])
            assertEquals("no-referrer", resp.headers["Referrer-Policy"])
            assertTrue(resp.headers["Content-Security-Policy"]?.contains("default-src 'self'") == true)

            val body = resp.bodyAsText()
            assertTrue(body.contains("Multipaz App Link Redirect"))
            assertFalse(body.contains("SENSITIVE_CODE"), "Query param leaked into body for $path")
            assertFalse(body.contains("SENSITIVE_STATE"), "Query param leaked into body for $path")
        }
    }

    @Test
    fun emitsSeparateAssetLinksEntriesForMultipleFingerprintsAndHonorsPrecedence() {
        val tempDir = Files.createTempDirectory("applinks-test")
        try {
            val defaultFile = tempDir.resolve("default.json")
            val envFile = tempDir.resolve("env.json")

            val fp1Lower = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"
            val fp2Upper = "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00"

            Files.writeString(
                defaultFile,
                """
                {
                  "android": [
                    {
                      "package_name": "org.example.default",
                      "sha256_cert_fingerprints": ["$fp1Lower", "$fp2Upper", "$fp1Lower"]
                    }
                  ],
                  "ios": {
                    "app_ids": ["ABCDE12345.org.example.default"],
                    "paths": ["/redirect/"]
                  }
                }
                """.trimIndent(),
            )
            Files.writeString(
                envFile,
                """
                {
                  "android": [
                    {
                      "package_name": "org.example.env",
                      "sha256_cert_fingerprints": ["$fp2Upper"]
                    }
                  ],
                  "ios": {
                    "app_ids": ["ZYXWV98765.org.example.env"],
                    "paths": ["/redirect/*", "/landing/*"]
                  }
                }
                """.trimIndent(),
            )

            // 1. Default file beats bundled resource when env var is unset.
            val fromDefaultFile = AppLinksService.createDefault(
                envProvider = { null },
                defaultFilePath = defaultFile.toString(),
            )
            val defaultArray = Json.parseToJsonElement(fromDefaultFile.assetLinksJson).jsonArray
            // Deduplicated and emitted as 2 distinct single-fingerprint Digital Asset Links entries.
            assertEquals(2, defaultArray.size)
            assertEquals(
                listOf(fp1Lower.uppercase(Locale.ROOT), fp2Upper),
                defaultArray.map {
                    val fps = it.jsonObject["target"]!!.jsonObject["sha256_cert_fingerprints"]!!.jsonArray
                    assertEquals(1, fps.size)
                    fps.single().jsonPrimitive.content
                },
            )

            // 2. Env var overrides default file.
            val fromEnvFile = AppLinksService.createDefault(
                envProvider = { name -> if (name == AppLinksService.ENV_VAR_NAME) envFile.toString() else null },
                defaultFilePath = defaultFile.toString(),
            )
            assertEquals("org.example.env", fromEnvFile.androidEntries.single().packageName)
            assertEquals(listOf("ZYXWV98765.org.example.env"), fromEnvFile.iosConfig.appIds)

            // 3. Missing env file fails fast.
            assertFailsWith<IllegalStateException> {
                AppLinksService.createDefault(
                    envProvider = { name ->
                        if (name == AppLinksService.ENV_VAR_NAME) tempDir.resolve("missing.json").toString() else null
                    },
                    defaultFilePath = defaultFile.toString(),
                )
            }
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun rejectsMalformedOrUnsafeConfigurations() {
        val validFp = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"

        val invalidConfigs = listOf(
            // Not an object
            "[]",
            // Invalid package name (single label)
            """{"android":[{"package_name":"single","sha256_cert_fingerprints":["$validFp"]}],"ios":{"app_ids":["ABCDE12345.org.example"],"paths":["/redirect/"]}}""",
            // Empty fingerprint list
            """{"android":[{"package_name":"org.example.app","sha256_cert_fingerprints":[]}],"ios":{"app_ids":["ABCDE12345.org.example"],"paths":["/redirect/"]}}""",
            // Truncated SHA-256 fingerprint
            """{"android":[{"package_name":"org.example.app","sha256_cert_fingerprints":["00:11:22"]}],"ios":{"app_ids":["ABCDE12345.org.example"],"paths":["/redirect/"]}}""",
            // Invalid iOS app ID (team ID wrong length)
            """{"android":[],"ios":{"app_ids":["SHORT.org.example"],"paths":["/redirect/"]}}""",
            // Path traversal segment in iOS path
            """{"android":[],"ios":{"app_ids":["ABCDE12345.org.example"],"paths":["/redirect/../secret"]}}""",
            // Query character in iOS path
            """{"android":[],"ios":{"app_ids":["ABCDE12345.org.example"],"paths":["/redirect/?a=b"]}}""",
            // Non-empty app_ids with empty paths
            """{"android":[],"ios":{"app_ids":["ABCDE12345.org.example"],"paths":[]}}""",
        )

        for (badJson in invalidConfigs) {
            assertFailsWith<IllegalArgumentException>("Expected failure for $badJson") {
                AppLinksService.fromJson(badJson)
            }
        }

        // Oversized payload fails fast
        val oversized = "{${" ".repeat(AppLinksService.MAX_JSON_CHARS + 16)}}"
        assertFailsWith<IllegalArgumentException> {
            AppLinksService.fromJson(oversized)
        }
    }
}
