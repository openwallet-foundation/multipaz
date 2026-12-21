@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import org.multipaz.issuer.openid4vci.IssuanceSessionStore
import org.multipaz.issuer.openid4vci.IssuerNonceStore

import io.ktor.client.request.delete
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.put
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.tools.server.ShortLinkStore
import org.multipaz.tools.server.admin.AdminAuthService
import org.multipaz.tools.server.admin.AdminStatusDto
import org.multipaz.tools.server.admin.configureAdminEndpoints
import org.multipaz.util.toBase64
import java.nio.file.Files
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class ServerAdminWalletsTest {

    private val json = Json { ignoreUnknownKeys = true }

    private suspend fun makeSelfSignedCert(cn: String): X509Cert {
        val now = Clock.System.now()
        val priv = Crypto.createEcPrivateKey(EcCurve.P256)
        return X509Cert.Builder(
            publicKey = priv.publicKey,
            signingKey = AsymmetricKey.anonymous(priv, Algorithm.ESP256),
            serialNumber = ASN1Integer.fromRandom(64),
            subject = X500Name.fromName("CN=$cn,O=Test,C=US"),
            issuer = X500Name.fromName("CN=$cn,O=Test,C=US"),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        ).includeSubjectKeyIdentifier().build()
    }

    private fun withTempDb(block: suspend (dbPath: String) -> Unit) = runTest {
        val dir = Files.createTempDirectory("multipaz-admin-test")
        val dbPath = dir.resolve("issuer.db").toString()
        try {
            block(dbPath)
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    private fun extractSessionCookie(setCookieHeader: String?): String {
        assertNotNull(setCookieHeader, "Expected Set-Cookie header")
        assertTrue(setCookieHeader.contains("HttpOnly", ignoreCase = true), "Cookie must be HttpOnly")
        assertTrue(setCookieHeader.contains("SameSite=Strict", ignoreCase = true), "Cookie must be SameSite=Strict")
        return setCookieHeader.substringBefore(';')
    }

    @Test
    fun adminDisabledWhenPasswordUnset() = withTempDb { dbPath ->
        val storage = openIssuerDatabase(dbPath)
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets = TrustedWalletStore.create(storage)
        val sor = SystemOfRecordStore.create(storage)
        val auth = AdminAuthService(keys, adminPassword = null)
        try {
            testApplication {
                application {
                    routing {
                        configureAdminEndpoints(auth, wallets, sor, emptySet())
                    }
                }
                val statusResp = client.get("/api/admin/status")
                assertEquals(HttpStatusCode.OK, statusResp.status)
                val status = json.decodeFromString(AdminStatusDto.serializer(), statusResp.bodyAsText())
                assertFalse(status.enabled)
                assertFalse(status.authenticated)

                val loginResp = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"anything"}""")
                }
                assertEquals(HttpStatusCode.ServiceUnavailable, loginResp.status)
            }
        } finally {
            auth.close()
            keys.close()
        }
    }

    @Test
    fun loginRateLimitingCsrfAndCookieProtection() = withTempDb { dbPath ->
        val storage = openIssuerDatabase(dbPath)
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets = TrustedWalletStore.create(storage)
        val sor = SystemOfRecordStore.create(storage)
        val auth = AdminAuthService(keys, adminPassword = "super-secret-password")
        try {
            testApplication {
                application {
                    routing {
                        configureAdminEndpoints(auth, wallets, sor, emptySet())
                    }
                }
                // Missing CSRF header -> 403.
                val noCsrf = client.post("/api/admin/login") {
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"super-secret-password"}""")
                }
                assertEquals(HttpStatusCode.Forbidden, noCsrf.status)

                // Unauthenticated GET /api/admin/wallets -> 401.
                assertEquals(HttpStatusCode.Unauthorized, client.get("/api/admin/wallets").status)

                // 5 wrong password attempts -> 401 each; 6th -> 429.
                repeat(AdminAuthService.MAX_FAILED_ATTEMPTS) {
                    val r = client.post("/api/admin/login") {
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                        contentType(ContentType.Application.Json)
                        setBody("""{"password":"wrong"}""")
                    }
                    assertEquals(HttpStatusCode.Unauthorized, r.status)
                }
                val rateLimited = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"super-secret-password"}""")
                }
                assertEquals(HttpStatusCode.TooManyRequests, rateLimited.status)
            }
        } finally {
            auth.close()
            keys.close()
        }
    }

    @Test
    fun walletCrudValidationPersistencePublicReflectionAndLogout() = withTempDb { dbPath ->
        val walletCert1 = makeSelfSignedCert("Wallet 1 Attestation").toPem()
        val keyCert1 = makeSelfSignedCert("Wallet 1 Key").toPem()
        val walletCert2 = makeSelfSignedCert("Wallet 2 Attestation").toPem()

        val storage1 = openIssuerDatabase(dbPath)
        val keys1 = IssuerKeyService.create(storage1, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets1 = TrustedWalletStore.create(storage1, defaultResourcePath = null)
        val sor1 = SystemOfRecordStore.create(storage1)
        val sessions1 = IssuanceSessionStore.create(storage1)
        val nonces1 = IssuerNonceStore()
        val service1 = OpenId4VciService("https://tools.multipaz.org/issuer", keys1, wallets1, sor1, sessions1, nonces1)
        val auth1 = AdminAuthService(keys1, adminPassword = "admin-pw")

        try {
            testApplication {
                application {
                    routing {
                        configureAdminEndpoints(auth1, wallets1, sor1, emptySet())
                        configureIssuerEndpoints(service1)
                    }
                }
                val loginResp = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"admin-pw"}""")
                }
                assertEquals(HttpStatusCode.OK, loginResp.status)
                val cookie = extractSessionCookie(loginResp.headers[HttpHeaders.SetCookie])

                // Missing CSRF header on POST /api/admin/wallets -> 403.
                val missingCsrf = client.post("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("name", "Test Wallet")
                            put("wallet_attestation_cert_pem", walletCert1)
                            put("key_attestation_cert_pem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.Forbidden, missingCsrf.status)

                // Reject private key PEM -> 400.
                val privKeyPayload = client.post("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("name", "Bad Wallet")
                            put("wallet_attestation_cert_pem", "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----")
                            put("key_attestation_cert_pem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.BadRequest, privKeyPayload.status)

                // Reject malformed PEM -> 400.
                val malformedPayload = client.post("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("name", "Bad Wallet 2")
                            put("wallet_attestation_cert_pem", "not a pem cert")
                            put("key_attestation_cert_pem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.BadRequest, malformedPayload.status)

                // Create wallet -> 201 (include '+' to ensure route params are not double-URL-decoded).
                val createResp = client.post("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("name", "My+Wallet")
                            put("wallet_attestation_cert_pem", walletCert1)
                            put("key_attestation_cert_pem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.Created, createResp.status)

                // Duplicate name (case-insensitive) -> 409.
                val dupResp = client.post("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("name", "my+wallet")
                            put("wallet_attestation_cert_pem", walletCert1)
                            put("key_attestation_cert_pem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.Conflict, dupResp.status)

                // Reflected publicly in GET /api/issuer/info.
                val infoResp = client.get("/api/issuer/info")
                assertEquals(HttpStatusCode.OK, infoResp.status)
                val info = json.decodeFromString(IssuerInfoDto.serializer(), infoResp.bodyAsText())
                assertEquals(listOf("My+Wallet"), info.wallets.map { it.name })

                // Rename + rotate cert via PUT -> 200.
                val encodedName = URLEncoder.encode("My+Wallet", Charsets.UTF_8).replace("+", "%20")
                val putResp = client.put("/api/admin/wallets/$encodedName") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("new_name", "Renamed Wallet")
                            put("wallet_attestation_cert_pem", walletCert2)
                            put("key_attestation_cert_pem", keyCert1)
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.OK, putResp.status)

                // Verify list reflects rename.
                val listResp = client.get("/api/admin/wallets") {
                    header(HttpHeaders.Cookie, cookie)
                }
                val list = json.decodeFromString(ListSerializer(TrustedWalletDto.serializer()), listResp.bodyAsText())
                assertEquals(listOf("Renamed Wallet"), list.map { it.name })

                // Logout revokes cookie immediately.
                val logoutResp = client.post("/api/admin/logout") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.NoContent, logoutResp.status)
                assertEquals(
                    HttpStatusCode.Unauthorized,
                    client.get("/api/admin/wallets") { header(HttpHeaders.Cookie, cookie) }.status,
                )
            }
        } finally {
            auth1.close()
            keys1.close()
        }

        // Reopen SQLite database and confirm persistence of Renamed Wallet.
        val storage2 = openIssuerDatabase(dbPath)
        val wallets2 = TrustedWalletStore.create(storage2, defaultResourcePath = null)
        val sor2 = SystemOfRecordStore.create(storage2)
        assertEquals(listOf("Renamed Wallet"), wallets2.listWallets().map { it.name })

        // Delete wallet and confirm removal.
        val keys2 = IssuerKeyService.create(storage2, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val auth2 = AdminAuthService(keys2, adminPassword = "admin-pw")
        try {
            testApplication {
                application {
                    routing {
                        configureAdminEndpoints(auth2, wallets2, sor2, emptySet())
                    }
                }
                val login = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"admin-pw"}""")
                }
                val cookie = extractSessionCookie(login.headers[HttpHeaders.SetCookie])
                val encodedRenamed = URLEncoder.encode("Renamed Wallet", Charsets.UTF_8).replace("+", "%20")
                val delResp = client.delete("/api/admin/wallets/$encodedRenamed") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.NoContent, delResp.status)
                assertTrue(wallets2.listWallets().isEmpty())

                val status = json.parseToJsonElement(client.get("/api/admin/status") {
                    header(HttpHeaders.Cookie, cookie)
                }.bodyAsText()).jsonObject
                assertTrue(status["authenticated"]!!.jsonPrimitive.boolean)
            }
        } finally {
            auth2.close()
            keys2.close()
        }
        assertFalse(ShortLinkStore.isValidShortLinkPath("/admin"))
        assertFalse(ShortLinkStore.isValidShortLinkPath("/admin/wallets"))
        assertFalse(ShortLinkStore.isValidShortLinkPath("/issuer/authorize"))
        assertFalse(ShortLinkStore.isValidShortLinkPath("/issuer/authorize?request_uri=abc"))
        assertTrue(ShortLinkStore.isValidShortLinkPath("/issuer"))
    }

    @Test
    fun systemOfRecordAdminCrudValidationAndSeedUpgradeTest() = withTempDb { dbPath ->
        val samplePortraitB64 = kotlinx.io.bytestring.ByteString(
            SystemOfRecordStore::class.java.getResourceAsStream("/issuer/identities/dorothy_vance.jpg")!!.readAllBytes()
        ).toBase64()
        val sampleSigB64 = kotlinx.io.bytestring.ByteString(
            SystemOfRecordStore::class.java.getResourceAsStream("/issuer/identities/signature_dorothy_vance.jpg")!!.readAllBytes()
        ).toBase64()
        val altSigB64 = kotlinx.io.bytestring.ByteString(
            SystemOfRecordStore::class.java.getResourceAsStream("/issuer/identities/signature_maya_chen.jpg")!!.readAllBytes()
        ).toBase64()

        // First pass: verify 503 when disabled and simulate a legacy built-in row missing signatureResource.
        val storage = openIssuerDatabase(dbPath)
        val keys0 = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets0 = TrustedWalletStore.create(storage)
        val sor0 = SystemOfRecordStore.create(storage)
        val disabledAuth = AdminAuthService(keys0, adminPassword = null)
        try {
            testApplication {
                application {
                    routing { configureAdminEndpoints(disabledAuth, wallets0, sor0, emptySet()) }
                }
                assertEquals(HttpStatusCode.ServiceUnavailable, client.get("/api/admin/identities").status)
            }
            val staleDorothy = sor0.getIdentity("dorothy_vance")!!.copy(
                portraitResource = "female_sample.jpg",
                signatureResource = null,
            )
            sor0.putIdentity(staleDorothy)
        } finally {
            disabledAuth.close()
            keys0.close()
        }

        // Reload fresh SystemOfRecordStore: built-in seed sync must restore dorothy_vance.jpg and signature_dorothy_vance.jpg.
        val keys1 = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets1 = TrustedWalletStore.create(storage)
        val sor1 = SystemOfRecordStore.create(storage)
        val sessions1 = IssuanceSessionStore.create(storage)
        val nonces1 = IssuerNonceStore()
        val registry1 = ToolsCredentialFactoryRegistry()
        val service1 = OpenId4VciService("https://tools.multipaz.org/issuer", keys1, wallets1, sor1, sessions1, nonces1, registry1)
        val auth1 = AdminAuthService(keys1, adminPassword = "admin-pw")

        val syncedDorothy = assertNotNull(sor1.getIdentity("dorothy_vance"))
        assertEquals("dorothy_vance.jpg", syncedDorothy.portraitResource)
        assertEquals("signature_dorothy_vance.jpg", syncedDorothy.signatureResource)

        try {
            testApplication {
                application {
                    routing {
                        configureAdminEndpoints(auth1, wallets1, sor1, emptySet())
                        configureIssuerEndpoints(service1)
                    }
                }
                // Unauthenticated GET -> 401; missing CSRF POST -> 403.
                assertEquals(HttpStatusCode.Unauthorized, client.get("/api/admin/identities").status)
                assertEquals(
                    HttpStatusCode.Forbidden,
                    client.post("/api/admin/identities") {
                        contentType(ContentType.Application.Json)
                        setBody("""{"given_name":"A","family_name":"B","birth_date":"1990-01-01"}""")
                    }.status,
                )

                val login = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"admin-pw"}""")
                }
                val cookie = extractSessionCookie(login.headers[HttpHeaders.SetCookie])

                // List all 7 built-in identities with core attributes, portraits, and signatures.
                val listResp = client.get("/api/admin/identities") {
                    header(HttpHeaders.Cookie, cookie)
                }
                assertEquals(HttpStatusCode.OK, listResp.status)
                val listBody = listResp.bodyAsText()
                assertTrue("\"person_identifier\"" in listBody, "Expected snake_case person_identifier in JSON: $listBody")
                for (removed in listOf("mdl_document_number", "wholesale_tier", "payment_account_number", "movie_title", "naturalization_date")) {
                    assertFalse("\"$removed\"" in listBody, "Legacy document-specific key '$removed' must not appear in SoR JSON")
                }
                val initialList = json.decodeFromString(ListSerializer(AdminIdentityDto.serializer()), listBody)
                assertEquals(7, initialList.size)
                assertTrue(initialList.all { it.builtIn && it.portraitUrl != null && it.signatureUrl != null })
                assertTrue(initialList.any { it.id == "erika_mustermann" && it.profile.familyName == "Mustermann" })

                // Reject invalid inputs (invalid ID, bad date, bad sex, SVG upload).
                for (badBody in listOf(
                    """{"id":"bad id!","given_name":"A","family_name":"B","birth_date":"1990-01-01"}""",
                    """{"given_name":"A","family_name":"B","birth_date":"not-a-date"}""",
                    """{"given_name":"A","family_name":"B","birth_date":"1990-01-01","sex":7}""",
                    """{"given_name":"A","family_name":"B","birth_date":"1990-01-01","portrait_base64":"${kotlinx.io.bytestring.ByteString("<svg xmlns='http://www.w3.org/2000/svg'/>".encodeToByteArray()).toBase64()}"}""",
                    """{"id":"erika_mustermann","given_name":"A","family_name":"B","birth_date":"1990-01-01"}""",
                )) {
                    val badResp = client.post("/api/admin/identities") {
                        header(HttpHeaders.Cookie, cookie)
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                        contentType(ContentType.Application.Json)
                        setBody(badBody)
                    }
                    assertTrue(
                        badResp.status == HttpStatusCode.BadRequest || badResp.status == HttpStatusCode.Conflict,
                        "Expected 400/409 for $badBody, got ${badResp.status}",
                    )
                }

                // Built-in identity cannot be edited or deleted.
                val editBuiltIn = client.put("/api/admin/identities/erika_mustermann") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"given_name":"Hack","family_name":"Er","birth_date":"1990-01-01"}""")
                }
                assertEquals(HttpStatusCode.BadRequest, editBuiltIn.status)
                val delBuiltIn = client.delete("/api/admin/identities/erika_mustermann") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.BadRequest, delBuiltIn.status)

                // Create a custom identity with portrait & signature.
                val createPayload = json.encodeToString(
                    UpsertIdentityRequestDto.serializer(),
                    UpsertIdentityRequestDto(
                        givenName = "Ada",
                        familyName = "Lovelace",
                        birthDate = "1992-12-10",
                        sex = 2,
                        birthPlace = "London, GB",
                        nationality = listOf("GB"),
                        personIdentifier = "1815-1852",
                        address = IdentityAddress(
                            houseNumber = "12",
                            street = "St James Square",
                            locality = "London",
                            postalCode = "SW1Y 4RB",
                            country = "GB",
                        ),
                        portraitBase64 = samplePortraitB64,
                        signatureBase64 = sampleSigB64,
                    ),
                )
                val createResp = client.post("/api/admin/identities") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(createPayload)
                }
                assertEquals(HttpStatusCode.Created, createResp.status, createResp.bodyAsText())
                val created = json.decodeFromString(AdminIdentityDto.serializer(), createResp.bodyAsText())
                assertEquals("ada_lovelace", created.id)
                assertFalse(created.builtIn)
                assertNotNull(created.portraitUrl)
                assertNotNull(created.signatureUrl)

                // Verify public /api/issuer endpoints serve portrait, signature, and mDL draft with signature_usual_mark.
                val publicIds = json.decodeFromString(
                    ListSerializer(IdentitySummaryDto.serializer()),
                    client.get("/api/issuer/identities").bodyAsText(),
                )
                assertEquals(8, publicIds.size)
                assertTrue(publicIds.any { it.id == "ada_lovelace" && it.signatureUrl == "/api/issuer/identities/ada_lovelace/signature" })
                assertEquals(HttpStatusCode.OK, client.get("/api/issuer/identities/ada_lovelace/portrait").status)
                assertEquals(HttpStatusCode.OK, client.get("/api/issuer/identities/ada_lovelace/signature").status)
                assertEquals("no-store", client.get("/api/issuer/identities/ada_lovelace/signature").headers[HttpHeaders.CacheControl])

                val draftResp = client.get("/api/issuer/draft?configuration_id=mDL&identity_id=ada_lovelace")
                assertEquals(HttpStatusCode.OK, draftResp.status)
                val draft = json.decodeFromString(CredentialClaimsDraft.serializer(), draftResp.bodyAsText())
                val sigField = draft.groups.first().fields.first { it.id == "signature_usual_mark" }
                assertTrue(sigField.included)
                assertEquals("identity_signature:ada_lovelace", sigField.imageValue?.unmodifiedRef)

                // Mint both mDL and pid_sd_jwt for the custom identity.
                val adaRecord = assertNotNull(sor1.getIdentity("ada_lovelace"))
                val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
                val now = Clock.System.now()
                for (configId in listOf("mDL", "pid_sd_jwt")) {
                    val factory = assertNotNull(registry1.byId[configId])
                    val baseDraft = factory.buildDraft(adaRecord, sor1, now)
                    val resolved = validateAndResolveDraft(baseDraft, baseDraft, sor1, now, factory::recomputeDerivedAge)
                    val minted = factory.mint(resolved, keys1.getDsSigningKey(), "https://tools.multipaz.org/issuer", deviceKey, now)
                    assertTrue(minted.credential.isNotBlank())
                }

                // Update custom identity person-bound attributes and signature.
                val updatePayload = json.encodeToString(
                    UpsertIdentityRequestDto.serializer(),
                    UpsertIdentityRequestDto(
                        givenName = "Augusta Ada",
                        familyName = "King",
                        birthDate = "1992-12-10",
                        sex = 2,
                        birthPlace = "London, GB",
                        nationality = listOf("GB"),
                        personIdentifier = "ADA-1815-1852",
                        address = IdentityAddress(
                            locality = "Bristol",
                            country = "GB",
                        ),
                        signatureBase64 = altSigB64,
                    ),
                )
                val updateResp = client.put("/api/admin/identities/ada_lovelace") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody(updatePayload)
                }
                assertEquals(HttpStatusCode.OK, updateResp.status)
                val updated = json.decodeFromString(AdminIdentityDto.serializer(), updateResp.bodyAsText())
                assertEquals("Augusta Ada King", updated.displayName)
                assertEquals("ADA-1815-1852", updated.profile.personIdentifier)
                assertEquals("Bristol", updated.profile.address.locality)

                val updatedDraftResp = client.get("/api/issuer/draft?configuration_id=pid_mdoc&identity_id=ada_lovelace")
                assertEquals("no-store", updatedDraftResp.headers[HttpHeaders.CacheControl])
                val updatedDraft = json.decodeFromString(
                    CredentialClaimsDraft.serializer(),
                    updatedDraftResp.bodyAsText(),
                )
                assertEquals(
                    "ADA-1815-1852",
                    updatedDraft.groups.first().fields.first { it.id == "personal_administrative_number" }.value,
                )
                assertEquals(
                    "Bristol",
                    updatedDraft.groups.first().fields.first { it.id == "resident_city" }.value,
                )
            }
        } finally {
            auth1.close()
            keys1.close()
        }

        // Reload fresh SystemOfRecordStore from the same SQLite DB: custom identity persists alongside all 7 built-ins; delete removes it.
        val keys2 = IssuerKeyService.create(storage, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets2 = TrustedWalletStore.create(storage)
        val sor2 = SystemOfRecordStore.create(storage)
        val auth2 = AdminAuthService(keys2, adminPassword = "admin-pw")
        try {
            assertEquals(8, sor2.listAdminIdentities().size)
            assertEquals("Augusta Ada King", sor2.getIdentity("ada_lovelace")?.displayName)
            testApplication {
                application {
                    routing { configureAdminEndpoints(auth2, wallets2, sor2, emptySet()) }
                }
                val login = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"admin-pw"}""")
                }
                val cookie = extractSessionCookie(login.headers[HttpHeaders.SetCookie])
                val delResp = client.delete("/api/admin/identities/ada_lovelace") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.NoContent, delResp.status)
                assertEquals(7, sor2.listAdminIdentities().size)
                assertEquals(
                    HttpStatusCode.NotFound,
                    client.delete("/api/admin/identities/ada_lovelace") {
                        header(HttpHeaders.Cookie, cookie)
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    }.status,
                )
            }
        } finally {
            auth2.close()
            keys2.close()
        }
    }

    @Test
    fun defaultTrustedWalletsSeedPrecedenceAndDeletePersistenceTest() = withTempDb { dbPath ->
        // 1. Fresh DB seeds the 3 bundled default wallets with exact expected SHA-256 fingerprints.
        val storage1 = openIssuerDatabase(dbPath)
        val keys1 = IssuerKeyService.create(storage1, issuerBaseUrl = "https://tools.multipaz.org/issuer")
        val wallets1 = TrustedWalletStore.create(storage1, envProvider = { null })
        val sor1 = SystemOfRecordStore.create(storage1)
        val sessions1 = IssuanceSessionStore.create(storage1)
        val service1 = OpenId4VciService(
            "https://tools.multipaz.org/issuer",
            keys1,
            wallets1,
            sor1,
            sessions1,
            IssuerNonceStore(),
        )
        try {
            val initial = wallets1.listWallets()
            assertEquals(
                listOf("Multipaz Test App", "Multipaz Wallet", "Multipaz Wallet Dev"),
                initial.map { it.name },
            )
            val byName = initial.associateBy { it.name }
            assertEquals(
                "EA:93:CF:2C:8B:08:50:4F:19:FA:58:4E:70:CF:39:AB:F8:20:B5:76:55:76:65:5F:C5:3E:73:65:62:BF:B7:33",
                byName.getValue("Multipaz Wallet").walletAttestationCert.sha256Fingerprint,
            )
            assertEquals(
                "51:21:C1:1A:06:53:79:76:D3:51:25:F9:20:DD:D0:88:A8:7B:19:40:95:78:18:B9:F1:EA:F7:49:54:90:E3:4C",
                byName.getValue("Multipaz Wallet").keyAttestationCert.sha256Fingerprint,
            )
            assertEquals(
                "C6:CA:BE:DC:35:94:AE:5D:87:F5:1A:92:9E:5D:07:26:E6:84:3B:BB:66:15:55:44:A8:90:F9:AD:C5:16:C4:BF",
                byName.getValue("Multipaz Wallet Dev").walletAttestationCert.sha256Fingerprint,
            )
            assertEquals(
                "6E:62:37:E3:E0:C2:71:CB:12:11:32:5B:E0:EF:4C:A4:2B:5C:B1:23:25:10:CD:AA:86:73:8B:8C:1B:0B:67:15",
                byName.getValue("Multipaz Wallet Dev").keyAttestationCert.sha256Fingerprint,
            )
            assertEquals(
                "04:DF:03:67:44:FD:77:65:8D:4C:A0:A4:3F:30:E9:6E:EA:AE:5E:E3:A9:73:26:9C:84:F5:A8:6B:3A:E7:2E:85",
                byName.getValue("Multipaz Test App").walletAttestationCert.sha256Fingerprint,
            )
            assertEquals(
                "04:DF:03:67:44:FD:77:65:8D:4C:A0:A4:3F:30:E9:6E:EA:AE:5E:E3:A9:73:26:9C:84:F5:A8:6B:3A:E7:2E:85",
                byName.getValue("Multipaz Test App").keyAttestationCert.sha256Fingerprint,
            )

            // Verify public /api/issuer/info exposes all 3 default wallets.
            testApplication {
                application {
                    routing { configureIssuerEndpoints(service1) }
                }
                val infoResp = client.get("/api/issuer/info")
                assertEquals(HttpStatusCode.OK, infoResp.status)
                val info = json.decodeFromString(IssuerInfoDto.serializer(), infoResp.bodyAsText())
                assertEquals(
                    listOf("Multipaz Test App", "Multipaz Wallet", "Multipaz Wallet Dev"),
                    info.wallets.map { it.name },
                )
            }

            // Delete all 3 default wallets; restarting must NOT resurrect them.
            for (name in listOf("Multipaz Test App", "Multipaz Wallet", "Multipaz Wallet Dev")) {
                wallets1.deleteWallet(name)
            }
            assertTrue(wallets1.listWallets().isEmpty())
        } finally {
            keys1.close()
        }

        val storage1Reopen = openIssuerDatabase(dbPath)
        val wallets1Reopen = TrustedWalletStore.create(storage1Reopen, envProvider = { null })
        assertTrue(wallets1Reopen.listWallets().isEmpty(), "Deleted default wallets must not be re-seeded on restart")

        // 2. Disk override (data/trusted_wallets.json wrapper format) overrides bundled defaults.
        val tempDir = Files.createTempDirectory("multipaz-wallet-seed-test")
        try {
            val diskCert = makeSelfSignedCert("Disk Override Wallet").toPem()
            val envCert = makeSelfSignedCert("Env Override Wallet").toPem()
            val diskFile = tempDir.resolve("trusted_wallets.json")
            Files.writeString(
                diskFile,
                buildJsonObject {
                    put(
                        "trusted_wallets",
                        JsonArray(
                            listOf(
                                buildJsonObject {
                                    put("name", "Disk Wallet")
                                    put("wallet_attestation_cert_pem", diskCert)
                                    put("key_attestation_cert_pem", diskCert)
                                }
                            )
                        ),
                    )
                }.toString(),
            )
            val diskDb = openIssuerDatabase(tempDir.resolve("disk.db").toString())
            val diskWallets = TrustedWalletStore.create(
                storage = diskDb,
                envProvider = { null },
                defaultSeedFile = diskFile.toString(),
            )
            assertEquals(listOf("Disk Wallet"), diskWallets.listWallets().map { it.name })

            // 3. ISSUER_WALLETS_FILE overrides defaultSeedFile and accepts a bare JSON array.
            val envArrayFile = tempDir.resolve("env_array.json")
            Files.writeString(
                envArrayFile,
                JsonArray(
                    listOf(
                        buildJsonObject {
                            put("name", "Env Array Wallet")
                            put("wallet_attestation_cert_pem", envCert)
                            put("key_attestation_cert_pem", envCert)
                        }
                    )
                ).toString(),
            )
            val envArrayDb = openIssuerDatabase(tempDir.resolve("env_array.db").toString())
            val envArrayWallets = TrustedWalletStore.create(
                storage = envArrayDb,
                envProvider = { if (it == TrustedWalletStore.ENV_WALLETS_FILE) envArrayFile.toString() else null },
                defaultSeedFile = diskFile.toString(),
            )
            assertEquals(listOf("Env Array Wallet"), envArrayWallets.listWallets().map { it.name })

            // 4. Empty {"trusted_wallets": []} overrides bundled defaults and sets seed sentinel.
            val emptyFile = tempDir.resolve("empty.json")
            Files.writeString(emptyFile, """{"trusted_wallets":[]}""")
            val emptyDbPath = tempDir.resolve("empty.db").toString()
            val emptyDb = openIssuerDatabase(emptyDbPath)
            val emptyWallets = TrustedWalletStore.create(
                storage = emptyDb,
                envProvider = { if (it == TrustedWalletStore.ENV_WALLETS_FILE) emptyFile.toString() else null },
                defaultSeedFile = diskFile.toString(),
            )
            assertTrue(emptyWallets.listWallets().isEmpty())
            val emptyWalletsReopen = TrustedWalletStore.create(openIssuerDatabase(emptyDbPath), envProvider = { null })
            assertTrue(emptyWalletsReopen.listWallets().isEmpty(), "Empty explicit seed must stay empty on restart")

            // 5. Fail-fast negative cases.
            val missingPathDb = openIssuerDatabase(tempDir.resolve("missing.db").toString())
            assertFailsWith<IllegalStateException> {
                TrustedWalletStore.create(
                    storage = missingPathDb,
                    envProvider = {
                        if (it == TrustedWalletStore.ENV_WALLETS_FILE) tempDir.resolve("does_not_exist.json").toString() else null
                    },
                )
            }

            val dupFile = tempDir.resolve("dup.json")
            Files.writeString(
                dupFile,
                JsonArray(
                    listOf(
                        buildJsonObject {
                            put("name", "Dup Wallet")
                            put("wallet_attestation_cert_pem", diskCert)
                            put("key_attestation_cert_pem", diskCert)
                        },
                        buildJsonObject {
                            put("name", "dup wallet")
                            put("wallet_attestation_cert_pem", envCert)
                            put("key_attestation_cert_pem", envCert)
                        },
                    )
                ).toString(),
            )
            val dupDb = openIssuerDatabase(tempDir.resolve("dup.db").toString())
            assertFailsWith<DuplicateWalletException> {
                TrustedWalletStore.create(
                    storage = dupDb,
                    envProvider = { if (it == TrustedWalletStore.ENV_WALLETS_FILE) dupFile.toString() else null },
                )
            }

            val privKeyFile = tempDir.resolve("privkey.json")
            Files.writeString(
                privKeyFile,
                JsonArray(
                    listOf(
                        buildJsonObject {
                            put("name", "Bad PrivKey Wallet")
                            put("wallet_attestation_cert_pem", "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----")
                            put("key_attestation_cert_pem", diskCert)
                        }
                    )
                ).toString(),
            )
            val privKeyDb = openIssuerDatabase(tempDir.resolve("privkey.db").toString())
            assertFailsWith<IllegalArgumentException> {
                TrustedWalletStore.create(
                    storage = privKeyDb,
                    envProvider = { if (it == TrustedWalletStore.ENV_WALLETS_FILE) privKeyFile.toString() else null },
                )
            }

            // Invalid second entry must NOT leave the first entry persisted or mark the DB as seeded.
            val partialFailFile = tempDir.resolve("partial.json")
            Files.writeString(
                partialFailFile,
                JsonArray(
                    listOf(
                        buildJsonObject {
                            put("name", "Valid First Wallet")
                            put("wallet_attestation_cert_pem", diskCert)
                            put("key_attestation_cert_pem", diskCert)
                        },
                        buildJsonObject {
                            put("name", "Invalid Second Wallet")
                            put("wallet_attestation_cert_pem", "not-a-cert")
                            put("key_attestation_cert_pem", diskCert)
                        },
                    )
                ).toString(),
            )
            val atomicDbPath = tempDir.resolve("atomic.db").toString()
            val atomicDb1 = openIssuerDatabase(atomicDbPath)
            assertFailsWith<IllegalArgumentException> {
                TrustedWalletStore.create(
                    storage = atomicDb1,
                    envProvider = { if (it == TrustedWalletStore.ENV_WALLETS_FILE) partialFailFile.toString() else null },
                )
            }
            val atomicDb2 = openIssuerDatabase(atomicDbPath)
            val atomicRecovered = TrustedWalletStore.create(
                storage = atomicDb2,
                envProvider = { null },
                defaultSeedFile = diskFile.toString(),
            )
            assertEquals(listOf("Disk Wallet"), atomicRecovered.listWallets().map { it.name })
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }
}
