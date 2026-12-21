@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import org.multipaz.issuer.openid4vci.IssuanceSession
import org.multipaz.issuer.openid4vci.IssuanceSessionStore
import org.multipaz.issuer.openid4vci.IssuerNonceStore

import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsBytes
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.Tagged
import org.multipaz.crypto.Algorithm
import org.multipaz.document.DocumentStore
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.KeylessMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mpzpass.MpzPass
import org.multipaz.sdjwt.credential.SdJwtVcCredential
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.tools.server.ShortLinkStore
import org.multipaz.tools.server.admin.AdminAuthService
import org.multipaz.tools.server.admin.configureAdminEndpoints
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

class MpzPassGenerationTest {

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val issuerBase = "https://tools.multipaz.org/issuer"
    private val adminPassword = "mpzpass-admin-secret"

    private class MutableClock(var current: Instant) : Clock {
        override fun now(): Instant = current
    }

    private fun decodeMso(pass: MpzPass, index: Int = 0): MobileSecurityObject {
        val mdoc = pass.isoMdoc[index]
        return MobileSecurityObject.fromDataItem(
            Cbor.decode(mdoc.issuerAuth.payload!!).asTaggedEncodedCbor
        )
    }

    private fun assertPngBytes(bytes: ByteArray?) {
        val png = assertNotNull(bytes, "Expected PNG cardArt bytes")
        assertTrue(png.size > 100, "PNG cardArt too small: ${png.size}")
        assertEquals(0x89.toByte(), png[0])
        assertEquals(0x50.toByte(), png[1])
        assertEquals(0x4E.toByte(), png[2])
        assertEquals(0x47.toByte(), png[3])
    }

    @Test
    fun generateMpzPassAllModesMetadataAndHttpDownload() = runTest {
        val dir = Files.createTempDirectory("multipaz-mpzpass-gen-test")
        val clock = MutableClock(Clock.System.now())
        val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase, clock = clock)
        val wallets = TrustedWalletStore.create(storage)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage, clock = clock)
        val issuedStore = IssuedCredentialStore.create(storage, clock = clock)
        val service = OpenId4VciService(
            issuerBaseUrl = issuerBase,
            keyService = keys,
            walletStore = wallets,
            systemOfRecordStore = sor,
            sessionStore = sessions,
            nonceStore = IssuerNonceStore(clock = clock),
            issuedCredentialStore = issuedStore,
            clock = clock,
        )
        val auth = AdminAuthService(keys, adminPassword = adminPassword, clock = clock)
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))

        try {
            testApplication {
                application {
                    routing {
                        configureIssuerEndpoints(service = service, clock = clock)
                        configureAdminEndpoints(
                            authService = auth,
                            walletStore = wallets,
                            systemOfRecordStore = sor,
                            trustedProxies = emptySet(),
                            issuedCredentialStore = issuedStore,
                            sessionStore = sessions,
                            registry = service.registry,
                            issuerBaseUrl = issuerBase,
                            mpzPassArtifactStore = service.mpzPassArtifactStore,
                        )
                    }
                }

                // 1. Key-bound mDL with 2-credential round-robin signing profiles (P-256 + ML-DSA-65).
                val mdlDraft = service.registry.byId.getValue("mDL").buildDraft(erika, sor, clock.now()).copy(
                    cryptoOptions = CredentialCryptoOptionsDto(
                        profiles = listOf(
                            CredentialSigningProfileDto(
                                iacaRoot = IacaRootProfile.P384.id,
                                issuerSigningAlgorithm = Algorithm.ESP256.name,
                                digestAlgorithm = Algorithm.SHA256.name,
                                coseAlgStyle = COSE_ALG_STYLE_LEGACY,
                            ),
                            CredentialSigningProfileDto(
                                iacaRoot = IacaRootProfile.ML_DSA_65.id,
                                issuerSigningAlgorithm = Algorithm.ML_DSA_65.name,
                                digestAlgorithm = Algorithm.SHA384.name,
                                coseAlgStyle = COSE_ALG_STYLE_FULLY_SPECIFIED,
                            ),
                        )
                    )
                )
                val genResp = client.post("/api/issuer/mpzpass") {
                    contentType(ContentType.Application.Json)
                    setBody(
                        json.encodeToString(
                            MpzPassGenerateRequestDto.serializer(),
                            MpzPassGenerateRequestDto(
                                configurationId = "mDL",
                                identityId = erika.id,
                                draft = mdlDraft,
                                deviceKeyAlgorithm = "P256",
                                credentialCount = 2,
                                userAuthenticationRequired = true,
                                shareable = true,
                                signPassEnvelope = true,
                                includeClaimGroupsMetadata = true,
                                includeIsoMdocClaimsMetadata = true,
                                includeSdJwtVcClaimsMetadata = true,
                            ),
                        )
                    )
                }
                assertEquals(HttpStatusCode.OK, genResp.status, genResp.bodyAsText())
                assertEquals("no-store", genResp.headers[HttpHeaders.CacheControl])
                val mdlRes = json.decodeFromString(MpzPassGenerateResponseDto.serializer(), genResp.bodyAsText())
                assertEquals(2, mdlRes.credentialCount)
                assertFalse(mdlRes.keyless)
                assertTrue(mdlRes.signedEnvelope)
                assertTrue(mdlRes.downloadUrl.startsWith("$issuerBase/mpzpass/"))
                assertTrue(mdlRes.filename.endsWith(".mpzpass"))

                // Download & verify HTTP headers + CBOR/COSE_Sign1 structure.
                val dlResp = client.get("/issuer/mpzpass/${mdlRes.token}.mpzpass")
                assertEquals(HttpStatusCode.OK, dlResp.status)
                assertEquals("application/vnd.multipaz.mpzpass", dlResp.headers[HttpHeaders.ContentType]?.substringBefore(';'))
                assertEquals("no-store", dlResp.headers[HttpHeaders.CacheControl])
                assertEquals("no-cache", dlResp.headers[HttpHeaders.Pragma])
                assertTrue(dlResp.headers[HttpHeaders.ContentDisposition]?.contains("attachment") == true)
                val dlBytes = dlResp.bodyAsBytes()
                val mdlPass = MpzPass.fromDataItem(Cbor.decode(ByteString(dlBytes)))
                // Second download must return identical intact bytes (finally zeroes only the copy).
                val dlResp2 = client.get("/issuer/mpzpass/${mdlRes.token}.mpzpass")
                assertEquals(HttpStatusCode.OK, dlResp2.status)
                val dlBytes2 = dlResp2.bodyAsBytes()
                assertTrue(dlBytes.contentEquals(dlBytes2))
                MpzPass.fromDataItem(Cbor.decode(ByteString(dlBytes2)))
                assertTrue(mdlPass.isSigned)
                assertTrue(mdlPass.userAuthenticationRequired)
                assertTrue(mdlPass.shareable)
                assertNull(mdlPass.updateUrl)
                assertPngBytes(mdlPass.cardArt?.toByteArray())
                assertEquals(2, mdlPass.isoMdoc.size)
                assertTrue(mdlPass.sdJwtVc.isEmpty())
                assertNotNull(mdlPass.isoMdoc[0].deviceKeyPrivate)
                assertNotNull(mdlPass.isoMdoc[1].deviceKeyPrivate)
                val mso0 = decodeMso(mdlPass, 0)
                assertNotNull(mso0.deviceKey)
                assertTrue(ISO_18013_TRANSACTION_DATA_NAMESPACE in mso0.deviceKeyAuthorizedNamespaces)
                assertEquals(
                    listOf(ISO_23220_5_CHV_1_DATA_ELEMENT),
                    mso0.deviceKeyAuthorizedDataElements[ISO_23220_5_CHV_1_NAMESPACE],
                )
                val mdlMeta = assertNotNull(mdlPass.metadata)
                assertTrue(mdlMeta.claimGroupsMetadata.isNotEmpty())
                assertTrue(mdlMeta.isoMdocClaimsMetadata.isNotEmpty())
                assertNotNull(mdlMeta.isoMdocPortraitEquivalenceData)
                assertTrue(mdlMeta.sdJwtVcClaimsMetadata.isEmpty())

                // 2. ML-DSA-65 device key & unsigned envelope on mDL.
                val pqResp = service.generateMpzPass(
                    MpzPassGenerateRequestDto(
                        configurationId = "mDL",
                        identityId = erika.id,
                        deviceKeyAlgorithm = "ML-DSA-65",
                        signPassEnvelope = false,
                        includeClaimGroupsMetadata = false,
                        includeIsoMdocClaimsMetadata = true,
                        includeSdJwtVcClaimsMetadata = false,
                    )
                )
                val pqBytes = assertNotNull(service.mpzPassArtifactStore.get(pqResp.token)).bytes
                val pqPass = MpzPass.fromDataItem(Cbor.decode(ByteString(pqBytes)))
                assertFalse(pqPass.isSigned)
                assertNotNull(pqPass.isoMdoc[0].deviceKeyPrivate)
                val pqMeta = assertNotNull(pqPass.metadata)
                assertTrue(pqMeta.claimGroupsMetadata.isEmpty())
                assertTrue(pqMeta.isoMdocClaimsMetadata.values.flatMap { it.values }.all { it.groupId == null })

                // 3. All metadata flags false -> metadata == null; keyless photo_id.
                val photoResp = service.generateMpzPass(
                    MpzPassGenerateRequestDto(
                        configurationId = "photo_id",
                        identityId = erika.id,
                        keyless = true,
                        includeClaimGroupsMetadata = false,
                        includeIsoMdocClaimsMetadata = false,
                        includeSdJwtVcClaimsMetadata = false,
                    )
                )
                val photoPass = MpzPass.fromDataItem(
                    Cbor.decode(ByteString(assertNotNull(service.mpzPassArtifactStore.get(photoResp.token)).bytes))
                )
                assertNull(photoPass.metadata)
                assertNull(photoPass.isoMdoc[0].deviceKeyPrivate)
                assertNull(decodeMso(photoPass, 0).deviceKey)

                // 4. Key-bound SD-JWT VC (pid_sd_jwt) with nested sdJwtVcClaimsMetadata.
                val pidSdResp = service.generateMpzPass(
                    MpzPassGenerateRequestDto(
                        configurationId = "pid_sd_jwt",
                        identityId = erika.id,
                        deviceKeyAlgorithm = "Ed25519",
                        includeClaimGroupsMetadata = true,
                        includeIsoMdocClaimsMetadata = true,
                        includeSdJwtVcClaimsMetadata = true,
                    )
                )
                val pidSdPass = MpzPass.fromDataItem(
                    Cbor.decode(ByteString(assertNotNull(service.mpzPassArtifactStore.get(pidSdResp.token)).bytes))
                )
                assertEquals(1, pidSdPass.sdJwtVc.size)
                assertNotNull(pidSdPass.sdJwtVc[0].deviceKeyPrivate)
                val sdMeta = assertNotNull(pidSdPass.metadata)
                assertTrue(sdMeta.claimGroupsMetadata.isNotEmpty())
                assertTrue(sdMeta.isoMdocClaimsMetadata.isEmpty())
                val nestedAddrPath = buildJsonArray { add("address"); add("street_address") }
                assertNotNull(sdMeta.sdJwtVcClaimsMetadata[nestedAddrPath], "Expected nested address.street_address metadata")

                // 5. Movie ticket default keyless (mdoc & sd_jwt) and key-bound mdoc toggle.
                val movieMdocKeyless = MpzPass.fromDataItem(
                    Cbor.decode(
                        ByteString(
                            assertNotNull(
                                service.mpzPassArtifactStore.get(
                                    service.generateMpzPass(
                                        MpzPassGenerateRequestDto(configurationId = "utopia_movie_ticket_mdoc")
                                    ).token
                                )
                            ).bytes
                        )
                    )
                )
                assertNull(movieMdocKeyless.isoMdoc[0].deviceKeyPrivate)
                val movieMdocKeyBound = MpzPass.fromDataItem(
                    Cbor.decode(
                        ByteString(
                            assertNotNull(
                                service.mpzPassArtifactStore.get(
                                    service.generateMpzPass(
                                        MpzPassGenerateRequestDto(
                                            configurationId = "utopia_movie_ticket_mdoc",
                                            keyless = false,
                                        )
                                    ).token
                                )
                            ).bytes
                        )
                    )
                )
                assertNotNull(movieMdocKeyBound.isoMdoc[0].deviceKeyPrivate)
                assertTrue(ISO_18013_TRANSACTION_DATA_NAMESPACE in decodeMso(movieMdocKeyBound).deviceKeyAuthorizedNamespaces)

                val movieSdKeyless = MpzPass.fromDataItem(
                    Cbor.decode(
                        ByteString(
                            assertNotNull(
                                service.mpzPassArtifactStore.get(
                                    service.generateMpzPass(
                                        MpzPassGenerateRequestDto(configurationId = "utopia_movie_ticket_sd_jwt")
                                    ).token
                                )
                            ).bytes
                        )
                    )
                )
                assertNull(movieSdKeyless.sdJwtVc[0].deviceKeyPrivate)

                // 6. Negative validations.
                assertEquals(
                    HttpStatusCode.BadRequest,
                    client.post("/api/issuer/mpzpass") {
                        contentType(ContentType.Application.Json)
                        setBody("""{"configuration_id":"mDL","identity_id":"erika_mustermann","keyless":true}""")
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.BadRequest,
                    client.post("/api/issuer/mpzpass") {
                        contentType(ContentType.Application.Json)
                        setBody("""{"configuration_id":"mDL","identity_id":"erika_mustermann","device_key_algorithm":"RSA2048"}""")
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.BadRequest,
                    client.post("/api/issuer/mpzpass") {
                        contentType(ContentType.Application.Json)
                        setBody("""{"configuration_id":"mDL","identity_id":"erika_mustermann","credential_count":0}""")
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.BadRequest,
                    client.post("/api/issuer/mpzpass") {
                        contentType(ContentType.Application.Json)
                        setBody("""{"configuration_id":"mDL","identity_id":"erika_mustermann","credential_count":13}""")
                    }.status,
                )
                assertEquals(HttpStatusCode.BadRequest, client.get("/issuer/mpzpass/not-ending-right").status)
                assertEquals(HttpStatusCode.BadRequest, client.get("/issuer/mpzpass/short.mpzpass").status)

                // 7. Admin revocation records flow_type="mpzpass", flips status list, and purges RAM artifact.
                val loginResp = client.post("/api/admin/login") {
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    contentType(ContentType.Application.Json)
                    setBody("""{"password":"$adminPassword"}""")
                }
                assertEquals(HttpStatusCode.OK, loginResp.status)
                val adminCookie = assertNotNull(loginResp.headers[HttpHeaders.SetCookie]).substringBefore(';')

                val instsResp = client.get("/api/admin/issued-credentials/types/mDL/instances") {
                    header(HttpHeaders.Cookie, adminCookie)
                }
                assertEquals(HttpStatusCode.OK, instsResp.status)
                val insts = json.decodeFromString(
                    kotlinx.serialization.builtins.ListSerializer(AdminWalletInstanceDto.serializer()),
                    instsResp.bodyAsText(),
                )
                val mpzInst = assertNotNull(insts.firstOrNull { it.flowType == OpenId4VciService.FLOW_MPZPASS && it.activeCredentials == 2 })
                val revokeAllResp = client.post("/api/admin/issued-credentials/instances/${mpzInst.instanceId}/revoke-all") {
                    header(HttpHeaders.Cookie, adminCookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.OK, revokeAllResp.status)
                val detail = json.decodeFromString(AdminWalletInstanceDetailDto.serializer(), revokeAllResp.bodyAsText())
                assertEquals(0, detail.instance.activeCredentials)
                assertEquals(2, detail.instance.revokedCredentials)
                assertEquals(HttpStatusCode.NotFound, client.get("/issuer/mpzpass/${mdlRes.token}.mpzpass").status)

                // 8. Expiration removes RAM artifact -> 404.
                clock.current += MPZPASS_ARTIFACT_TTL + 1.minutes
                assertEquals(HttpStatusCode.NotFound, client.get("/issuer/mpzpass/${pqResp.token}.mpzpass").status)
            }

            // 9. ShortLinkStore blocks /issuer/mpzpass paths.
            val shortLinkStore = ShortLinkStore.create(storage)
            assertFailsWith<IllegalArgumentException> {
                shortLinkStore.createShortLink("/issuer/mpzpass/AbCdEfGhIjKlMnOpQrStUvWx.mpzpass", "127.0.0.1")
            }
        } finally {
            auth.close()
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun downloadMpzPassOverRealNettyAndImportIntoDocumentStore() = runTest {
        val dir = Files.createTempDirectory("multipaz-mpzpass-netty-test")
        val clock = MutableClock(Clock.System.now())
        val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase, clock = clock)
        val wallets = TrustedWalletStore.create(storage)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage, clock = clock)
        val issuedStore = IssuedCredentialStore.create(storage, clock = clock)
        val service = OpenId4VciService(
            issuerBaseUrl = issuerBase,
            keyService = keys,
            walletStore = wallets,
            systemOfRecordStore = sor,
            sessionStore = sessions,
            nonceStore = IssuerNonceStore(clock = clock),
            issuedCredentialStore = issuedStore,
            clock = clock,
        )
        val server = embeddedServer(Netty, port = 0, host = "127.0.0.1") {
            routing {
                configureIssuerEndpoints(service = service, clock = clock)
            }
        }
        val expectedPrefix = byteArrayOf(
            0x82.toByte(),
            0x67,
            'M'.code.toByte(),
            'p'.code.toByte(),
            'z'.code.toByte(),
            'P'.code.toByte(),
            'a'.code.toByte(),
            's'.code.toByte(),
            's'.code.toByte(),
        )
        val walletStorage = EphemeralStorage()
        val softwareSecureArea = SoftwareSecureArea.create(walletStorage)
        val secureAreaRepo = SecureAreaRepository.Builder().add(softwareSecureArea).build()
        val docStore = DocumentStore.Builder(walletStorage, secureAreaRepo).build()
        val httpClient = HttpClient.newHttpClient()

        try {
            server.start(wait = false)
            val port = server.engine.resolvedConnectors().first().port
            val baseUrl = "http://127.0.0.1:$port"

            for (configId in listOf("mDL", "pid_sd_jwt")) {
                val reqBody = json.encodeToString(
                    MpzPassGenerateRequestDto.serializer(),
                    MpzPassGenerateRequestDto(
                        configurationId = configId,
                        identityId = "erika_mustermann",
                        signPassEnvelope = true,
                    ),
                )
                val genResp = httpClient.send(
                    HttpRequest.newBuilder(URI.create("$baseUrl/api/issuer/mpzpass"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(reqBody))
                        .build(),
                    HttpResponse.BodyHandlers.ofString(),
                )
                assertEquals(200, genResp.statusCode(), genResp.body())
                val generated = json.decodeFromString(MpzPassGenerateResponseDto.serializer(), genResp.body())

                val dlUri = URI.create("$baseUrl/issuer/mpzpass/${generated.token}.mpzpass")
                val dl1 = httpClient.send(
                    HttpRequest.newBuilder(dlUri).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray(),
                )
                val dl2 = httpClient.send(
                    HttpRequest.newBuilder(dlUri).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray(),
                )
                for (dl in listOf(dl1, dl2)) {
                    assertEquals(200, dl.statusCode())
                    val contentType = dl.headers().firstValue("Content-Type").orElse("")
                    assertTrue(
                        contentType.startsWith("application/vnd.multipaz.mpzpass"),
                        "Unexpected Content-Type for $configId: $contentType",
                    )
                    assertEquals(
                        generated.byteSize.toLong(),
                        dl.headers().firstValueAsLong("Content-Length").orElse(-1L),
                    )
                    assertEquals("no-store", dl.headers().firstValue("Cache-Control").orElse(""))
                    assertEquals("no-cache", dl.headers().firstValue("Pragma").orElse(""))
                    val disposition = dl.headers().firstValue("Content-Disposition").orElse("")
                    assertTrue(disposition.contains("attachment"), "Missing attachment disposition: $disposition")
                    assertTrue(disposition.contains(generated.filename), "Missing filename in disposition: $disposition")
                }

                val bytes1 = dl1.body()
                val bytes2 = dl2.body()
                assertEquals(generated.byteSize, bytes1.size)
                assertTrue(bytes1.contentEquals(bytes2), "Repeated download bytes differed for $configId")
                assertTrue(bytes1.any { it != 0.toByte() }, "Downloaded .mpzpass for $configId was all zeros")
                assertTrue(
                    bytes1.copyOfRange(0, expectedPrefix.size).contentEquals(expectedPrefix),
                    "Downloaded .mpzpass for $configId missing CBOR MpzPass array prefix",
                )

                val pass = MpzPass.fromDataItem(Cbor.decode(ByteString(bytes1)))
                val doc = docStore.importMpzPass(
                    mpzPass = pass,
                    isoMdocDomain = "mdoc_software",
                    sdJwtVcDomain = "sdjwt_software",
                    keylessSdJwtVcDomain = "sdjwt_keyless",
                    keylessIsoMdocDomain = "mdoc_keyless",
                )
                assertTrue(doc.provisioned)
                assertNotNull(doc.getDocumentType(), "Expected DocumentType for $configId")
                val creds = doc.getCredentials()
                assertEquals(1, creds.size)
                val claims = when (val cred = creds.single()) {
                    is MdocCredential -> cred.getClaims(null)
                    is SdJwtVcCredential -> cred.getClaims(null)
                    else -> error("Unexpected credential type: ${cred::class}")
                }
                assertTrue(claims.isNotEmpty(), "Expected claims for $configId")
            }
        } finally {
            httpClient.close()
            server.stop(100, 500)
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun importMpzPassIntoDocumentStoreAcrossAllConfigurations() = runTest {
        val dir = Files.createTempDirectory("multipaz-mpzpass-import-all-test")
        val clock = MutableClock(Clock.System.now())
        val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase, clock = clock)
        val wallets = TrustedWalletStore.create(storage)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage, clock = clock)
        val issuedStore = IssuedCredentialStore.create(storage, clock = clock)
        val service = OpenId4VciService(
            issuerBaseUrl = issuerBase,
            keyService = keys,
            walletStore = wallets,
            systemOfRecordStore = sor,
            sessionStore = sessions,
            nonceStore = IssuerNonceStore(clock = clock),
            issuedCredentialStore = issuedStore,
            clock = clock,
        )
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
        val walletStorage = EphemeralStorage()
        val softwareSecureArea = SoftwareSecureArea.create(walletStorage)
        val secureAreaRepo = SecureAreaRepository.Builder().add(softwareSecureArea).build()
        val docStore = DocumentStore.Builder(walletStorage, secureAreaRepo).build()

        try {
            assertEquals(10, service.registry.byId.size)
            for (factory in service.registry.byId.values) {
                val cfgId = factory.configurationId
                val resp = service.generateMpzPass(
                    MpzPassGenerateRequestDto(
                        configurationId = cfgId,
                        identityId = if (factory.requiresIdentity) erika.id else null,
                    )
                )
                val bytes = assertNotNull(service.mpzPassArtifactStore.get(resp.token)).bytes
                val pass = MpzPass.fromDataItem(Cbor.decode(ByteString(bytes)))
                val doc = docStore.importMpzPass(
                    mpzPass = pass,
                    isoMdocDomain = "mdoc_software",
                    sdJwtVcDomain = "sdjwt_software",
                    keylessSdJwtVcDomain = "sdjwt_keyless",
                    keylessIsoMdocDomain = "mdoc_keyless",
                )
                assertTrue(doc.provisioned, "Expected provisioned document for $cfgId")
                assertNotNull(doc.getDocumentType(), "Expected DocumentType for $cfgId")
                val creds = doc.getCredentials()
                assertEquals(1, creds.size, "Expected 1 credential for $cfgId")
                val claims = when (val cred = creds.single()) {
                    is MdocCredential -> cred.getClaims(null)
                    is SdJwtVcCredential -> cred.getClaims(null)
                    else -> error("Unexpected credential type for $cfgId: ${cred::class}")
                }
                assertTrue(claims.isNotEmpty(), "Expected non-empty claims for $cfgId")
            }

            // Key-bound mDL with userAuthenticationRequired=true and credentialCount=2.
            val mdlAuthResp = service.generateMpzPass(
                MpzPassGenerateRequestDto(
                    configurationId = "mDL",
                    identityId = erika.id,
                    userAuthenticationRequired = true,
                    credentialCount = 2,
                )
            )
            val mdlAuthPass = MpzPass.fromDataItem(
                Cbor.decode(ByteString(assertNotNull(service.mpzPassArtifactStore.get(mdlAuthResp.token)).bytes))
            )
            val mdlAuthDoc = docStore.importMpzPass(
                mpzPass = mdlAuthPass,
                isoMdocDomain = "mdoc_software",
                sdJwtVcDomain = "sdjwt_software",
                keylessSdJwtVcDomain = "sdjwt_keyless",
                keylessIsoMdocDomain = "mdoc_keyless",
            )
            val mdlCreds = mdlAuthDoc.getCredentials()
            assertEquals(2, mdlCreds.size)
            for (cred in mdlCreds) {
                assertTrue(cred is KeyBoundMdocCredential)
                assertTrue(softwareSecureArea.getKeyInfo(cred.alias).isUserAuthenticationRequired)
            }

            // Unsigned + keyless photo_id.
            val photoResp = service.generateMpzPass(
                MpzPassGenerateRequestDto(
                    configurationId = "photo_id",
                    identityId = erika.id,
                    keyless = true,
                    signPassEnvelope = false,
                )
            )
            val photoPass = MpzPass.fromDataItem(
                Cbor.decode(ByteString(assertNotNull(service.mpzPassArtifactStore.get(photoResp.token)).bytes))
            )
            assertFalse(photoPass.isSigned)
            val photoDoc = docStore.importMpzPass(
                mpzPass = photoPass,
                isoMdocDomain = "mdoc_software",
                sdJwtVcDomain = "sdjwt_software",
                keylessSdJwtVcDomain = "sdjwt_keyless",
                keylessIsoMdocDomain = "mdoc_keyless",
            )
            assertEquals(1, photoDoc.getCredentials().size)
            assertTrue(photoDoc.getCredentials().single() is KeylessMdocCredential)
        } finally {
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }
}
