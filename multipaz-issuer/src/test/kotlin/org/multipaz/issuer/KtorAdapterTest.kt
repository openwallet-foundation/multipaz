package org.multipaz.issuer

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
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.issuer.identifierlist.IdentifierAllocationRequest
import org.multipaz.issuer.identifierlist.IdentifierListService
import org.multipaz.issuer.identifierlist.StorageIdentifierListStore
import org.multipaz.issuer.ktor.IdentifierListKtorConfig
import org.multipaz.issuer.ktor.OpenId4VciKtorConfig
import org.multipaz.issuer.ktor.StatusListKtorConfig
import org.multipaz.issuer.ktor.configureIdentifierLists
import org.multipaz.issuer.ktor.configureOpenId4Vci
import org.multipaz.issuer.ktor.configureStatusLists
import org.multipaz.issuer.openid4vci.CredentialMintResult
import org.multipaz.issuer.openid4vci.IssuanceSessionStore
import org.multipaz.issuer.openid4vci.IssuerDisplayMetadata
import org.multipaz.issuer.openid4vci.IssuerNonceStore
import org.multipaz.issuer.openid4vci.OpaqueTokenCipher
import org.multipaz.issuer.openid4vci.OpenId4VciCredentialConfiguration
import org.multipaz.issuer.openid4vci.OpenId4VciServer
import org.multipaz.issuer.openid4vci.ProofPolicy
import org.multipaz.issuer.openid4vci.ProofPolicyResolver
import org.multipaz.issuer.openid4vci.X509WalletTrustVerifier
import org.multipaz.issuer.statuslist.StatusListService
import org.multipaz.issuer.statuslist.StatusListTokenFormat
import org.multipaz.issuer.statuslist.StatusSlotAllocationRequest
import org.multipaz.issuer.statuslist.StorageStatusListStore
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

class KtorAdapterTest {

    private data class BuiltKtorTestEnv(
        val server: OpenId4VciServer,
        val statusService: StatusListService,
        val identifierListService: IdentifierListService,
        val wallet: TestWalletIdentity,
    )

    private suspend fun buildServer(
        baseUrl: String,
        withProfiles: Boolean,
        clock: MutableTestClock,
    ): BuiltKtorTestEnv {
        ensureBc()
        val storage = EphemeralStorage(clock = clock)
        val wallet = createTestWallet("ktorWallet", clock.current)
        val cipher = OpaqueTokenCipher.loadOrCreate(storage, clock = clock)
        val sessions = IssuanceSessionStore.create(storage, clock = clock)
        val nonces = IssuerNonceStore(clock = clock)
        val resolver = if (withProfiles) {
            ProofPolicyResolver { slug ->
                if (slug == "jwt") {
                    ProofPolicy(acceptJwt = true, acceptAttestation = false, acceptAndroidKeystoreAttestation = false)
                } else {
                    throw IllegalArgumentException("Unknown slug")
                }
            }
        } else {
            null
        }
        val server = OpenId4VciServer(
            issuerBaseUrl = baseUrl,
            display = listOf(IssuerDisplayMetadata("Ktor Test Issuer")),
            configurations = listOf(
                OpenId4VciCredentialConfiguration(
                    configurationId = "mDL",
                    scope = "mDL",
                    format = CredentialFormat.Mdoc("org.iso.18013.5.1.mDL"),
                    displayName = "mDL",
                )
            ),
            walletTrustVerifier = X509WalletTrustVerifier(listOf(wallet.toTrustedEntry())),
            credentialMinter = { CredentialMintResult(it.authenticationKeys.map { "ok" }) },
            tokenCipher = cipher,
            sessionStore = sessions,
            nonceStore = nonces,
            proofPolicyResolver = resolver,
            clock = clock,
        )
        val statusStore = StorageStatusListStore.create(storage, clock = clock)
        statusStore.allocateSlots(listOf(StatusSlotAllocationRequest("default", StatusListTokenFormat.CWT)))
        val iacaPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.anonymous(iacaPriv, Algorithm.ESP384),
            subject = X500Name.fromName("CN=Ktor IACA,O=Test,C=US"),
            serial = ASN1Integer.fromRandom(128),
            validFrom = clock.current - 1.days,
            validUntil = clock.current + 365.days,
            issuerAltNameUrl = baseUrl,
        )
        val iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPriv, Algorithm.ESP384)
        val dsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = iacaKey,
            dsKey = dsPriv.publicKey,
            subject = X500Name.fromName("CN=Ktor DS,O=Test,C=US"),
            serial = ASN1Integer.fromRandom(128),
            validFrom = clock.current - 1.days,
            validUntil = clock.current + 90.days,
        )
        val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert, iacaCert)), dsPriv, Algorithm.ESP256)
        val statusService = StatusListService(baseUrl, { dsKey }, statusStore, clock = clock)
        val idStore = StorageIdentifierListStore.create(storage, clock = clock)
        idStore.allocateIdentifiers(listOf(IdentifierAllocationRequest("default")))
        val identifierListService = IdentifierListService(baseUrl, { dsKey }, idStore, clock = clock)
        return BuiltKtorTestEnv(server, statusService, identifierListService, wallet)
    }

    @Test
    fun rootAndSubpathMountedKtorRoutesWorkAndEnforceLimits() = testApplication {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val (subServer, statusService, identifierListService, wallet) = buildServer("https://tools.multipaz.org/issuer", withProfiles = true, clock = clock)
        var statusListCalls = 0
        var idListCalls = 0
        application {
            routing {
                configureOpenId4Vci(
                    subServer,
                    OpenId4VciKtorConfig(maxBodyBytes = 256),
                )
                configureStatusLists(
                    statusService,
                    basePath = "/issuer",
                    config = StatusListKtorConfig(
                        rateLimiter = {
                            statusListCalls += 1
                            statusListCalls <= 2
                        },
                        groupKeyValidator = { it == "default" },
                    ),
                )
                configureIdentifierLists(
                    identifierListService,
                    basePath = "/issuer",
                    config = IdentifierListKtorConfig(
                        rateLimiter = {
                            idListCalls += 1
                            idListCalls <= 3
                        },
                        groupKeyValidator = { it == "default" },
                    ),
                )
            }
        }

        // Well-known metadata (both path-insertion and subpath-prefixed) + Cache-Control.
        val wk1 = client.get("/.well-known/openid-credential-issuer/issuer")
        assertEquals(HttpStatusCode.OK, wk1.status)
        assertEquals("no-cache", wk1.headers[HttpHeaders.CacheControl])
        assertEquals(
            "https://tools.multipaz.org/issuer",
            Json.parseToJsonElement(wk1.bodyAsText()).jsonObject["credential_issuer"]!!.jsonPrimitive.content,
        )
        val wk2 = client.get("/issuer/.well-known/openid-credential-issuer")
        assertEquals(HttpStatusCode.OK, wk2.status)
        val wkProfile = client.get("/.well-known/openid-credential-issuer/issuer/p/jwt")
        assertEquals(HttpStatusCode.OK, wkProfile.status)
        val wkBadProfile = client.get("/issuer/p/unknown/.well-known/openid-credential-issuer")
        assertEquals(HttpStatusCode.BadRequest, wkBadProfile.status)

        // Challenge returns no-store and DPoP-Nonce.
        val ch = client.post("/issuer/challenge")
        assertEquals(HttpStatusCode.OK, ch.status)
        assertEquals("no-store", ch.headers[HttpHeaders.CacheControl])
        assertNotNull(ch.headers["DPoP-Nonce"])

        // Oversized body rejected with 413.
        val tooBig = client.post("/issuer/par") {
            contentType(ContentType.Application.FormUrlEncoded)
            setBody("a=" + "x".repeat(300))
        }
        assertEquals(HttpStatusCode.PayloadTooLarge, tooBig.status)

        // Duplicate form parameter rejected with 400 (RFC 6749).
        val dupForm = client.post("/issuer/par") {
            contentType(ContentType.Application.FormUrlEncoded)
            setBody("scope=mDL&scope=other")
        }
        assertEquals(HttpStatusCode.BadRequest, dupForm.status)
        assertEquals(
            "invalid_request",
            Json.parseToJsonElement(dupForm.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
        )

        // Duplicate OAuth-Client-Attestation header rejected with 400 invalid_client_attestation.
        val dupAtt = client.post("/issuer/par") {
            contentType(ContentType.Application.FormUrlEncoded)
            header("OAuth-Client-Attestation", "jwt-1")
            header("OAuth-Client-Attestation", "jwt-2")
            setBody("client_id=${wallet.clientId}&response_type=code&scope=mDL&redirect_uri=https://wallet.example.com/cb&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256")
        }
        assertEquals(HttpStatusCode.BadRequest, dupAtt.status)
        assertEquals(
            "invalid_client_attestation",
            Json.parseToJsonElement(dupAtt.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
        )

        // Duplicate DPoP header (with valid attestation + PoP) rejected with 400 invalid_request (RFC 9449).
        val chJson = Json.parseToJsonElement(ch.bodyAsText()).jsonObject
        val challenge = chJson["attestation_challenge"]!!.jsonPrimitive.content
        val issuerUrl = "https://tools.multipaz.org/issuer"
        val dupDpop = client.post("/issuer/par") {
            contentType(ContentType.Application.FormUrlEncoded)
            header("OAuth-Client-Attestation", wallet.walletAttestationJwt(clock.current))
            header("OAuth-Client-Attestation-PoP", wallet.walletAttestationPopJwt(issuerUrl, challenge, clock.current))
            header("DPoP", "jwt-1")
            header("DPoP", "jwt-2")
            setBody("client_id=${wallet.clientId}&response_type=code&scope=mDL&redirect_uri=https://wallet.example.com/cb&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256")
        }
        assertEquals(HttpStatusCode.BadRequest, dupDpop.status)
        assertEquals(
            "invalid_request",
            Json.parseToJsonElement(dupDpop.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
        )

        // Status list works, validates group key, and enforces rate limit.
        val slOk = client.get("/issuer/status-list/default-cwt-0")
        assertEquals(HttpStatusCode.OK, slOk.status)
        assertTrue(slOk.bodyAsBytes().isNotEmpty())
        assertEquals(HttpStatusCode.NotFound, client.get("/issuer/status-list/aggregation/unknown").status)
        // Third call exceeds rate limit (limit=2).
        assertEquals(HttpStatusCode.TooManyRequests, client.get("/issuer/status-list/default-cwt-0").status)

        // Identifier list works, negotiates Accept, validates group key, and enforces rate limit.
        val idOk = client.get("/issuer/identifier-list/default-mdoc-0")
        assertEquals(HttpStatusCode.OK, idOk.status)
        assertEquals("application/identifierlist+cwt", idOk.contentType()?.withoutParameters()?.toString())
        assertTrue(idOk.bodyAsBytes().isNotEmpty())
        assertEquals(HttpStatusCode.NotFound, client.get("/issuer/identifier-list/missing-0").status)
        assertEquals(
            HttpStatusCode.NotAcceptable,
            client.get("/issuer/identifier-list/default-mdoc-0") {
                header(HttpHeaders.Accept, "text/plain")
            }.status,
        )
        // Fourth call exceeds rate limit (limit=3).
        assertEquals(HttpStatusCode.TooManyRequests, client.get("/issuer/identifier-list/aggregation/default").status)
    }

    @Test
    fun identifierListAggregationEndpointValidatesGroupKey() = testApplication {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val (_, _, identifierListService, _) = buildServer("https://tools.multipaz.org/issuer", withProfiles = false, clock = clock)
        application {
            routing {
                configureIdentifierLists(
                    identifierListService,
                    basePath = "/issuer",
                    config = IdentifierListKtorConfig(groupKeyValidator = { it == "default" }),
                )
            }
        }
        val aggOk = client.get("/issuer/identifier-list/aggregation/default")
        assertEquals(HttpStatusCode.OK, aggOk.status)
        assertTrue(aggOk.bodyAsText().contains("https://tools.multipaz.org/issuer/identifier-list/default-mdoc-0"))
        assertEquals(HttpStatusCode.NotFound, client.get("/issuer/identifier-list/aggregation/unknown").status)
    }

    @Test
    fun rootMountedIssuerOnRealNettyEngine() = runBlocking {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val (rootServer, statusService, identifierListService, _) = buildServer("https://issuer.example.com", withProfiles = false, clock = clock)
        val engine = embeddedServer(Netty, host = "127.0.0.1", port = 0) {
            routing {
                configureOpenId4Vci(rootServer)
                configureStatusLists(statusService)
                configureIdentifierLists(identifierListService)
            }
        }.start(wait = false)
        try {
            val port = engine.engine.resolvedConnectors().first().port
            val wkConn = java.net.URI("http://127.0.0.1:$port/.well-known/openid-credential-issuer").toURL()
                .openConnection() as java.net.HttpURLConnection
            assertEquals(200, wkConn.responseCode)
            val body = wkConn.inputStream.bufferedReader().use { it.readText() }
            assertEquals(
                "https://issuer.example.com",
                Json.parseToJsonElement(body).jsonObject["credential_issuer"]!!.jsonPrimitive.content,
            )

            val chConn = java.net.URI("http://127.0.0.1:$port/challenge").toURL()
                .openConnection() as java.net.HttpURLConnection
            chConn.requestMethod = "POST"
            assertEquals(200, chConn.responseCode)
            assertNotNull(chConn.getHeaderField("DPoP-Nonce"))

            val slConn = java.net.URI("http://127.0.0.1:$port/status-list/default-cwt-0").toURL()
                .openConnection() as java.net.HttpURLConnection
            assertEquals(200, slConn.responseCode)
            assertEquals("application/statuslist+cwt", slConn.contentType)
            assertTrue(slConn.inputStream.use { it.readBytes() }.isNotEmpty())

            val idConn = java.net.URI("http://127.0.0.1:$port/identifier-list/default-mdoc-0").toURL()
                .openConnection() as java.net.HttpURLConnection
            assertEquals(200, idConn.responseCode)
            assertEquals("application/identifierlist+cwt", idConn.contentType)
            assertTrue(idConn.inputStream.use { it.readBytes() }.isNotEmpty())
        } finally {
            engine.stop(gracePeriodMillis = 100, timeoutMillis = 1_000)
        }
    }
}
