@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import org.multipaz.issuer.openid4vci.IssuanceSession
import org.multipaz.issuer.openid4vci.IssuanceSessionStore
import org.multipaz.issuer.openid4vci.IssuerNonceStore
import org.multipaz.issuer.statuslist.StatusListHttpResult
import org.multipaz.issuer.statuslist.StatusListService
import org.multipaz.issuer.statuslist.StatusListSigner

import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngineBase
import io.ktor.client.engine.HttpClientEngineCapability
import io.ktor.client.engine.HttpClientEngineConfig
import io.ktor.client.engine.callContext
import io.ktor.client.plugins.HttpTimeoutCapability
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.client.request.delete
import io.ktor.client.request.forms.submitForm
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsBytes
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.contentType
import io.ktor.http.headersOf
import io.ktor.util.date.GMTDate
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mpzpass.MpzPass
import org.multipaz.provisioning.CredentialKeyAttestation
import org.multipaz.provisioning.openid4vci.OpenID4VCIBackendUtil
import org.multipaz.revocation.CachingRevocationChecker
import org.multipaz.revocation.RevocationCheckState
import org.multipaz.revocation.RevocationStatus
import org.multipaz.sdjwt.SdJwt
import org.multipaz.securearea.KeyAttestation
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.tools.server.admin.AdminAuthService
import org.multipaz.tools.server.admin.configureAdminEndpoints
import org.multipaz.tools.server.resolveClientIp
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.multipaz.webtoken.buildJwt
import java.net.URI
import java.net.URLDecoder
import java.nio.file.Files
import java.util.UUID
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

class IssuedCredentialsAndRevocationTest {

    private val issuerBase = "https://tools.multipaz.org/issuer"
    private val adminPassword = "issued-admin-secret"
    private val json = Json { ignoreUnknownKeys = true }

    private class MutableClock(var current: Instant) : Clock {
        override fun now(): Instant = current
    }

    private data class TestWalletKeys(
        val name: String,
        val clientId: String,
        val walletAttKey: AsymmetricKey.X509CertifiedExplicit,
        val keyAttKey: AsymmetricKey.X509CertifiedExplicit,
        val clientPopKey: AsymmetricKey.AnonymousExplicit,
        val dpopKey: AsymmetricKey.AnonymousExplicit,
    )

    private suspend fun createWalletKeys(name: String, clientId: String): TestWalletKeys {
        val now = Clock.System.now()
        val wPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val wCert = X509Cert.Builder(
            publicKey = wPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(wPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer.fromRandom(64),
            subject = X500Name.fromName("CN=$name Wallet,C=US"),
            issuer = X500Name.fromName("CN=$name Wallet,C=US"),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        ).includeSubjectKeyIdentifier().build()

        val kPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val kCert = X509Cert.Builder(
            publicKey = kPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(kPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer.fromRandom(64),
            subject = X500Name.fromName("CN=$name Key,C=US"),
            issuer = X500Name.fromName("CN=$name Key,C=US"),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        ).includeSubjectKeyIdentifier().build()

        return TestWalletKeys(
            name = name,
            clientId = clientId,
            walletAttKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(wCert)), wPriv, Algorithm.ESP256),
            keyAttKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(kCert)), kPriv, Algorithm.ESP256),
            clientPopKey = AsymmetricKey.AnonymousExplicit(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ESP256),
            dpopKey = AsymmetricKey.AnonymousExplicit(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ESP256),
        )
    }

    private suspend fun buildWalletAttestation(w: TestWalletKeys, now: Instant = Clock.System.now()): String =
        buildJwt(
            type = "oauth-client-attestation+jwt",
            key = w.walletAttKey,
            creationTime = now,
            expiresIn = 2000.days,
        ) {
            put("iss", w.walletAttKey.subject)
            put("sub", w.clientId)
            put("cnf", buildJsonObject { put("jwk", w.clientPopKey.publicKey.toJwk()) })
            put("wallet_name", w.name)
            put("wallet_link", "https://wallet.example")
        }

    private suspend fun buildClientPop(
        w: TestWalletKeys,
        challenge: String,
        now: Instant = Clock.System.now(),
    ): String = buildJwt(
        type = "oauth-client-attestation-pop+jwt",
        key = w.clientPopKey,
        creationTime = now,
        expiresIn = 5.minutes,
    ) {
        put("iss", w.clientId)
        put("aud", issuerBase)
        put("jti", UUID.randomUUID().toString())
        put("challenge", challenge)
    }

    private suspend fun buildDPoP(
        w: TestWalletKeys,
        htu: String,
        nonce: String?,
        accessToken: String? = null,
        now: Instant = Clock.System.now(),
    ): String = buildJwt(
        type = "dpop+jwt",
        key = w.dpopKey,
        header = { put("jwk", w.dpopKey.publicKey.toJwk()) },
        creationTime = now,
        expiresIn = 5.minutes,
    ) {
        put("htm", "POST")
        put("htu", htu)
        put("jti", UUID.randomUUID().toString())
        if (nonce != null) put("nonce", nonce)
        if (accessToken != null) {
            put("ath", Crypto.digest(Algorithm.SHA256, ByteString(accessToken.encodeToByteArray())).toBase64Url())
        }
    }

    private suspend fun fetchChallenge(client: HttpClient): Pair<String, String> {
        val resp = client.post("/issuer/challenge")
        assertEquals(HttpStatusCode.OK, resp.status)
        val challenge = json.parseToJsonElement(resp.bodyAsText()).jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val dpopNonce = assertNotNull(resp.headers["DPoP-Nonce"])
        return challenge to dpopNonce
    }

    private suspend fun fetchCNonce(client: HttpClient): Pair<String, String> {
        val resp = client.post("/issuer/nonce")
        assertEquals(HttpStatusCode.OK, resp.status)
        val cNonce = json.parseToJsonElement(resp.bodyAsText()).jsonObject["c_nonce"]!!.jsonPrimitive.content
        val dpopNonce = assertNotNull(resp.headers["DPoP-Nonce"])
        return cNonce to dpopNonce
    }

    private suspend fun loginAdmin(client: HttpClient): String {
        val resp = client.post("/api/admin/login") {
            header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
            contentType(ContentType.Application.Json)
            setBody("""{"password":"$adminPassword"}""")
        }
        assertEquals(HttpStatusCode.OK, resp.status)
        return assertNotNull(resp.headers[HttpHeaders.SetCookie]).substringBefore(';')
    }

    private suspend fun redeemPreauthOfferForTokens(
        client: HttpClient,
        wallet: TestWalletKeys,
        offerUri: String,
        now: Instant = Clock.System.now(),
    ): Pair<String, String> {
        val encodedOffer = offerUri.substringAfter("credential_offer=")
        val offerJson = URLDecoder.decode(encodedOffer, Charsets.UTF_8)
        val preAuthCode = json.parseToJsonElement(offerJson).jsonObject["grants"]!!.jsonObject[
            OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE
        ]!!.jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
        val (attChallenge, asDpopNonce) = fetchChallenge(client)
        val attJwt = buildWalletAttestation(wallet, now)
        val popJwt = buildClientPop(wallet, attChallenge, now)
        val dpopJwt = buildDPoP(wallet, "$issuerBase/token", asDpopNonce, now = now)
        val tokenResp = client.submitForm(
            url = "/issuer/token",
            formParameters = Parameters.build {
                append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                append("pre-authorized_code", preAuthCode)
                append("client_id", wallet.clientId)
            },
        ) {
            header("OAuth-Client-Attestation", attJwt)
            header("OAuth-Client-Attestation-PoP", popJwt)
            header("DPoP", dpopJwt)
        }
        assertEquals(HttpStatusCode.OK, tokenResp.status, "Token failed: ${tokenResp.bodyAsText()}")
        val obj = json.parseToJsonElement(tokenResp.bodyAsText()).jsonObject
        return obj["access_token"]!!.jsonPrimitive.content to obj["refresh_token"]!!.jsonPrimitive.content
    }

    private suspend fun requestBatchCredentials(
        client: HttpClient,
        wallet: TestWalletKeys,
        accessToken: String,
        configId: String,
        batchSize: Int,
        xForwardedFor: String? = null,
        now: Instant = Clock.System.now(),
    ): Pair<HttpStatusCode, List<String>> {
        val (cNonce, rsDpopNonce) = fetchCNonce(client)
        val keysToAttest = (0 until batchSize).map { i ->
            val pub = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
            CredentialKeyAttestation("cred-$i", KeyAttestation(pub, null))
        }
        val keyAttJwt = buildJwt(
            type = "key-attestation+jwt",
            key = wallet.keyAttKey,
            creationTime = now,
            expiresIn = 5.minutes,
        ) {
            put("iss", wallet.keyAttKey.subject)
            put("nonce", cNonce)
            put(
                "attested_keys",
                JsonArray(
                    keysToAttest.map {
                        it.keyAttestation.publicKey.toJwk(buildJsonObject { put("kid", it.credentialId) })
                    }
                ),
            )
        }
        val credReqBody = buildJsonObject {
            put("credential_configuration_id", configId)
            put("proofs", buildJsonObject {
                putJsonArray("attestation") {
                    add(JsonPrimitive(keyAttJwt))
                }
            })
        }.toString()
        val resp = client.post("/issuer/credential") {
            contentType(ContentType.Application.Json)
            header("Authorization", "DPoP $accessToken")
            header("DPoP", buildDPoP(wallet, "$issuerBase/credential", rsDpopNonce, accessToken = accessToken, now = now))
            if (xForwardedFor != null) {
                header("X-Forwarded-For", xForwardedFor)
            }
            setBody(credReqBody)
        }
        if (resp.status != HttpStatusCode.OK) {
            return resp.status to emptyList()
        }
        val creds = json.parseToJsonElement(resp.bodyAsText()).jsonObject["credentials"]!!.jsonArray
            .map { it.jsonObject["credential"]!!.jsonPrimitive.content }
        return resp.status to creds
    }

    private fun decodeMdocRevocationStatus(b64IssuerSigned: String): RevocationStatus? {
        val issuerSigned = Cbor.decode(b64IssuerSigned.fromBase64Url()) as CborMap
        val issuerAuth = issuerSigned["issuerAuth"].asCoseSign1
        val mso = MobileSecurityObject.fromDataItem(Cbor.decode(issuerAuth.payload!!).asTaggedEncodedCbor)
        return mso.revocationStatus
    }

    @OptIn(InternalAPI::class)
    private fun createBridgeChecker(serverClient: HttpClient): CachingRevocationChecker {
        val engine = object : HttpClientEngineBase("test-bridge") {
            override val config: HttpClientEngineConfig = HttpClientEngineConfig()
            override val supportedCapabilities: Set<HttpClientEngineCapability<*>> = setOf(HttpTimeoutCapability)

            override suspend fun execute(data: HttpRequestData): HttpResponseData {
                val context = callContext()
                val path = URI(data.url.toString()).rawPath
                val resp = serverClient.get(path) {
                    data.headers[HttpHeaders.Accept]?.let { header(HttpHeaders.Accept, it) }
                    data.headers[HttpHeaders.IfNoneMatch]?.let { header(HttpHeaders.IfNoneMatch, it) }
                }
                val headerMap = mutableListOf<Pair<String, List<String>>>()
                resp.headers[HttpHeaders.ContentType]?.let { headerMap.add(HttpHeaders.ContentType to listOf(it)) }
                resp.headers[HttpHeaders.ETag]?.let { headerMap.add(HttpHeaders.ETag to listOf(it)) }
                resp.headers[HttpHeaders.LastModified]?.let { headerMap.add(HttpHeaders.LastModified to listOf(it)) }
                val bodyBytes = resp.bodyAsBytes()
                return HttpResponseData(
                    statusCode = resp.status,
                    requestTime = GMTDate(),
                    headers = headersOf(*headerMap.toTypedArray()),
                    version = HttpProtocolVersion.HTTP_1_1,
                    body = if (bodyBytes.isEmpty()) ByteReadChannel.Empty else ByteReadChannel(bodyBytes),
                    callContext = context,
                )
            }
        }
        return CachingRevocationChecker(
            storage = EphemeralStorage(),
            httpClient = HttpClient(engine),
        )
    }

    @Test
    fun endToEndRevocationAcrossAllThreeIacaRootsForMdocAndSdJwt() = runTest {
        val dir = Files.createTempDirectory("multipaz-revocation-e2e")
        val dbPath = dir.resolve("issuer.db").toString()
        val clock = MutableClock(Instant.fromEpochSeconds(Clock.System.now().epochSeconds))
        val storage = openIssuerDatabase(dbPath)
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase, clock = clock)
        val wallets = TrustedWalletStore.create(storage, defaultResourcePath = null)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage, clock = clock)
        val issuedStore = IssuedCredentialStore.create(storage, clock = clock)
        val nonces = IssuerNonceStore(clock = clock)
        val registry = ToolsCredentialFactoryRegistry()
        val service = OpenId4VciService(
            issuerBaseUrl = issuerBase,
            keyService = keys,
            walletStore = wallets,
            systemOfRecordStore = sor,
            sessionStore = sessions,
            nonceStore = nonces,
            registry = registry,
            issuedCredentialStore = issuedStore,
            clock = clock,
        )
        val auth = AdminAuthService(keys, adminPassword = adminPassword, clock = clock)

        try {
            val wallet = createWalletKeys("Revocation Test Wallet", "client-rev-1")
            wallets.addWallet(
                wallet.name,
                wallet.walletAttKey.certChain.certificates.first().toPem(),
                wallet.keyAttKey.certChain.certificates.first().toPem(),
            )
            val erika = assertNotNull(sor.getIdentity("erika_mustermann"))

            testApplication {
                application {
                    routing {
                        configureIssuerEndpoints(service = service, trustedProxies = setOf("localhost", "127.0.0.1", "10.0.0.1"))
                        configureAdminEndpoints(
                            authService = auth,
                            walletStore = wallets,
                            systemOfRecordStore = sor,
                            trustedProxies = setOf("localhost", "127.0.0.1", "10.0.0.1"),
                            issuedCredentialStore = issuedStore,
                            sessionStore = sessions,
                            registry = registry,
                            issuerBaseUrl = issuerBase,
                        )
                    }
                }
                val adminCookie = loginAdmin(client)
                val checker = createBridgeChecker(client)

                // 1. Issue mDL batch of 3 across all 3 IACA roots (p384, mldsa65, pqt).
                val mdlBase = registry.byId.getValue("mDL").buildDraft(erika, sor, clock.now())
                assertEquals(
                    CredentialRevocationOptionsDto(useStatusList = false, useIdentifierList = true),
                    mdlBase.revocationOptions,
                )
                val mdlDraft = mdlBase.copy(
                    revocationOptions = CredentialRevocationOptionsDto(useStatusList = true, useIdentifierList = true),
                    cryptoOptions = CredentialCryptoOptionsDto(
                        profiles = listOf(
                            CredentialSigningProfileDto("p384", "ESP256", "SHA256", "legacy"),
                            CredentialSigningProfileDto("mldsa65", "ML_DSA_65", "SHA256", "fully_specified"),
                            CredentialSigningProfileDto("pqt", "ML_DSA_65_ES384", "SHA384", "fully_specified"),
                        )
                    )
                )
                val mdlOffer = service.createPreauthorizedOffer(
                    PreauthorizedOfferRequestDto("mDL", erika.id, draft = mdlDraft)
                )
                val (mdlAccessToken, mdlRefreshToken) = redeemPreauthOfferForTokens(client, wallet, mdlOffer.offerUri, clock.now())
                val (mdlStatus, mdlCreds) = requestBatchCredentials(
                    client, wallet, mdlAccessToken, "mDL", batchSize = 3, xForwardedFor = "203.0.113.10, 10.0.0.1", now = clock.now()
                )
                assertEquals(HttpStatusCode.OK, mdlStatus)
                assertEquals(3, mdlCreds.size)

                val mdlStatuses = mdlCreds.map { assertIs<RevocationStatus.Combined>(decodeMdocRevocationStatus(it)) }
                val roots = listOf(IacaRootProfile.P384, IacaRootProfile.ML_DSA_65, IacaRootProfile.PQT)
                for (i in 0..2) {
                    val combined = mdlStatuses[i]
                    assertTrue(combined.statusList.uri.startsWith("$issuerBase/status-list/${roots[i].id}-mdoc-"))
                    assertTrue(combined.identifierList.uri.startsWith("$issuerBase/identifier-list/${roots[i].id}-mdoc-"))
                    val res = checker.check(
                        revocationStatus = combined,
                        issuerCert = keys.getIacaCert(roots[i]),
                        onlyTrusted = true,
                        atTime = clock.now(),
                    )
                    assertEquals(RevocationCheckState.VALID, res.state, "Root ${roots[i]} expected VALID, got ${res.error}")
                    assertTrue(res.isTrusted)
                }

                // 2. Conditional GET with ETag -> 304 Not Modified (both status-list and identifier-list).
                val listPath0 = URI(mdlStatuses[0].statusList.uri).rawPath
                val firstGet = client.get(listPath0) { header(HttpHeaders.Accept, "application/statuslist+cwt") }
                assertEquals(HttpStatusCode.OK, firstGet.status)
                val firstEtag = assertNotNull(firstGet.headers[HttpHeaders.ETag])
                assertEquals("application/statuslist+cwt", firstGet.contentType()?.withoutParameters()?.toString())
                val notMod = client.get(listPath0) {
                    header(HttpHeaders.Accept, "application/statuslist+cwt")
                    header(HttpHeaders.IfNoneMatch, firstEtag)
                }
                assertEquals(HttpStatusCode.NotModified, notMod.status)

                val idListPath0 = URI(mdlStatuses[0].identifierList.uri).rawPath
                val firstIdGet = client.get(idListPath0) { header(HttpHeaders.Accept, "application/identifierlist+cwt") }
                assertEquals(HttpStatusCode.OK, firstIdGet.status)
                val firstIdEtag = assertNotNull(firstIdGet.headers[HttpHeaders.ETag])
                assertEquals("application/identifierlist+cwt", firstIdGet.contentType()?.withoutParameters()?.toString())
                assertEquals(
                    HttpStatusCode.NotModified,
                    client.get(idListPath0) {
                        header(HttpHeaders.Accept, "application/identifierlist+cwt")
                        header(HttpHeaders.IfNoneMatch, firstIdEtag)
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.NotAcceptable,
                    client.get(idListPath0) { header(HttpHeaders.Accept, "application/statuslist+jwt") }.status,
                )

                // 3. Accept negotiation & 406.
                val asJwt = client.get(listPath0) { header(HttpHeaders.Accept, "application/statuslist+jwt") }
                assertEquals(HttpStatusCode.OK, asJwt.status)
                assertEquals("application/statuslist+jwt", asJwt.contentType()?.withoutParameters()?.toString())
                val qJwt = client.get(listPath0) {
                    header(HttpHeaders.Accept, "application/statuslist+jwt;q=0.9, application/statuslist+cwt;q=0.4")
                }
                assertEquals("application/statuslist+jwt", qJwt.contentType()?.withoutParameters()?.toString())
                val qCwt = client.get(listPath0) {
                    header(HttpHeaders.Accept, "application/statuslist+cwt;q=0.9, application/statuslist+jwt;q=0.4")
                }
                assertEquals("application/statuslist+cwt", qCwt.contentType()?.withoutParameters()?.toString())
                val starResp = client.get(listPath0) { header(HttpHeaders.Accept, "*/*") }
                assertEquals("application/statuslist+cwt", starResp.contentType()?.withoutParameters()?.toString())
                assertEquals(
                    HttpStatusCode.NotAcceptable,
                    client.get(listPath0) { header(HttpHeaders.Accept, "image/png") }.status,
                )
                assertEquals(
                    HttpStatusCode.NotAcceptable,
                    client.get(listPath0) {
                        header(HttpHeaders.Accept, "application/statuslist+cwt;q=0, application/statuslist+jwt;q=0")
                    }.status,
                )

                // 4. Issue SD-JWT VC across all 3 IACA roots.
                val sdBase = registry.byId.getValue("pid_sd_jwt").buildDraft(erika, sor, clock.now())
                val sdDraft = sdBase.copy(
                    cryptoOptions = CredentialCryptoOptionsDto(
                        profiles = listOf(
                            CredentialSigningProfileDto("p384", "ESP256", "SHA256", "fully_specified"),
                            CredentialSigningProfileDto("mldsa65", "ML_DSA_65", "SHA256", "fully_specified"),
                            CredentialSigningProfileDto("pqt", "ML_DSA_65_ES384", "SHA384", "fully_specified"),
                        )
                    )
                )
                val sdOffer = service.createPreauthorizedOffer(
                    PreauthorizedOfferRequestDto("pid_sd_jwt", erika.id, draft = sdDraft)
                )
                val (sdAccessToken, _) = redeemPreauthOfferForTokens(client, wallet, sdOffer.offerUri, clock.now())
                val (sdStatus, sdCreds) = requestBatchCredentials(client, wallet, sdAccessToken, "pid_sd_jwt", batchSize = 3, now = clock.now())
                assertEquals(HttpStatusCode.OK, sdStatus)
                for (i in 0..2) {
                    val sdJwt = SdJwt.fromCompactSerialization(sdCreds[i])
                    val st = assertIs<RevocationStatus.StatusList>(sdJwt.revocationStatus)
                    assertTrue(st.uri.startsWith("$issuerBase/status-list/${roots[i].id}-sdjwt-"))
                    val res = checker.check(
                        revocationStatus = st,
                        issuerCert = keys.getIacaCert(roots[i]),
                        onlyTrusted = true,
                        atTime = clock.now(),
                        preferJwt = true,
                    )
                    assertEquals(RevocationCheckState.VALID, res.state, "SD-JWT root ${roots[i]} expected VALID, got ${res.error}")
                    assertTrue(res.isTrusted)
                }

                // 5. Aggregation manifest prefetch works for all 3 roots.
                for (root in roots) {
                    val aggResp = client.get("/issuer/status-list/aggregation/${root.id}")
                    assertEquals(HttpStatusCode.OK, aggResp.status)
                    val aggResult = checker.prefetchFromAggregationUri(
                        aggregationUri = "$issuerBase/status-list/aggregation/${root.id}",
                        issuerCert = keys.getIacaCert(root),
                        atTime = clock.now(),
                        bypassCache = true,
                    )
                    assertTrue(aggResult.failedUris.isEmpty(), "Aggregation prefetch failed for $root: ${aggResult.failedUris}")
                    // 2 status lists (mDL + SD-JWT) + 1 identifier list (mDL).
                    assertEquals(3, aggResult.fetchedUris.size)
                    val idAggResp = client.get("/issuer/identifier-list/aggregation/${root.id}")
                    assertEquals(HttpStatusCode.OK, idAggResp.status)
                    assertTrue(idAggResp.bodyAsText().contains("/identifier-list/${root.id}-mdoc-"))
                }
                assertEquals(HttpStatusCode.NotFound, client.get("/issuer/status-list/aggregation/unknown").status)
                assertEquals(HttpStatusCode.NotFound, client.get("/issuer/identifier-list/aggregation/unknown").status)

                // 6. Admin revokes one mDL credential (p384). ETag changes & CachingRevocationChecker sees INVALID immediately!
                val instancesResp = client.get("/api/admin/issued-credentials/types/mDL/instances") {
                    header(HttpHeaders.Cookie, adminCookie)
                }
                assertEquals(HttpStatusCode.OK, instancesResp.status)
                val instances = json.decodeFromString(ListSerializer(AdminWalletInstanceDto.serializer()), instancesResp.bodyAsText())
                assertEquals(1, instances.size)
                val mdlInst = instances.single()
                assertEquals("203.0.113.10", mdlInst.lastClientIp)

                val detailResp = client.get("/api/admin/issued-credentials/instances/${mdlInst.instanceId}") {
                    header(HttpHeaders.Cookie, adminCookie)
                }
                assertEquals(HttpStatusCode.OK, detailResp.status)
                val detail = json.decodeFromString(AdminWalletInstanceDetailDto.serializer(), detailResp.bodyAsText())
                assertEquals(3, detail.credentials.size)
                val p384Cred = detail.credentials.single { it.iacaRoot == "p384" }

                val revokeResp = client.post("/api/admin/issued-credentials/${p384Cred.id}/revoke") {
                    header(HttpHeaders.Cookie, adminCookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.OK, revokeResp.status)
                val revokedDto = json.decodeFromString(AdminIssuedCredentialDto.serializer(), revokeResp.bodyAsText())
                assertEquals("revoked", revokedDto.status)
                assertNotNull(revokedDto.revokedAtEpochSeconds)

                // Conditional re-check WITHOUT bypassCache detects revocation immediately via ETag change on BOTH lists.
                val afterRevokeP384 = checker.check(
                    revocationStatus = mdlStatuses[0],
                    issuerCert = keys.getIacaCert(IacaRootProfile.P384),
                    onlyTrusted = true,
                    atTime = clock.now(),
                    bypassCache = false,
                )
                assertEquals(RevocationCheckState.INVALID, afterRevokeP384.state)
                assertTrue(afterRevokeP384.isTrusted)
                assertEquals(
                    RevocationCheckState.INVALID,
                    checker.check(mdlStatuses[0].statusList, keys.getIacaCert(IacaRootProfile.P384), onlyTrusted = true, atTime = clock.now(), bypassCache = false).state,
                )
                assertEquals(
                    RevocationCheckState.INVALID,
                    checker.check(mdlStatuses[0].identifierList, keys.getIacaCert(IacaRootProfile.P384), onlyTrusted = true, atTime = clock.now(), bypassCache = false).state,
                )
                val idEtagAfterRevoke = assertNotNull(
                    client.get(idListPath0) { header(HttpHeaders.Accept, "application/identifierlist+cwt") }.headers[HttpHeaders.ETag]
                )
                assertNotEquals(firstIdEtag, idEtagAfterRevoke)

                // Other roots in the same batch remain VALID.
                for (i in 1..2) {
                    val res = checker.check(
                        revocationStatus = mdlStatuses[i],
                        issuerCert = keys.getIacaCert(roots[i]),
                        onlyTrusted = true,
                        atTime = clock.now(),
                        bypassCache = false,
                    )
                    assertEquals(RevocationCheckState.VALID, res.state)
                }

                // Idempotent second revoke keeps the exact same ETag.
                val etagAfterRevoke = assertNotNull(
                    client.get(listPath0) { header(HttpHeaders.Accept, "application/statuslist+cwt") }.headers[HttpHeaders.ETag]
                )
                assertNotEquals(firstEtag, etagAfterRevoke)
                val secondRevoke = client.post("/api/admin/issued-credentials/${p384Cred.id}/revoke") {
                    header(HttpHeaders.Cookie, adminCookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.OK, secondRevoke.status)
                val etagAfterIdempotent = assertNotNull(
                    client.get(listPath0) { header(HttpHeaders.Accept, "application/statuslist+cwt") }.headers[HttpHeaders.ETag]
                )
                assertEquals(etagAfterRevoke, etagAfterIdempotent)

                // 7. Half-TTL rotation bumps ETag so stale If-None-Match receives 200 OK instead of 304.
                clock.current += 8.minutes
                val rotatedGet = client.get(listPath0) {
                    header(HttpHeaders.Accept, "application/statuslist+cwt")
                    header(HttpHeaders.IfNoneMatch, etagAfterRevoke)
                }
                assertEquals(HttpStatusCode.OK, rotatedGet.status)
                assertNotEquals(etagAfterRevoke, rotatedGet.headers[HttpHeaders.ETag])

                // 8. Refresh still succeeds after single-credential revocation, tracking the new wallet IP!
                val (attChallenge, asDpopNonce) = fetchChallenge(client)
                val refAttJwt = buildWalletAttestation(wallet, clock.now())
                val refPopJwt = buildClientPop(wallet, attChallenge, clock.now())
                val refDpopJwt = buildDPoP(wallet, "$issuerBase/token", asDpopNonce, now = clock.now())
                val refreshResp = client.submitForm(
                    url = "/issuer/token",
                    formParameters = Parameters.build {
                        append("grant_type", "refresh_token")
                        append("refresh_token", mdlRefreshToken)
                        append("client_id", wallet.clientId)
                    },
                ) {
                    header("OAuth-Client-Attestation", refAttJwt)
                    header("OAuth-Client-Attestation-PoP", refPopJwt)
                    header("DPoP", refDpopJwt)
                }
                assertEquals(HttpStatusCode.OK, refreshResp.status, "Refresh failed: ${refreshResp.bodyAsText()}")
                val refreshedTokens = json.parseToJsonElement(refreshResp.bodyAsText()).jsonObject
                val refreshedAccess = refreshedTokens["access_token"]!!.jsonPrimitive.content
                val refreshedRefresh = refreshedTokens["refresh_token"]!!.jsonPrimitive.content

                val (refStatus, refCreds) = requestBatchCredentials(
                    client, wallet, refreshedAccess, "mDL", batchSize = 1, xForwardedFor = "198.51.100.42", now = clock.now()
                )
                assertEquals(HttpStatusCode.OK, refStatus)
                val refreshedStatusList = assertIs<RevocationStatus.Combined>(decodeMdocRevocationStatus(refCreds.single()))

                val detailAfterRefresh = json.decodeFromString(
                    AdminWalletInstanceDetailDto.serializer(),
                    client.get("/api/admin/issued-credentials/instances/${mdlInst.instanceId}") {
                        header(HttpHeaders.Cookie, adminCookie)
                    }.bodyAsText(),
                )
                assertEquals("198.51.100.42", detailAfterRefresh.instance.lastClientIp)
                assertTrue("203.0.113.10" in detailAfterRefresh.instance.clientIps)
                assertTrue("198.51.100.42" in detailAfterRefresh.instance.clientIps)
                assertEquals(1, detailAfterRefresh.credentials.count { it.isRefresh && it.clientIp == "198.51.100.42" })
                assertEquals(3, detailAfterRefresh.credentials.count { !it.isRefresh && it.clientIp == "203.0.113.10" })

                // 9. Admin Revoke All sweeps all credentials across all roots and invalidates refresh session!
                val revokeAllResp = client.post("/api/admin/issued-credentials/instances/${mdlInst.instanceId}/revoke-all") {
                    header(HttpHeaders.Cookie, adminCookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.OK, revokeAllResp.status)
                val revokeAllDetail = json.decodeFromString(AdminWalletInstanceDetailDto.serializer(), revokeAllResp.bodyAsText())
                assertNotNull(revokeAllDetail.instance.revokedAllAtEpochSeconds)
                assertEquals(0, revokeAllDetail.instance.activeCredentials)
                assertEquals(4, revokeAllDetail.instance.revokedCredentials)

                for (i in 0..2) {
                    val res = checker.check(
                        revocationStatus = mdlStatuses[i],
                        issuerCert = keys.getIacaCert(roots[i]),
                        onlyTrusted = true,
                        atTime = clock.now(),
                        bypassCache = false,
                    )
                    assertEquals(RevocationCheckState.INVALID, res.state)
                }
                val refRevokedCheck = checker.check(
                    revocationStatus = refreshedStatusList,
                    issuerCert = keys.getIacaCert(IacaRootProfile.P384),
                    onlyTrusted = true,
                    atTime = clock.now(),
                    bypassCache = false,
                )
                assertEquals(RevocationCheckState.INVALID, refRevokedCheck.state)

                // Subsequent refresh_token and /credential calls are rejected!
                val (attCh2, asDn2) = fetchChallenge(client)
                val blkAttJwt = buildWalletAttestation(wallet, clock.now())
                val blkPopJwt = buildClientPop(wallet, attCh2, clock.now())
                val blkDpopJwt = buildDPoP(wallet, "$issuerBase/token", asDn2, now = clock.now())
                val blockedRefresh = client.submitForm(
                    url = "/issuer/token",
                    formParameters = Parameters.build {
                        append("grant_type", "refresh_token")
                        append("refresh_token", refreshedRefresh)
                        append("client_id", wallet.clientId)
                    },
                ) {
                    header("OAuth-Client-Attestation", blkAttJwt)
                    header("OAuth-Client-Attestation-PoP", blkPopJwt)
                    header("DPoP", blkDpopJwt)
                }
                assertEquals(HttpStatusCode.BadRequest, blockedRefresh.status)
                assertTrue("revoked" in blockedRefresh.bodyAsText().lowercase())

                val (blockedCredStatus, _) = requestBatchCredentials(client, wallet, refreshedAccess, "mDL", batchSize = 1, now = clock.now())
                assertEquals(HttpStatusCode.Unauthorized, blockedCredStatus)

                // 10. Verify SQLite persistence across restart.
                val restartedStorage = openIssuerDatabase(dbPath)
                val restartedIssued = IssuedCredentialStore.create(restartedStorage, clock = clock)
                val restartedSessions = IssuanceSessionStore.create(restartedStorage, clock = clock)
                val restartedDetail = restartedIssued.getInstanceDetail(mdlInst.instanceId, issuerBase)
                assertEquals(4, restartedDetail.credentials.size)
                assertEquals(4, restartedDetail.instance.revokedCredentials)
                assertEquals("198.51.100.42", restartedDetail.instance.lastClientIp)
                assertTrue(assertNotNull(restartedSessions.getSession(mdlInst.instanceId)).revoked)
            }
        } finally {
            auth.close()
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun adminAndStatusListSecurityChecksAndTrustedProxyIpResolution() = runTest {
        // Untrusted remote peer spoofing X-Forwarded-For is ignored.
        assertEquals(
            "192.0.2.9",
            resolveClientIp("192.0.2.9", "1.2.3.4", setOf("10.0.0.1")),
        )
        // Trusted proxy chain returns rightmost non-trusted hop.
        assertEquals(
            "198.51.100.7",
            resolveClientIp("127.0.0.1", "203.0.113.5, 198.51.100.7, 10.0.0.1", setOf("127.0.0.1", "10.0.0.1")),
        )

        val dir = Files.createTempDirectory("multipaz-revocation-sec")
        val dbPath = dir.resolve("issuer.db").toString()
        val storage = openIssuerDatabase(dbPath)
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase)
        val wallets = TrustedWalletStore.create(storage, defaultResourcePath = null)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage)
        val issuedStore = IssuedCredentialStore.create(storage, listCapacity = 4, random = Random(42))
        val registry = ToolsCredentialFactoryRegistry()
        val service = OpenId4VciService(
            issuerBaseUrl = issuerBase,
            keyService = keys,
            walletStore = wallets,
            systemOfRecordStore = sor,
            sessionStore = sessions,
            nonceStore = IssuerNonceStore(),
            registry = registry,
            issuedCredentialStore = issuedStore,
        )
        val auth = AdminAuthService(keys, adminPassword = adminPassword)

        try {
            // Chunk rollover at 50% capacity (listCapacity=4 -> 2 slots per chunk).
            val slots = issuedStore.allocateSlots(List(5) { IacaRootProfile.P384 to IssuedCredentialStore.FORMAT_MDOC })
            assertEquals(5, slots.map { it.listId to it.index }.toSet().size)
            assertTrue(slots.any { it.listId == "p384-mdoc-0" })
            assertTrue(slots.any { it.listId == "p384-mdoc-1" })
            assertTrue(slots.any { it.listId == "p384-mdoc-2" })

            testApplication {
                application {
                    routing {
                        configureIssuerEndpoints(service = service, trustedProxies = emptySet())
                        configureAdminEndpoints(
                            authService = auth,
                            walletStore = wallets,
                            systemOfRecordStore = sor,
                            trustedProxies = emptySet(),
                            issuedCredentialStore = issuedStore,
                            sessionStore = sessions,
                            registry = registry,
                            issuerBaseUrl = issuerBase,
                        )
                    }
                }
                // All 5 admin routes require authentication (401).
                assertEquals(HttpStatusCode.Unauthorized, client.get("/api/admin/issued-credentials/types").status)
                assertEquals(HttpStatusCode.Unauthorized, client.get("/api/admin/issued-credentials/types/mDL/instances").status)
                assertEquals(HttpStatusCode.Unauthorized, client.get("/api/admin/issued-credentials/instances/abc123").status)
                assertEquals(
                    HttpStatusCode.Unauthorized,
                    client.post("/api/admin/issued-credentials/abc123/revoke") {
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.Unauthorized,
                    client.post("/api/admin/issued-credentials/instances/abc123/revoke-all") {
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    }.status,
                )

                // Both mutating POST routes require CSRF header (403).
                val cookie = loginAdmin(client)
                assertEquals(
                    HttpStatusCode.Forbidden,
                    client.post("/api/admin/issued-credentials/abc123/revoke") {
                        header(HttpHeaders.Cookie, cookie)
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.Forbidden,
                    client.post("/api/admin/issued-credentials/instances/abc123/revoke-all") {
                        header(HttpHeaders.Cookie, cookie)
                    }.status,
                )

                // Invalid / unknown IDs return 400 / 404.
                assertEquals(
                    HttpStatusCode.NotFound,
                    client.get("/api/admin/issued-credentials/types/no_such_type/instances") {
                        header(HttpHeaders.Cookie, cookie)
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.NotFound,
                    client.get("/api/admin/issued-credentials/instances/does_not_exist") {
                        header(HttpHeaders.Cookie, cookie)
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.NotFound,
                    client.post("/api/admin/issued-credentials/does_not_exist/revoke") {
                        header(HttpHeaders.Cookie, cookie)
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.NotFound,
                    client.post("/api/admin/issued-credentials/instances/does_not_exist/revoke-all") {
                        header(HttpHeaders.Cookie, cookie)
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.BadRequest,
                    client.get("/api/admin/issued-credentials/instances/bad!id") {
                        header(HttpHeaders.Cookie, cookie)
                    }.status,
                )
                assertEquals(HttpStatusCode.NotFound, client.get("/issuer/status-list/missing-list-0").status)
                assertEquals(HttpStatusCode.BadRequest, client.get("/issuer/status-list/bad!id").status)
            }
        } finally {
            auth.close()
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun recordIssuedBatchRejectsInFlightMintAfterRevokeAllAndRevokesAllocatedSlots() = runTest {
        val dir = Files.createTempDirectory("multipaz-revocation-race")
        val dbPath = dir.resolve("issuer.db").toString()
        val clock = MutableClock(Instant.fromEpochSeconds(Clock.System.now().epochSeconds))
        val storage = openIssuerDatabase(dbPath)
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase, clock = clock)
        val sessions = IssuanceSessionStore.create(storage, clock = clock)
        val issuedStore = IssuedCredentialStore.create(storage, clock = clock)
        val statusService = StatusListService(
            baseUrl = issuerBase,
            signer = StatusListSigner { groupKey ->
                val profile = IacaRootProfile.fromId(groupKey)!!
                keys.getDsSigningKey(profile, profile.defaultDsAlgorithm)
            },
            store = issuedStore.statusListStore,
            clock = clock,
        )

        try {
            val nowEpoch = clock.now().epochSeconds
            // Sub-case A: revokeSession + revokeAllForInstance finish between allocateSlots and recordIssuedBatch.
            val sessionA = sessions.createSession { id ->
                IssuanceSession(
                    id = id,
                    flowType = IssuanceSession.FLOW_AUTH_CODE,
                    configurationId = "mDL",
                    scope = "mDL",
                    clientId = "client-race-a",
                    walletDisplayName = "Race Wallet",
                    expiresAtEpochSeconds = nowEpoch + 3600,
                )
            }
            val initialSlotA = issuedStore.allocateSlots(
                listOf(IacaRootProfile.P384 to IssuedCredentialStore.FORMAT_MDOC)
            ).single()
            issuedStore.recordIssuedBatch(
                instanceId = sessionA.id,
                configurationId = "mDL",
                format = "mso_mdoc",
                walletName = "Race Wallet",
                clientId = "client-race-a",
                clientKeyThumbprint = "thumb-a",
                flowType = IssuanceSession.FLOW_AUTH_CODE,
                identityId = "erika_mustermann",
                holderName = "Erika Mustermann",
                cardTitle = "Driver license",
                clientIp = "203.0.113.10",
                issuedCredentials = listOf(
                    NewIssuedCredentialEntry(
                        iacaRoot = IacaRootProfile.P384,
                        issuerSigningAlg = "ESP256",
                        useLegacyCoseAlg = true,
                        digestAlg = "SHA256",
                        clientIp = "203.0.113.10",
                        issuedAtEpochSeconds = nowEpoch,
                        expiresAtEpochSeconds = nowEpoch + 86_400,
                        isRefresh = false,
                        statusListId = initialSlotA.listId,
                        statusListIndex = initialSlotA.index,
                    )
                ),
                isSessionRevoked = { sessions.getSession(sessionA.id)?.revoked == true },
            )

            // In-flight mint allocates a slot before revoke-all executes.
            val inFlightSlotA = issuedStore.allocateSlots(
                listOf(IacaRootProfile.P384 to IssuedCredentialStore.FORMAT_MDOC)
            ).single()
            val revBefore = assertNotNull(issuedStore.getStatusListSnapshot(inFlightSlotA.listId)).revision
            assertTrue(sessions.revokeSession(sessionA.id))
            issuedStore.revokeAllForInstance(sessionA.id, issuerBase)

            assertFailsWith<WalletInstanceRevokedException> {
                issuedStore.recordIssuedBatch(
                    instanceId = sessionA.id,
                    configurationId = "mDL",
                    format = "mso_mdoc",
                    walletName = "Race Wallet",
                    clientId = "client-race-a",
                    clientKeyThumbprint = "thumb-a",
                    flowType = IssuanceSession.FLOW_AUTH_CODE,
                    identityId = "erika_mustermann",
                    holderName = "Erika Mustermann",
                    cardTitle = "Driver license",
                    clientIp = "198.51.100.42",
                    issuedCredentials = listOf(
                        NewIssuedCredentialEntry(
                            iacaRoot = IacaRootProfile.P384,
                            issuerSigningAlg = "ESP256",
                            useLegacyCoseAlg = true,
                            digestAlg = "SHA256",
                            clientIp = "198.51.100.42",
                            issuedAtEpochSeconds = nowEpoch,
                            expiresAtEpochSeconds = nowEpoch + 86_400,
                            isRefresh = true,
                            statusListId = inFlightSlotA.listId,
                            statusListIndex = inFlightSlotA.index,
                        )
                    ),
                    isSessionRevoked = { sessions.getSession(sessionA.id)?.revoked == true },
                )
            }
            val snapA = assertNotNull(issuedStore.getStatusListSnapshot(inFlightSlotA.listId))
            assertTrue(inFlightSlotA.index in snapA.revokedIndices, "In-flight slot A must be marked revoked")
            assertTrue(snapA.revision > revBefore)
            assertEquals(1, issuedStore.getInstanceDetail(sessionA.id, issuerBase).credentials.size)

            // Verify via StatusListService + CachingRevocationChecker that in-flight slot A is INVALID.
            val checkEngine = object : HttpClientEngineBase("race-check") {
                override val config: HttpClientEngineConfig = HttpClientEngineConfig()
                override val supportedCapabilities: Set<HttpClientEngineCapability<*>> = setOf(HttpTimeoutCapability)

                @OptIn(InternalAPI::class)
                override suspend fun execute(data: HttpRequestData): HttpResponseData {
                    val context = callContext()
                    val listId = URI(data.url.toString()).rawPath.substringAfterLast('/')
                    val res = statusService.getStatusList(
                        listId = listId,
                        acceptHeader = data.headers[HttpHeaders.Accept],
                        ifNoneMatchHeader = data.headers[HttpHeaders.IfNoneMatch],
                    )
                    return when (res) {
                        is StatusListHttpResult.Ok -> HttpResponseData(
                            statusCode = HttpStatusCode.OK,
                            requestTime = GMTDate(),
                            headers = headersOf(
                                HttpHeaders.ContentType to listOf(res.mediaType),
                                HttpHeaders.ETag to listOf(res.etag),
                            ),
                            version = HttpProtocolVersion.HTTP_1_1,
                            body = ByteReadChannel(res.bytes.toByteArray()),
                            callContext = context,
                        )
                        is StatusListHttpResult.NotModified -> HttpResponseData(
                            statusCode = HttpStatusCode.NotModified,
                            requestTime = GMTDate(),
                            headers = headersOf(HttpHeaders.ETag to listOf(res.etag)),
                            version = HttpProtocolVersion.HTTP_1_1,
                            body = ByteReadChannel.Empty,
                            callContext = context,
                        )
                        else -> HttpResponseData(
                            statusCode = HttpStatusCode.NotFound,
                            requestTime = GMTDate(),
                            headers = headersOf(),
                            version = HttpProtocolVersion.HTTP_1_1,
                            body = ByteReadChannel.Empty,
                            callContext = context,
                        )
                    }
                }
            }
            val checker = CachingRevocationChecker(EphemeralStorage(), HttpClient(checkEngine))
            val resA = checker.check(
                revocationStatus = RevocationStatus.StatusList(
                    idx = inFlightSlotA.index,
                    uri = statusService.statusListUri(inFlightSlotA.listId),
                    certificate = null,
                ),
                issuerCert = keys.getIacaCert(IacaRootProfile.P384),
                onlyTrusted = true,
                atTime = clock.now(),
            )
            assertEquals(RevocationCheckState.INVALID, resA.state)

            // Sub-case B: only sessionStore.revokeSession ran so far (before revokeAllForInstance updates the store).
            val sessionB = sessions.createSession { id ->
                IssuanceSession(
                    id = id,
                    flowType = IssuanceSession.FLOW_AUTH_CODE,
                    configurationId = "mDL",
                    scope = "mDL",
                    clientId = "client-race-b",
                    walletDisplayName = "Race Wallet",
                    expiresAtEpochSeconds = nowEpoch + 3600,
                )
            }
            val inFlightSlotB = issuedStore.allocateSlots(
                listOf(IacaRootProfile.ML_DSA_65 to IssuedCredentialStore.FORMAT_MDOC)
            ).single()
            assertTrue(sessions.revokeSession(sessionB.id))

            assertFailsWith<WalletInstanceRevokedException> {
                issuedStore.recordIssuedBatch(
                    instanceId = sessionB.id,
                    configurationId = "mDL",
                    format = "mso_mdoc",
                    walletName = "Race Wallet",
                    clientId = "client-race-b",
                    clientKeyThumbprint = "thumb-b",
                    flowType = IssuanceSession.FLOW_AUTH_CODE,
                    identityId = "erika_mustermann",
                    holderName = "Erika Mustermann",
                    cardTitle = "Driver license",
                    clientIp = "203.0.113.20",
                    issuedCredentials = listOf(
                        NewIssuedCredentialEntry(
                            iacaRoot = IacaRootProfile.ML_DSA_65,
                            issuerSigningAlg = "ML_DSA_65",
                            useLegacyCoseAlg = false,
                            digestAlg = "SHA256",
                            clientIp = "203.0.113.20",
                            issuedAtEpochSeconds = nowEpoch,
                            expiresAtEpochSeconds = nowEpoch + 86_400,
                            isRefresh = false,
                            statusListId = inFlightSlotB.listId,
                            statusListIndex = inFlightSlotB.index,
                        )
                    ),
                    isSessionRevoked = { sessions.getSession(sessionB.id)?.revoked == true },
                )
            }
            val snapB = assertNotNull(issuedStore.getStatusListSnapshot(inFlightSlotB.listId))
            assertTrue(inFlightSlotB.index in snapB.revokedIndices, "In-flight slot B must be marked revoked")
            val resB = checker.check(
                revocationStatus = RevocationStatus.StatusList(
                    idx = inFlightSlotB.index,
                    uri = statusService.statusListUri(inFlightSlotB.listId),
                    certificate = null,
                ),
                issuerCert = keys.getIacaCert(IacaRootProfile.ML_DSA_65),
                onlyTrusted = true,
                atTime = clock.now(),
            )
            assertEquals(RevocationCheckState.INVALID, resB.state)
            assertTrue(issuedStore.listInstancesForType("mDL").none { it.instanceId == sessionB.id })
        } finally {
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun revokeAndDeleteInstanceRemovesRecordRetainsRevokedBitsAndBlocksSession() = runTest {
        val dir = Files.createTempDirectory("multipaz-revoke-delete")
        val dbPath = dir.resolve("issuer.db").toString()
        val clock = MutableClock(Instant.fromEpochSeconds(Clock.System.now().epochSeconds))
        val storage = openIssuerDatabase(dbPath)
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase, clock = clock)
        val wallets = TrustedWalletStore.create(storage, defaultResourcePath = null)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage, clock = clock)
        val issuedStore = IssuedCredentialStore.create(storage, clock = clock)
        val nonces = IssuerNonceStore(clock = clock)
        val registry = ToolsCredentialFactoryRegistry()
        val service = OpenId4VciService(
            issuerBaseUrl = issuerBase,
            keyService = keys,
            walletStore = wallets,
            systemOfRecordStore = sor,
            sessionStore = sessions,
            nonceStore = nonces,
            registry = registry,
            issuedCredentialStore = issuedStore,
            clock = clock,
        )
        val auth = AdminAuthService(keys, adminPassword = adminPassword, clock = clock)

        try {
            val wallet = createWalletKeys("Delete Test Wallet", "client-del-1")
            wallets.addWallet(
                wallet.name,
                wallet.walletAttKey.certChain.certificates.first().toPem(),
                wallet.keyAttKey.certChain.certificates.first().toPem(),
            )
            val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
            val offer = service.createPreauthorizedOffer(PreauthorizedOfferRequestDto("mDL", erika.id))

            testApplication {
                application {
                    routing {
                        configureIssuerEndpoints(service = service)
                        configureAdminEndpoints(
                            authService = auth,
                            walletStore = wallets,
                            systemOfRecordStore = sor,
                            trustedProxies = emptySet(),
                            issuedCredentialStore = issuedStore,
                            sessionStore = sessions,
                            registry = registry,
                            issuerBaseUrl = issuerBase,
                        )
                    }
                }
                val (accessToken, refreshToken) = redeemPreauthOfferForTokens(client, wallet, offer.offerUri, clock.now())
                val (credStatus, creds) = requestBatchCredentials(client, wallet, accessToken, "mDL", batchSize = 1, now = clock.now())
                assertEquals(HttpStatusCode.OK, credStatus)
                // Default ISO mdoc revocation uses Identifier List only.
                val statusRef = assertIs<RevocationStatus.IdentifierList>(decodeMdocRevocationStatus(creds.single()))
                val inst = issuedStore.listInstancesForType("mDL").single()

                // Auth, CSRF, and ID validation checks.
                assertEquals(
                    HttpStatusCode.Unauthorized,
                    client.delete("/api/admin/issued-credentials/instances/${inst.instanceId}") {
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    }.status,
                )
                val cookie = loginAdmin(client)
                assertEquals(
                    HttpStatusCode.Forbidden,
                    client.delete("/api/admin/issued-credentials/instances/${inst.instanceId}") {
                        header(HttpHeaders.Cookie, cookie)
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.BadRequest,
                    client.delete("/api/admin/issued-credentials/instances/bad!id") {
                        header(HttpHeaders.Cookie, cookie)
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    }.status,
                )
                assertEquals(
                    HttpStatusCode.NotFound,
                    client.delete("/api/admin/issued-credentials/instances/does_not_exist") {
                        header(HttpHeaders.Cookie, cookie)
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    }.status,
                )

                // Allocate an in-flight status-list and identifier-list slot before deleting the instance.
                val inFlightSlot = issuedStore.allocateSlots(
                    listOf(IacaRootProfile.P384 to IssuedCredentialStore.FORMAT_MDOC)
                ).single()
                val inFlightIdSlot = issuedStore.allocateIdentifierSlots(
                    listOf(IacaRootProfile.P384)
                ).single()

                val deleteResp = client.delete("/api/admin/issued-credentials/instances/${inst.instanceId}") {
                    header(HttpHeaders.Cookie, cookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.NoContent, deleteResp.status)

                // Removed from admin list.
                assertTrue(issuedStore.listInstancesForType("mDL").isEmpty())
                assertEquals(
                    HttpStatusCode.NotFound,
                    client.get("/api/admin/issued-credentials/instances/${inst.instanceId}") {
                        header(HttpHeaders.Cookie, cookie)
                    }.status,
                )

                // Refresh & /credential are rejected.
                val (attCh, asDn) = fetchChallenge(client)
                val refAtt = buildWalletAttestation(wallet, clock.now())
                val refPop = buildClientPop(wallet, attCh, clock.now())
                val refDpop = buildDPoP(wallet, "$issuerBase/token", asDn, now = clock.now())
                val refResp = client.submitForm(
                    url = "/issuer/token",
                    formParameters = Parameters.build {
                        append("grant_type", "refresh_token")
                        append("refresh_token", refreshToken)
                        append("client_id", wallet.clientId)
                    },
                ) {
                    header("OAuth-Client-Attestation", refAtt)
                    header("OAuth-Client-Attestation-PoP", refPop)
                    header("DPoP", refDpop)
                }
                assertEquals(HttpStatusCode.BadRequest, refResp.status)
                assertEquals(
                    HttpStatusCode.Unauthorized,
                    requestBatchCredentials(client, wallet, accessToken, "mDL", batchSize = 1, now = clock.now()).first,
                )

                // In-flight recordIssuedBatch cannot recreate the deleted instance and revokes the allocated slot.
                assertFailsWith<WalletInstanceRevokedException> {
                    issuedStore.recordIssuedBatch(
                        instanceId = inst.instanceId,
                        configurationId = "mDL",
                        format = "mso_mdoc",
                        walletName = wallet.name,
                        clientId = wallet.clientId,
                        clientKeyThumbprint = "thumb",
                        flowType = IssuanceSession.FLOW_PRE_AUTHORIZED,
                        identityId = erika.id,
                        holderName = erika.displayName,
                        cardTitle = "Driver license",
                        clientIp = "203.0.113.10",
                        issuedCredentials = listOf(
                            NewIssuedCredentialEntry(
                                iacaRoot = IacaRootProfile.P384,
                                issuerSigningAlg = "ESP256",
                                useLegacyCoseAlg = true,
                                digestAlg = "SHA256",
                                clientIp = "203.0.113.10",
                                issuedAtEpochSeconds = clock.now().epochSeconds,
                                expiresAtEpochSeconds = clock.now().epochSeconds + 86_400,
                                isRefresh = true,
                                statusListId = inFlightSlot.listId,
                                statusListIndex = inFlightSlot.index,
                                identifierListId = inFlightIdSlot.listId,
                                identifierListIdentifierHex = inFlightIdSlot.identifier.toHex(),
                            )
                        ),
                        isSessionRevoked = { sessions.getSession(inst.instanceId)?.revoked == true },
                    )
                }
                assertTrue(issuedStore.listInstancesForType("mDL").isEmpty())

                // Reopen SQLite and verify revoked bits survive deletion & restart.
                val checker = createBridgeChecker(client)
                val checkIssued = checker.check(
                    revocationStatus = statusRef,
                    issuerCert = keys.getIacaCert(IacaRootProfile.P384),
                    onlyTrusted = true,
                    atTime = clock.now(),
                    bypassCache = true,
                )
                assertEquals(RevocationCheckState.INVALID, checkIssued.state)
                val restartedIssued = IssuedCredentialStore.create(openIssuerDatabase(dbPath), clock = clock)
                val restartedSnap = assertNotNull(restartedIssued.getStatusListSnapshot(inFlightSlot.listId))
                assertTrue(inFlightSlot.index in restartedSnap.revokedIndices)
                val idListId = URI(statusRef.uri).rawPath.substringAfterLast('/')
                val restartedIdSnap = assertNotNull(restartedIssued.identifierListStore.getIdentifierListSnapshot(idListId))
                assertTrue(statusRef.id in restartedIdSnap.revokedIdentifiers)
                val inFlightIdSnap = assertNotNull(restartedIssued.identifierListStore.getIdentifierListSnapshot(inFlightIdSlot.listId))
                assertTrue(inFlightIdSlot.identifier in inFlightIdSnap.revokedIdentifiers)
                assertTrue(restartedIssued.listInstancesForType("mDL").isEmpty())
            }
        } finally {
            auth.close()
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun identityOrderingIsDeterministicAcrossReopenAndCustomAdditions() = runTest {
        val dir = Files.createTempDirectory("multipaz-id-order")
        val dbPath = dir.resolve("issuer.db").toString()
        val expectedBuiltIns = listOf(
            "erika_mustermann",
            "max_mustermann",
            "phileas_foggbottom",
            "jay_peg_y2k",
            "maya_chen",
            "liam_oconnor",
            "dorothy_vance",
        )
        val sor1 = SystemOfRecordStore.create(openIssuerDatabase(dbPath))
        sor1.createIdentity(
            UpsertIdentityRequestDto(
                id = "zara_custom",
                givenName = "Zara",
                familyName = "Tester",
                birthDate = "1995-04-12",
            )
        )
        sor1.createIdentity(
            UpsertIdentityRequestDto(
                id = "alice_custom",
                givenName = "Alice",
                familyName = "Tester",
                birthDate = "1992-01-20",
            )
        )
        val expectedAll = expectedBuiltIns + listOf("alice_custom", "zara_custom")
        assertEquals(expectedAll, sor1.listIdentitySummaries().map { it.id })
        assertEquals(expectedAll, sor1.listAdminIdentities().map { it.id })

        // Reopen SQLite (where table enumeration order may differ from seed order).
        val sor2 = SystemOfRecordStore.create(openIssuerDatabase(dbPath))
        assertEquals(expectedAll, sor2.listIdentitySummaries().map { it.id })
        assertEquals(expectedAll, sor2.listAdminIdentities().map { it.id })
        dir.toFile().deleteRecursively()
    }

    @Test
    fun identityLessCredentialsAndCompactMultipazLogo() = runTest {
        val dir = Files.createTempDirectory("multipaz-identityless")
        val dbPath = dir.resolve("issuer.db").toString()
        val storage = openIssuerDatabase(dbPath)
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase)
        val wallets = TrustedWalletStore.create(storage, defaultResourcePath = null)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage)
        val issuedStore = IssuedCredentialStore.create(storage)
        val registry = ToolsCredentialFactoryRegistry()
        val service = OpenId4VciService(
            issuerBaseUrl = issuerBase,
            keyService = keys,
            walletStore = wallets,
            systemOfRecordStore = sor,
            sessionStore = sessions,
            nonceStore = IssuerNonceStore(),
            registry = registry,
            issuedCredentialStore = issuedStore,
        )
        try {
            val wallet = createWalletKeys("Movie Wallet", "client-movie-1")
            wallets.addWallet(
                wallet.name,
                wallet.walletAttKey.certChain.certificates.first().toPem(),
                wallet.keyAttKey.certChain.certificates.first().toPem(),
            )
            testApplication {
                application {
                    routing { configureIssuerEndpoints(service = service) }
                }

                // 1. Logo is a compact 256x256 PNG under 25 KB.
                val logoResp = client.get("/issuer/assets/logo.png")
                assertEquals(HttpStatusCode.OK, logoResp.status)
                val logoBytes = logoResp.bodyAsBytes()
                assertTrue(logoBytes.size < 25 * 1024, "Expected logo.png < 25 KB, got ${logoBytes.size} bytes")
                val logoImg = javax.imageio.ImageIO.read(logoBytes.inputStream())
                assertEquals(256, logoImg.width)
                assertEquals(256, logoImg.height)

                // 2. /api/issuer/info flags identity-less credential types accurately.
                val info = json.parseToJsonElement(client.get("/api/issuer/info").bodyAsText()).jsonObject
                val credsById = info["credentials"]!!.jsonArray.associateBy {
                    it.jsonObject["configuration_id"]!!.jsonPrimitive.content
                }
                for (id in listOf("utopia_movie_ticket_mdoc", "utopia_movie_ticket_sd_jwt", "payment_sca_sd_jwt")) {
                    assertFalse(
                        credsById.getValue(id).jsonObject["requires_identity"]!!.jsonPrimitive.boolean,
                        "Expected requires_identity=false for $id",
                    )
                }
                assertTrue(credsById.getValue("mDL").jsonObject["requires_identity"]!!.jsonPrimitive.boolean)
                assertTrue(credsById.getValue("payment_sca_mdoc").jsonObject["requires_identity"]!!.jsonPrimitive.boolean)

                // 3. Draft, card-art preview, and pre-authorized offer succeed without identity_id.
                for (id in listOf("utopia_movie_ticket_mdoc", "utopia_movie_ticket_sd_jwt", "payment_sca_sd_jwt")) {
                    val draftResp = client.get("/api/issuer/draft?configuration_id=$id")
                    assertEquals(HttpStatusCode.OK, draftResp.status, "Draft failed for $id: ${draftResp.bodyAsText()}")
                    val previewResp = client.post("/api/issuer/card-art-preview") {
                        contentType(ContentType.Application.Json)
                        setBody("""{"configuration_id":"$id"}""")
                    }
                    assertEquals(HttpStatusCode.OK, previewResp.status, "Preview failed for $id: ${previewResp.bodyAsText()}")
                }
                // Identity-requiring credential still rejects missing identity_id.
                assertEquals(HttpStatusCode.BadRequest, client.get("/api/issuer/draft?configuration_id=mDL").status)

                // 4. End-to-end keyless issuance without identity_id records empty holderName.
                val offerResp = client.post("/api/issuer/preauthorized-offer") {
                    contentType(ContentType.Application.Json)
                    setBody("""{"configuration_id":"utopia_movie_ticket_mdoc"}""")
                }
                assertEquals(HttpStatusCode.OK, offerResp.status, "Offer failed: ${offerResp.bodyAsText()}")
                val offer = json.decodeFromString(PreauthorizedOfferResponseDto.serializer(), offerResp.bodyAsText())
                val (accessToken, _) = redeemPreauthOfferForTokens(client, wallet, offer.offerUri)
                val (cNonce, rsDpopNonce) = fetchCNonce(client)
                val dpopJwt = buildDPoP(wallet, "$issuerBase/credential", rsDpopNonce, accessToken = accessToken)
                val credResp = client.post("/issuer/credential") {
                    contentType(ContentType.Application.Json)
                    header("Authorization", "DPoP $accessToken")
                    header("DPoP", dpopJwt)
                    setBody("""{"credential_configuration_id":"utopia_movie_ticket_mdoc"}""")
                }
                assertEquals(HttpStatusCode.OK, credResp.status, "Credential failed: ${credResp.bodyAsText()}")
                val inst = issuedStore.listInstancesForType("utopia_movie_ticket_mdoc").single()
                assertEquals("", inst.identityId)
                assertEquals("", inst.holderName)
            }
        } finally {
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun revocationOptionsModesAcrossFlowsMpzPassAndAdmin() = runTest {
        val dir = Files.createTempDirectory("multipaz-revocation-modes")
        val dbPath = dir.resolve("issuer.db").toString()
        val clock = MutableClock(Instant.fromEpochSeconds(Clock.System.now().epochSeconds))
        val storage = openIssuerDatabase(dbPath)
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase, clock = clock)
        val wallets = TrustedWalletStore.create(storage, defaultResourcePath = null)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage, clock = clock)
        val issuedStore = IssuedCredentialStore.create(storage, clock = clock)
        val registry = ToolsCredentialFactoryRegistry()
        val service = OpenId4VciService(
            issuerBaseUrl = issuerBase,
            keyService = keys,
            walletStore = wallets,
            systemOfRecordStore = sor,
            sessionStore = sessions,
            nonceStore = IssuerNonceStore(clock = clock),
            registry = registry,
            issuedCredentialStore = issuedStore,
            clock = clock,
        )
        val auth = AdminAuthService(keys, adminPassword = adminPassword, clock = clock)

        try {
            val wallet = createWalletKeys("Modes Wallet", "client-modes-1")
            wallets.addWallet(
                wallet.name,
                wallet.walletAttKey.certChain.certificates.first().toPem(),
                wallet.keyAttKey.certChain.certificates.first().toPem(),
            )
            val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
            val mdlBase = registry.byId.getValue("mDL").buildDraft(erika, sor, clock.now())
            val sdBase = registry.byId.getValue("pid_sd_jwt").buildDraft(erika, sor, clock.now())
            assertEquals(
                CredentialRevocationOptionsDto(useStatusList = false, useIdentifierList = true),
                mdlBase.revocationOptions,
            )
            assertEquals(
                CredentialRevocationOptionsDto(useStatusList = true, useIdentifierList = false),
                sdBase.revocationOptions,
            )

            testApplication {
                application {
                    routing {
                        configureIssuerEndpoints(service = service)
                        configureAdminEndpoints(
                            authService = auth,
                            walletStore = wallets,
                            systemOfRecordStore = sor,
                            trustedProxies = emptySet(),
                            issuedCredentialStore = issuedStore,
                            sessionStore = sessions,
                            registry = registry,
                            issuerBaseUrl = issuerBase,
                        )
                    }
                }
                val adminCookie = loginAdmin(client)
                val checker = createBridgeChecker(client)

                // Helper to issue one mDL credential with specific revocationOptions via Pre-Auth.
                suspend fun issueMdlPreAuth(opts: CredentialRevocationOptionsDto): Pair<RevocationStatus?, String> {
                    val offer = service.createPreauthorizedOffer(
                        PreauthorizedOfferRequestDto("mDL", erika.id, draft = mdlBase.copy(revocationOptions = opts))
                    )
                    val (accessToken, refreshToken) = redeemPreauthOfferForTokens(client, wallet, offer.offerUri, clock.now())
                    val (status, creds) = requestBatchCredentials(client, wallet, accessToken, "mDL", batchSize = 1, now = clock.now())
                    assertEquals(HttpStatusCode.OK, status)
                    return decodeMdocRevocationStatus(creds.single()) to refreshToken
                }

                // 1. NONE mode: no revocation status embedded, persisted, admin revoke returns 400, revoke-all leaves it unrevoked.
                val (noneStatus, noneRefresh) = issueMdlPreAuth(CredentialRevocationOptionsDto(false, false))
                assertNull(noneStatus)
                val noneInst = issuedStore.listInstancesForType("mDL").single()
                val noneCred = issuedStore.getInstanceDetail(noneInst.instanceId, issuerBase).credentials.single()
                assertNull(noneCred.statusListId)
                assertNull(noneCred.identifierListId)
                val badRevoke = client.post("/api/admin/issued-credentials/${noneCred.id}/revoke") {
                    header(HttpHeaders.Cookie, adminCookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.BadRequest, badRevoke.status)
                // MSO refresh also preserves NONE mode.
                val (attCh, asDn) = fetchChallenge(client)
                val refAtt = buildWalletAttestation(wallet, clock.now())
                val refPop = buildClientPop(wallet, attCh, clock.now())
                val refDpop = buildDPoP(wallet, "$issuerBase/token", asDn, now = clock.now())
                val refResp = client.submitForm(
                    url = "/issuer/token",
                    formParameters = Parameters.build {
                        append("grant_type", "refresh_token")
                        append("refresh_token", noneRefresh)
                        append("client_id", wallet.clientId)
                    },
                ) {
                    header("OAuth-Client-Attestation", refAtt)
                    header("OAuth-Client-Attestation-PoP", refPop)
                    header("DPoP", refDpop)
                }
                assertEquals(HttpStatusCode.OK, refResp.status)
                val refAccess = json.parseToJsonElement(refResp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content
                val (refSt, refCreds) = requestBatchCredentials(client, wallet, refAccess, "mDL", batchSize = 1, now = clock.now())
                assertEquals(HttpStatusCode.OK, refSt)
                assertNull(decodeMdocRevocationStatus(refCreds.single()))
                // Revoke-all sets revokedAllAtEpochSeconds while leaving unrevocable creds unrevoked.
                val revokeAllResp = client.post("/api/admin/issued-credentials/instances/${noneInst.instanceId}/revoke-all") {
                    header(HttpHeaders.Cookie, adminCookie)
                    header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                }
                assertEquals(HttpStatusCode.OK, revokeAllResp.status)
                val noneDetailAfter = json.decodeFromString(AdminWalletInstanceDetailDto.serializer(), revokeAllResp.bodyAsText())
                assertNotNull(noneDetailAfter.instance.revokedAllAtEpochSeconds)
                assertEquals(0, noneDetailAfter.instance.revokedCredentials)

                // 2. STATUS_LIST only.
                val (slOnlyStatus, _) = issueMdlPreAuth(CredentialRevocationOptionsDto(true, false))
                assertIs<RevocationStatus.StatusList>(slOnlyStatus)

                // 3. IDENTIFIER_LIST only (Pre-Auth + revoke flips IdentifierList to INVALID).
                val (idOnlyStatus, _) = issueMdlPreAuth(CredentialRevocationOptionsDto(false, true))
                val idOnly = assertIs<RevocationStatus.IdentifierList>(idOnlyStatus)
                assertEquals(
                    RevocationCheckState.VALID,
                    checker.check(idOnly, keys.getIacaCert(IacaRootProfile.P384), onlyTrusted = true, atTime = clock.now()).state,
                )
                val idInst = issuedStore.listInstancesForType("mDL").first {
                    issuedStore.getInstanceDetail(it.instanceId, issuerBase).credentials.any { c ->
                        c.statusListId == null && c.identifierListId != null
                    }
                }
                val idCred = issuedStore.getInstanceDetail(idInst.instanceId, issuerBase).credentials.single()
                assertEquals(
                    HttpStatusCode.OK,
                    client.post("/api/admin/issued-credentials/${idCred.id}/revoke") {
                        header(HttpHeaders.Cookie, adminCookie)
                        header(AdminAuthService.CSRF_HEADER_NAME, AdminAuthService.CSRF_HEADER_VALUE)
                    }.status,
                )
                assertEquals(
                    RevocationCheckState.INVALID,
                    checker.check(idOnly, keys.getIacaCert(IacaRootProfile.P384), onlyTrusted = true, atTime = clock.now(), bypassCache = false).state,
                )

                // 4. MpzPass honors all 4 modes.
                suspend fun generateMpzPassMsoRevocation(opts: CredentialRevocationOptionsDto): RevocationStatus? {
                    val res = service.generateMpzPass(
                        MpzPassGenerateRequestDto(
                            configurationId = "mDL",
                            identityId = erika.id,
                            draft = mdlBase.copy(revocationOptions = opts),
                        )
                    )
                    val bytes = client.get("/issuer/mpzpass/${res.token}.mpzpass").bodyAsBytes()
                    val pass = MpzPass.fromDataItem(Cbor.decode(ByteString(bytes)))
                    return MobileSecurityObject.fromDataItem(Cbor.decode(pass.isoMdoc.single().issuerAuth.payload!!).asTaggedEncodedCbor).revocationStatus
                }
                assertNull(generateMpzPassMsoRevocation(CredentialRevocationOptionsDto(false, false)))
                assertIs<RevocationStatus.StatusList>(generateMpzPassMsoRevocation(CredentialRevocationOptionsDto(true, false)))
                assertIs<RevocationStatus.IdentifierList>(generateMpzPassMsoRevocation(CredentialRevocationOptionsDto(false, true)))
                assertIs<RevocationStatus.Combined>(generateMpzPassMsoRevocation(CredentialRevocationOptionsDto(true, true)))

                // 5. SD-JWT VC rejects use_identifier_list=true.
                assertFailsWith<IllegalArgumentException> {
                    service.createPreauthorizedOffer(
                        PreauthorizedOfferRequestDto(
                            "pid_sd_jwt",
                            erika.id,
                            draft = sdBase.copy(revocationOptions = CredentialRevocationOptionsDto(true, true)),
                        )
                    )
                }
                assertFailsWith<IllegalArgumentException> {
                    service.generateMpzPass(
                        MpzPassGenerateRequestDto(
                            configurationId = "pid_sd_jwt",
                            identityId = erika.id,
                            draft = sdBase.copy(revocationOptions = CredentialRevocationOptionsDto(false, true)),
                        )
                    )
                }
            }
        } finally {
            auth.close()
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }
}
