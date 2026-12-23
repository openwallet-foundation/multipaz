package org.multipaz.issuer

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.buildX509Cert
import org.multipaz.issuer.openid4vci.CredentialMintResult
import org.multipaz.issuer.openid4vci.IssuanceSession
import org.multipaz.issuer.openid4vci.IssuanceSessionStore
import org.multipaz.issuer.openid4vci.IssuerDisplayMetadata
import org.multipaz.issuer.openid4vci.IssuerHttpRequest
import org.multipaz.issuer.openid4vci.IssuerHttpResponse
import org.multipaz.issuer.openid4vci.IssuerNonceStore
import org.multipaz.issuer.openid4vci.OpaqueTokenCipher
import org.multipaz.issuer.openid4vci.OpaqueTokenPurpose
import org.multipaz.issuer.openid4vci.OpenId4VciCredentialConfiguration
import org.multipaz.issuer.openid4vci.OpenId4VciException
import org.multipaz.issuer.openid4vci.OpenId4VciServer
import org.multipaz.issuer.openid4vci.PermissiveWalletTrustVerifier
import org.multipaz.issuer.openid4vci.PreAuthorizedOfferRequest
import org.multipaz.issuer.openid4vci.PreAuthorizedTxCodeSpec
import org.multipaz.issuer.openid4vci.ProofPolicy
import org.multipaz.issuer.openid4vci.ProofPolicyResolver
import org.multipaz.issuer.openid4vci.TrustedWalletEntry
import org.multipaz.issuer.openid4vci.WalletTrustVerifier
import org.multipaz.issuer.openid4vci.X509WalletTrustVerifier
import org.multipaz.provisioning.CredentialFormat
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import org.multipaz.webtoken.ChallengeInvalidException
import org.multipaz.webtoken.buildJwt
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.Security
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlin.uuid.Uuid

internal fun ensureBc() {
    if (Security.getProviders().firstOrNull()?.name != BouncyCastleProvider.PROVIDER_NAME) {
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        Security.insertProviderAt(BouncyCastleProvider(), 1)
    }
}

internal class MutableTestClock(var current: Instant) : Clock {
    override fun now(): Instant = current
    fun advance(duration: Duration) {
        current += duration
    }
}

internal data class TestWalletIdentity(
    val name: String,
    val clientId: String,
    val walletAttKey: AsymmetricKey.X509CertifiedExplicit,
    val keyAttKey: AsymmetricKey.X509CertifiedExplicit,
    val clientPopKey: EcPrivateKey,
    val dpopKey: EcPrivateKey,
) {
    fun toTrustedEntry(): TrustedWalletEntry = TrustedWalletEntry(
        id = name.lowercase(),
        displayName = name,
        walletAttestationCert = walletAttKey.certChain.certificates.first(),
        keyAttestationCert = keyAttKey.certChain.certificates.first(),
    )

    suspend fun walletAttestationJwt(now: Instant): String = buildJwt(
        type = "oauth-client-attestation+jwt",
        key = walletAttKey,
        creationTime = now,
        expiresIn = 1.hours,
    ) {
        put("iss", "https://wallet-backend.example.com")
        put("sub", clientId)
        putJsonObject("cnf") {
            put("jwk", clientPopKey.publicKey.toJwk())
        }
    }

    suspend fun walletAttestationPopJwt(
        audience: String,
        challenge: String,
        now: Instant,
        jti: String = Uuid.random().toString(),
        overrideKey: EcPrivateKey = clientPopKey,
    ): String = buildJwt(
        type = "oauth-client-attestation-pop+jwt",
        key = AsymmetricKey.anonymous(overrideKey, overrideKey.curve.defaultSigningAlgorithm),
        creationTime = now,
        expiresIn = 5.minutes,
    ) {
        put("iss", clientId)
        put("aud", audience)
        put("challenge", challenge)
        put("jti", jti)
    }

    suspend fun dpopJwt(
        htm: String,
        htu: String,
        now: Instant,
        nonce: String? = null,
        accessToken: String? = null,
        jti: String = Uuid.random().toString(),
        includeJwk: Boolean = true,
    ): String {
        val ath = accessToken?.let {
            Crypto.digest(Algorithm.SHA256, ByteString(it.encodeToByteArray())).toBase64Url()
        }
        return buildJwt(
            type = "dpop+jwt",
            key = AsymmetricKey.anonymous(dpopKey, dpopKey.curve.defaultSigningAlgorithm),
            creationTime = now,
            expiresIn = 5.minutes,
            header = {
                if (includeJwk) {
                    put("jwk", dpopKey.publicKey.toJwk())
                }
            },
        ) {
            put("htm", htm)
            put("htu", htu)
            put("jti", jti)
            if (nonce != null) put("nonce", nonce)
            if (ath != null) put("ath", ath)
        }
    }

    suspend fun keyAttestationProofJwt(
        cNonce: String,
        holderKey: EcPrivateKey,
        now: Instant,
        keyStorage: List<String> = listOf("iso_18045_high"),
        userAuth: List<String> = emptyList(),
        signingKey: AsymmetricKey.X509CertifiedExplicit = keyAttKey,
    ): String = buildJwt(
        type = "key-attestation+jwt",
        key = signingKey,
        creationTime = now,
        expiresIn = 5.minutes,
    ) {
        put("nonce", cNonce)
        putJsonArray("attested_keys") {
            add(holderKey.publicKey.toJwk())
        }
        if (keyStorage.isNotEmpty()) {
            putJsonArray("key_storage") { keyStorage.forEach { add(it) } }
        }
        if (userAuth.isNotEmpty()) {
            putJsonArray("user_authentication") { userAuth.forEach { add(it) } }
        }
    }
}

internal suspend fun createTestWallet(
    name: String,
    now: Instant,
    validity: Duration = 365.days,
    validFromOffset: Duration = (-1).days,
): TestWalletIdentity {
    ensureBc()
    val wPriv = Crypto.createEcPrivateKey(EcCurve.P256)
    val kPriv = Crypto.createEcPrivateKey(EcCurve.P256)
    val wCert = buildX509Cert(
        publicKey = wPriv.publicKey,
        signingKey = AsymmetricKey.anonymous(wPriv, Algorithm.ESP256),
        serialNumber = ASN1Integer.fromRandom(128),
        subject = X500Name.fromName("CN=$name Wallet Attestation,O=Test,C=US"),
        issuer = X500Name.fromName("CN=$name Wallet Attestation,O=Test,C=US"),
        validFrom = now + validFromOffset,
        validUntil = now + validity,
    ) {
        includeSubjectKeyIdentifier()
        setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
    }
    val kCert = buildX509Cert(
        publicKey = kPriv.publicKey,
        signingKey = AsymmetricKey.anonymous(kPriv, Algorithm.ESP256),
        serialNumber = ASN1Integer.fromRandom(128),
        subject = X500Name.fromName("CN=$name Key Attestation,O=Test,C=US"),
        issuer = X500Name.fromName("CN=$name Key Attestation,O=Test,C=US"),
        validFrom = now + validFromOffset,
        validUntil = now + validity,
    ) {
        includeSubjectKeyIdentifier()
        setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
    }
    return TestWalletIdentity(
        name = name,
        clientId = "https://wallet.example.com/$name",
        walletAttKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(wCert)), wPriv, Algorithm.ESP256),
        keyAttKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(kCert)), kPriv, Algorithm.ESP256),
        clientPopKey = Crypto.createEcPrivateKey(EcCurve.P256),
        dpopKey = Crypto.createEcPrivateKey(EcCurve.P256),
    )
}

class OpenId4VciServerTest {

    private suspend fun createFixture(
        issuerBaseUrl: String = "https://issuer.example.com",
        walletTrustVerifier: WalletTrustVerifier,
        clock: MutableTestClock,
        proofPolicyResolver: ProofPolicyResolver? = null,
        configs: List<OpenId4VciCredentialConfiguration>? = null,
    ): Pair<OpenId4VciServer, IssuanceSessionStore> {
        val storage = EphemeralStorage(clock = clock)
        val cipher = OpaqueTokenCipher.loadOrCreate(storage, clock = clock)
        val sessionStore = IssuanceSessionStore.create(storage, clock = clock)
        val nonceStore = IssuerNonceStore(clock = clock)
        val defaultConfigs = configs ?: listOf(
            OpenId4VciCredentialConfiguration(
                configurationId = "mDL",
                scope = "mDL",
                format = CredentialFormat.Mdoc("org.iso.18013.5.1.mDL"),
                displayName = "Mobile Driver's License",
                logoUri = "$issuerBaseUrl/assets/card-mdl.jpg",
                supportsKeyless = false,
            ),
            OpenId4VciCredentialConfiguration(
                configurationId = "ticket",
                scope = "ticket",
                format = CredentialFormat.SdJwt("urn:example:ticket:1"),
                displayName = "Event Ticket",
                supportsKeyless = true,
                defaultProofPolicy = ProofPolicy.keyless(),
            ),
        )
        val server = OpenId4VciServer(
            issuerBaseUrl = issuerBaseUrl,
            display = listOf(IssuerDisplayMetadata(name = "Example Issuer", logoUri = "$issuerBaseUrl/assets/logo.png")),
            configurations = defaultConfigs,
            walletTrustVerifier = walletTrustVerifier,
            credentialMinter = { req ->
                CredentialMintResult(
                    credentials = req.authenticationKeys.mapIndexed { idx, key ->
                        "cred:${req.configuration.configurationId}:${req.startCredentialIndex + idx}:${key != null}"
                    }
                )
            },
            tokenCipher = cipher,
            sessionStore = sessionStore,
            nonceStore = nonceStore,
            proofPolicyResolver = proofPolicyResolver,
            clock = clock,
        )
        return server to sessionStore
    }

    private fun parseQuery(url: String): Map<String, String> {
        val q = URI(url).rawQuery ?: return emptyMap()
        return q.split('&').filter { it.isNotEmpty() }.associate { pair ->
            val idx = pair.indexOf('=')
            val k = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8)
            val v = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8)
            k to v
        }
    }

    private suspend fun pkceChallenge(verifier: String): String =
        Crypto.digest(Algorithm.SHA256, ByteString(verifier.encodeToByteArray())).toBase64Url()

    @Test
    fun metadataSupportsRootAndSubpathAndProfiles() = runTest {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val wallet = createTestWallet("alpha", clock.current)
        val resolver = ProofPolicyResolver { slug ->
            when (slug) {
                "jwt-only" -> ProofPolicy(acceptJwt = true, acceptAttestation = false, acceptAndroidKeystoreAttestation = false)
                "keyless" -> ProofPolicy.keyless()
                else -> throw IllegalArgumentException("Unknown profile '$slug'")
            }
        }
        val (rootServer, _) = createFixture(
            issuerBaseUrl = "https://issuer.example.com",
            walletTrustVerifier = X509WalletTrustVerifier(listOf(wallet.toTrustedEntry())),
            clock = clock,
            proofPolicyResolver = resolver,
        )
        assertEquals("https://issuer.example.com/.well-known/openid-credential-issuer", rootServer.credentialIssuerMetadataUrl)
        assertEquals("https://issuer.example.com/.well-known/oauth-authorization-server", rootServer.oauthAuthorizationServerMetadataUrl)
        val rootOauthMeta = rootServer.buildOauthAuthorizationServerMetadata()
        assertEquals(
            listOf("openid_credential"),
            rootOauthMeta["authorization_details_types_supported"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        val rootMeta = rootServer.buildCredentialIssuerMetadata()
        assertEquals("https://issuer.example.com", rootMeta["credential_issuer"]!!.jsonPrimitive.content)
        assertEquals("https://issuer.example.com/credential", rootMeta["credential_endpoint"]!!.jsonPrimitive.content)

        val (subServer, _) = createFixture(
            issuerBaseUrl = "https://tools.multipaz.org/issuer",
            walletTrustVerifier = X509WalletTrustVerifier(listOf(wallet.toTrustedEntry())),
            clock = clock,
            proofPolicyResolver = resolver,
        )
        assertEquals("https://tools.multipaz.org/.well-known/openid-credential-issuer/issuer", subServer.credentialIssuerMetadataUrl)
        assertEquals("https://tools.multipaz.org/.well-known/oauth-authorization-server/issuer", subServer.oauthAuthorizationServerMetadataUrl)
        val jwtOauthMeta = subServer.buildOauthAuthorizationServerMetadata("jwt-only")
        assertEquals(
            listOf("openid_credential"),
            jwtOauthMeta["authorization_details_types_supported"]!!.jsonArray.map { it.jsonPrimitive.content },
        )
        val jwtProfileMeta = subServer.buildCredentialIssuerMetadata("jwt-only")
        assertEquals("https://tools.multipaz.org/issuer/p/jwt-only", jwtProfileMeta["credential_issuer"]!!.jsonPrimitive.content)
        val mdlProofs = jwtProfileMeta["credential_configurations_supported"]!!.jsonObject["mDL"]!!
            .jsonObject["proof_types_supported"]!!.jsonObject
        assertEquals(setOf("jwt"), mdlProofs.keys)

        val keylessMeta = subServer.buildCredentialIssuerMetadata("keyless")
        val keylessConfigs = keylessMeta["credential_configurations_supported"]!!.jsonObject
        assertNull(keylessConfigs["mDL"])
        assertNotNull(keylessConfigs["ticket"])

        assertFailsWith<OpenId4VciException> { subServer.buildCredentialIssuerMetadata("bogus") }
    }

    @Test
    fun authCodeFlowEndToEndAndNegativeSecurityChecks() = runTest {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val walletA = createTestWallet("walletA", clock.current)
        val walletB = createTestWallet("walletB", clock.current)
        val activeWallets = mutableListOf(walletA.toTrustedEntry(), walletB.toTrustedEntry())
        val (server, _) = createFixture(
            walletTrustVerifier = X509WalletTrustVerifier { activeWallets.toList() },
            clock = clock,
        )
        val baseUrl = server.normalizedIssuerBaseUrl

        // 1. Challenge.
        val chResp = server.handleChallenge()
        assertEquals(200, chResp.statusCode)
        val challenge1 = Json.parseToJsonElement(chResp.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content

        // 2. PAR.
        val verifier = "a".repeat(43)
        val redirectUri = "https://wallet.example.com/cb"
        val parResp = server.handlePar(
            IssuerHttpRequest(
                method = "POST",
                headers = mapOf(
                    "OAuth-Client-Attestation" to listOf(walletA.walletAttestationJwt(clock.current)),
                    "OAuth-Client-Attestation-PoP" to listOf(walletA.walletAttestationPopJwt(baseUrl, challenge1, clock.current)),
                    "DPoP" to listOf(walletA.dpopJwt("POST", "$baseUrl/par", clock.current)),
                ),
                formParameters = mapOf(
                    "client_id" to walletA.clientId,
                    "response_type" to "code",
                    "scope" to "mDL",
                    "redirect_uri" to redirectUri,
                    "code_challenge" to pkceChallenge(verifier),
                    "code_challenge_method" to "S256",
                    "state" to "xyz-state",
                ),
            )
        )
        assertEquals(201, parResp.statusCode)
        val parJson = Json.parseToJsonElement(parResp.body.toByteArray().decodeToString()).jsonObject
        val requestUri = parJson["request_uri"]!!.jsonPrimitive.content
        val challenge2 = parResp.headers.getValue("OAuth-Client-Attestation-Challenge")
        val dpopNonce1 = parResp.headers.getValue("DPoP-Nonce")

        // 3. Pending authorization + approval (RFC 9207 iss included).
        val pending = server.getPendingAuthorization(requestUri)
        assertEquals("wallet.example.com", pending.redirectHost)
        assertEquals("mDL", pending.configuration.configurationId)
        val redirectUrl = server.approveAuthorization(requestUri, buildJsonObject { put("holder", "erika") })
        val redirParams = parseQuery(redirectUrl)
        assertEquals(baseUrl, redirParams["iss"])
        assertEquals("xyz-state", redirParams["state"])
        val authCode = redirParams.getValue("code")

        // Re-approving must fail.
        assertFailsWith<OpenId4VciException> { server.approveAuthorization(requestUri) }

        // 4. Token exchange rejects wrong PKCE verifier without passing.
        val badTokenErr = assertFailsWith<OpenId4VciException> {
            server.handleToken(
                IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "OAuth-Client-Attestation" to listOf(walletA.walletAttestationJwt(clock.current)),
                        "OAuth-Client-Attestation-PoP" to listOf(walletA.walletAttestationPopJwt(baseUrl, challenge2, clock.current)),
                        "DPoP" to listOf(walletA.dpopJwt("POST", "$baseUrl/token", clock.current, nonce = dpopNonce1)),
                    ),
                    formParameters = mapOf(
                        "grant_type" to "authorization_code",
                        "code" to authCode,
                        "redirect_uri" to redirectUri,
                        "code_verifier" to "wrong".repeat(10),
                    ),
                )
            )
        }
        assertEquals("invalid_grant", badTokenErr.error)

        // Fresh challenge + DPoP nonce for valid token exchange.
        val ch3 = server.handleChallenge()
        val challenge3 = Json.parseToJsonElement(ch3.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val dpopNonce2 = ch3.headers.getValue("DPoP-Nonce")
        val tokenResp = server.handleToken(
            IssuerHttpRequest(
                method = "POST",
                headers = mapOf(
                    "OAuth-Client-Attestation" to listOf(walletA.walletAttestationJwt(clock.current)),
                    "OAuth-Client-Attestation-PoP" to listOf(walletA.walletAttestationPopJwt(baseUrl, challenge3, clock.current)),
                    "DPoP" to listOf(walletA.dpopJwt("POST", "$baseUrl/token", clock.current, nonce = dpopNonce2)),
                ),
                formParameters = mapOf(
                    "grant_type" to "authorization_code",
                    "code" to authCode,
                    "redirect_uri" to redirectUri,
                    "code_verifier" to verifier,
                ),
            )
        )
        assertEquals(200, tokenResp.statusCode)
        val tokenJson = Json.parseToJsonElement(tokenResp.body.toByteArray().decodeToString()).jsonObject
        val accessToken = tokenJson["access_token"]!!.jsonPrimitive.content
        val refreshToken = tokenJson["refresh_token"]!!.jsonPrimitive.content
        val challenge4 = tokenResp.headers.getValue("OAuth-Client-Attestation-Challenge")
        val dpopNonce3 = tokenResp.headers.getValue("DPoP-Nonce")

        // Single-use auth code replay rejected.
        val replayErr = assertFailsWith<OpenId4VciException> {
            server.handleToken(
                IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "OAuth-Client-Attestation" to listOf(walletA.walletAttestationJwt(clock.current)),
                        "OAuth-Client-Attestation-PoP" to listOf(walletA.walletAttestationPopJwt(baseUrl, challenge4, clock.current)),
                        "DPoP" to listOf(walletA.dpopJwt("POST", "$baseUrl/token", clock.current, nonce = dpopNonce3)),
                    ),
                    formParameters = mapOf(
                        "grant_type" to "authorization_code",
                        "code" to authCode,
                        "redirect_uri" to redirectUri,
                        "code_verifier" to verifier,
                    ),
                )
            )
        }
        assertEquals("invalid_grant", replayErr.error)

        // 5. Same-wallet binding: Wallet B's key attestation cert MUST be rejected in Wallet A's session!
        val nonce1Resp = server.handleNonce()
        val cNonce1 = Json.parseToJsonElement(nonce1Resp.body.toByteArray().decodeToString())
            .jsonObject["c_nonce"]!!.jsonPrimitive.content
        val rsNonce1 = nonce1Resp.headers.getValue("DPoP-Nonce")
        val holderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val crossWalletErr = assertFailsWith<OpenId4VciException> {
            server.handleCredential(
                IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "Authorization" to listOf("DPoP $accessToken"),
                        "DPoP" to listOf(walletA.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = rsNonce1, accessToken = accessToken)),
                    ),
                    body = buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") {
                            putJsonArray("attestation") {
                                add(walletA.keyAttestationProofJwt(cNonce1, holderKey, clock.current, signingKey = walletB.keyAttKey))
                            }
                        }
                    }.toString(),
                )
            )
        }
        assertEquals("invalid_proof", crossWalletErr.error)

        // 6. Valid Wallet A key attestation succeeds.
        val nonce2Resp = server.handleNonce()
        val cNonce2 = Json.parseToJsonElement(nonce2Resp.body.toByteArray().decodeToString())
            .jsonObject["c_nonce"]!!.jsonPrimitive.content
        val rsNonce2 = nonce2Resp.headers.getValue("DPoP-Nonce")
        val credResp = server.handleCredential(
            IssuerHttpRequest(
                method = "POST",
                headers = mapOf(
                    "Authorization" to listOf("DPoP $accessToken"),
                    "DPoP" to listOf(walletA.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = rsNonce2, accessToken = accessToken)),
                ),
                body = buildJsonObject {
                    put("credential_configuration_id", "mDL")
                    putJsonObject("proofs") {
                        putJsonArray("attestation") {
                            add(walletA.keyAttestationProofJwt(cNonce2, holderKey, clock.current))
                        }
                    }
                }.toString(),
            )
        )
        assertEquals(200, credResp.statusCode)
        val credArr = Json.parseToJsonElement(credResp.body.toByteArray().decodeToString())
            .jsonObject["credentials"]!!.jsonArray
        assertEquals("cred:mDL:0:true", credArr[0].jsonObject["credential"]!!.jsonPrimitive.content)

        // 7. Refresh token issues new access token and increments credential index.
        val chRefresh = server.handleChallenge()
        val rChallenge = Json.parseToJsonElement(chRefresh.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val rDpopNonce = chRefresh.headers.getValue("DPoP-Nonce")
        val refreshResp = server.handleToken(
            IssuerHttpRequest(
                method = "POST",
                headers = mapOf(
                    "OAuth-Client-Attestation" to listOf(walletA.walletAttestationJwt(clock.current)),
                    "OAuth-Client-Attestation-PoP" to listOf(walletA.walletAttestationPopJwt(baseUrl, rChallenge, clock.current)),
                    "DPoP" to listOf(walletA.dpopJwt("POST", "$baseUrl/token", clock.current, nonce = rDpopNonce)),
                ),
                formParameters = mapOf(
                    "grant_type" to "refresh_token",
                    "refresh_token" to refreshToken,
                ),
            )
        )
        assertEquals(200, refreshResp.statusCode)
        val newAccessToken = Json.parseToJsonElement(refreshResp.body.toByteArray().decodeToString())
            .jsonObject["access_token"]!!.jsonPrimitive.content

        // 8. Removing walletA from trust verifier immediately blocks /credential with 401 invalid_token.
        activeWallets.removeAll { it.id == walletA.name.lowercase() }
        val nonce3Resp = server.handleNonce()
        val rsNonce3 = nonce3Resp.headers.getValue("DPoP-Nonce")
        val inactiveErr = assertFailsWith<OpenId4VciException> {
            server.handleCredential(
                IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "Authorization" to listOf("DPoP $newAccessToken"),
                        "DPoP" to listOf(walletA.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = rsNonce3, accessToken = newAccessToken)),
                    ),
                    body = "{}",
                )
            )
        }
        assertEquals(401, inactiveErr.statusCode)
        assertEquals("invalid_token", inactiveErr.error)
    }

    @Test
    fun preAuthTxCodeLockoutAndUnauthenticatedProtection() = runTest {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val trusted = createTestWallet("trusted", clock.current)
        val rogue = createTestWallet("rogue", clock.current)
        val (server, _) = createFixture(
            walletTrustVerifier = X509WalletTrustVerifier(listOf(trusted.toTrustedEntry())),
            clock = clock,
        )
        val baseUrl = server.normalizedIssuerBaseUrl
        val offer = server.createPreAuthorizedOffer(
            PreAuthorizedOfferRequest(
                configurationId = "mDL",
                txCodeSpec = PreAuthorizedTxCodeSpec(numeric = true, length = 4, description = "PIN"),
            )
        )
        val preAuthCode = Json.parseToJsonElement(offer.offerJson)
            .jsonObject["grants"]!!.jsonObject[OpenId4VciServer.PRE_AUTHORIZED_GRANT_TYPE]!!
            .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
        val txCode = assertNotNull(offer.txCode)
        assertEquals(4, txCode.length)

        // Unauthenticated rogue wallet fails client attestation and MUST NOT burn tx_code attempts.
        repeat(IssuanceSession.MAX_TX_CODE_ATTEMPTS + 1) {
            val ch = server.handleChallenge()
            val challenge = Json.parseToJsonElement(ch.body.toByteArray().decodeToString())
                .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
            val err = assertFailsWith<OpenId4VciException> {
                server.handleToken(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "OAuth-Client-Attestation" to listOf(rogue.walletAttestationJwt(clock.current)),
                            "OAuth-Client-Attestation-PoP" to listOf(rogue.walletAttestationPopJwt(baseUrl, challenge, clock.current)),
                            "DPoP" to listOf(rogue.dpopJwt("POST", "$baseUrl/token", clock.current)),
                        ),
                        formParameters = mapOf(
                            "grant_type" to OpenId4VciServer.PRE_AUTHORIZED_GRANT_TYPE,
                            "pre-authorized_code" to preAuthCode,
                            "tx_code" to "0000",
                        ),
                    )
                )
            }
            assertEquals("invalid_client_attestation", err.error)
        }

        // Now trusted wallet exhausts all MAX_TX_CODE_ATTEMPTS with wrong PINs -> locked out!
        val wrongPin = if (txCode == "0000") "1111" else "0000"
        repeat(IssuanceSession.MAX_TX_CODE_ATTEMPTS) {
            val ch = server.handleChallenge()
            val challenge = Json.parseToJsonElement(ch.body.toByteArray().decodeToString())
                .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
            val err = assertFailsWith<OpenId4VciException> {
                server.handleToken(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "OAuth-Client-Attestation" to listOf(trusted.walletAttestationJwt(clock.current)),
                            "OAuth-Client-Attestation-PoP" to listOf(trusted.walletAttestationPopJwt(baseUrl, challenge, clock.current)),
                            "DPoP" to listOf(trusted.dpopJwt("POST", "$baseUrl/token", clock.current)),
                        ),
                        formParameters = mapOf(
                            "grant_type" to OpenId4VciServer.PRE_AUTHORIZED_GRANT_TYPE,
                            "pre-authorized_code" to preAuthCode,
                            "tx_code" to wrongPin,
                        ),
                    )
                )
            }
            assertEquals("invalid_grant", err.error)
        }

        // Even the real PIN is now rejected because the offer is locked.
        val chFinal = server.handleChallenge()
        val challengeFinal = Json.parseToJsonElement(chFinal.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val lockedErr = assertFailsWith<OpenId4VciException> {
            server.handleToken(
                IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "OAuth-Client-Attestation" to listOf(trusted.walletAttestationJwt(clock.current)),
                        "OAuth-Client-Attestation-PoP" to listOf(trusted.walletAttestationPopJwt(baseUrl, challengeFinal, clock.current)),
                        "DPoP" to listOf(trusted.dpopJwt("POST", "$baseUrl/token", clock.current)),
                    ),
                    formParameters = mapOf(
                        "grant_type" to OpenId4VciServer.PRE_AUTHORIZED_GRANT_TYPE,
                        "pre-authorized_code" to preAuthCode,
                        "tx_code" to txCode,
                    ),
                )
            )
        }
        assertEquals("invalid_grant", lockedErr.error)
        assertTrue(lockedErr.errorDescription.contains("locked"))
    }

    @Test
    fun jwtProofHeaderSecurityAndKeylessChecks() = runTest {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val wallet = createTestWallet("w", clock.current)
        val jwtPolicy = ProofPolicy(
            acceptJwt = true,
            acceptAttestation = false,
            acceptAndroidKeystoreAttestation = false,
            proofSigningAlgorithms = listOf("ES256"),
        )
        val (server, _) = createFixture(
            walletTrustVerifier = X509WalletTrustVerifier(listOf(wallet.toTrustedEntry())),
            clock = clock,
            configs = listOf(
                OpenId4VciCredentialConfiguration(
                    configurationId = "jwt_cred",
                    scope = "jwt_cred",
                    format = CredentialFormat.SdJwt("urn:example:jwt:1"),
                    displayName = "JWT Bound",
                    defaultProofPolicy = jwtPolicy,
                ),
                OpenId4VciCredentialConfiguration(
                    configurationId = "keyless_cred",
                    scope = "keyless_cred",
                    format = CredentialFormat.SdJwt("urn:example:keyless:1"),
                    displayName = "Keyless",
                    supportsKeyless = true,
                    defaultProofPolicy = ProofPolicy.keyless(),
                ),
            ),
        )
        val baseUrl = server.normalizedIssuerBaseUrl

        suspend fun issuePreAuthToken(configId: String): String {
            val offer = server.createPreAuthorizedOffer(PreAuthorizedOfferRequest(configId))
            val preCode = Json.parseToJsonElement(offer.offerJson)
                .jsonObject["grants"]!!.jsonObject[OpenId4VciServer.PRE_AUTHORIZED_GRANT_TYPE]!!
                .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
            val ch = server.handleChallenge()
            val challenge = Json.parseToJsonElement(ch.body.toByteArray().decodeToString())
                .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
            val tok = server.handleToken(
                IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "OAuth-Client-Attestation" to listOf(wallet.walletAttestationJwt(clock.current)),
                        "OAuth-Client-Attestation-PoP" to listOf(wallet.walletAttestationPopJwt(baseUrl, challenge, clock.current)),
                        "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/token", clock.current)),
                    ),
                    formParameters = mapOf(
                        "grant_type" to OpenId4VciServer.PRE_AUTHORIZED_GRANT_TYPE,
                        "pre-authorized_code" to preCode,
                    ),
                )
            )
            return Json.parseToJsonElement(tok.body.toByteArray().decodeToString())
                .jsonObject["access_token"]!!.jsonPrimitive.content
        }

        val jwtToken = issuePreAuthToken("jwt_cred")
        val holderKey = Crypto.createEcPrivateKey(EcCurve.P256)

        // Reject x5c in jwt proof header.
        val n1 = server.handleNonce()
        val c1 = Json.parseToJsonElement(n1.body.toByteArray().decodeToString()).jsonObject["c_nonce"]!!.jsonPrimitive.content
        val r1 = n1.headers.getValue("DPoP-Nonce")
        val x5cProof = buildJwt(
            type = "openid4vci-proof+jwt",
            key = AsymmetricKey.anonymous(holderKey, Algorithm.ESP256),
            expiresIn = 5.minutes,
            header = {
                put("jwk", holderKey.publicKey.toJwk())
                putJsonArray("x5c") { add("AAAA") }
            },
            creationTime = clock.current,
        ) {
            put("aud", baseUrl)
            put("nonce", c1)
        }
        val x5cErr = assertFailsWith<OpenId4VciException> {
            server.handleCredential(
                IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "Authorization" to listOf("DPoP $jwtToken"),
                        "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = r1, accessToken = jwtToken)),
                    ),
                    body = buildJsonObject {
                        putJsonObject("proofs") { putJsonArray("jwt") { add(x5cProof) } }
                    }.toString(),
                )
            )
        }
        assertEquals("invalid_proof", x5cErr.error)

        // Reject kid alongside jwk.
        val n2 = server.handleNonce()
        val c2 = Json.parseToJsonElement(n2.body.toByteArray().decodeToString()).jsonObject["c_nonce"]!!.jsonPrimitive.content
        val r2 = n2.headers.getValue("DPoP-Nonce")
        val kidProof = buildJwt(
            type = "openid4vci-proof+jwt",
            key = AsymmetricKey.anonymous(holderKey, Algorithm.ESP256),
            expiresIn = 5.minutes,
            header = {
                put("jwk", holderKey.publicKey.toJwk())
                put("kid", "unexpected-kid")
            },
            creationTime = clock.current,
        ) {
            put("aud", baseUrl)
            put("nonce", c2)
        }
        assertEquals(
            "invalid_proof",
            assertFailsWith<OpenId4VciException> {
                server.handleCredential(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "Authorization" to listOf("DPoP $jwtToken"),
                            "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = r2, accessToken = jwtToken)),
                        ),
                        body = buildJsonObject {
                            putJsonObject("proofs") { putJsonArray("jwt") { add(kidProof) } }
                        }.toString(),
                    )
                )
            }.error,
        )

        // Reject private JWK parameter 'd' in proof header.
        val n3 = server.handleNonce()
        val c3 = Json.parseToJsonElement(n3.body.toByteArray().decodeToString()).jsonObject["c_nonce"]!!.jsonPrimitive.content
        val r3 = n3.headers.getValue("DPoP-Nonce")
        val privJwkProof = buildJwt(
            type = "openid4vci-proof+jwt",
            key = AsymmetricKey.anonymous(holderKey, Algorithm.ESP256),
            expiresIn = 5.minutes,
            header = { put("jwk", holderKey.toJwk()) },
            creationTime = clock.current,
        ) {
            put("aud", baseUrl)
            put("nonce", c3)
        }
        assertEquals(
            "invalid_proof",
            assertFailsWith<OpenId4VciException> {
                server.handleCredential(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "Authorization" to listOf("DPoP $jwtToken"),
                            "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = r3, accessToken = jwtToken)),
                        ),
                        body = buildJsonObject {
                            putJsonObject("proofs") { putJsonArray("jwt") { add(privJwkProof) } }
                        }.toString(),
                    )
                )
            }.error,
        )

        // Reject disallowed curve (P-384 when policy only allows ES256).
        val p384Key = Crypto.createEcPrivateKey(EcCurve.P384)
        val n4 = server.handleNonce()
        val c4 = Json.parseToJsonElement(n4.body.toByteArray().decodeToString()).jsonObject["c_nonce"]!!.jsonPrimitive.content
        val r4 = n4.headers.getValue("DPoP-Nonce")
        val es384Proof = buildJwt(
            type = "openid4vci-proof+jwt",
            key = AsymmetricKey.anonymous(p384Key, Algorithm.ESP384),
            expiresIn = 5.minutes,
            header = { put("jwk", p384Key.publicKey.toJwk()) },
            creationTime = clock.current,
        ) {
            put("aud", baseUrl)
            put("nonce", c4)
        }
        assertEquals(
            "invalid_proof",
            assertFailsWith<OpenId4VciException> {
                server.handleCredential(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "Authorization" to listOf("DPoP $jwtToken"),
                            "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = r4, accessToken = jwtToken)),
                        ),
                        body = buildJsonObject {
                            putJsonObject("proofs") { putJsonArray("jwt") { add(es384Proof) } }
                        }.toString(),
                    )
                )
            }.error,
        )

        // Keyless credential rejects proofs and succeeds without proofs.
        val keylessToken = issuePreAuthToken("keyless_cred")
        val n5 = server.handleNonce()
        val r5 = n5.headers.getValue("DPoP-Nonce")
        assertEquals(
            "invalid_request",
            assertFailsWith<OpenId4VciException> {
                server.handleCredential(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "Authorization" to listOf("DPoP $keylessToken"),
                            "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = r5, accessToken = keylessToken)),
                        ),
                        body = buildJsonObject {
                            putJsonObject("proofs") { putJsonArray("jwt") { add("abc") } }
                        }.toString(),
                    )
                )
            }.error,
        )
        val n6 = server.handleNonce()
        val r6 = n6.headers.getValue("DPoP-Nonce")
        val keylessOk = server.handleCredential(
            IssuerHttpRequest(
                method = "POST",
                headers = mapOf(
                    "Authorization" to listOf("DPoP $keylessToken"),
                    "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = r6, accessToken = keylessToken)),
                ),
                body = "{}",
            )
        )
        assertEquals(200, keylessOk.statusCode)
        val cred = Json.parseToJsonElement(keylessOk.body.toByteArray().decodeToString())
            .jsonObject["credentials"]!!.jsonArray[0].jsonObject["credential"]!!.jsonPrimitive.content
        assertEquals("cred:keyless_cred:0:false", cred)
    }

    @Test
    fun permissiveWalletTrustVerifierEnforcesSelfConsistency() = runTest {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val goodWallet = createTestWallet("unknown_good", clock.current)
        val expiredWallet = createTestWallet("expired", clock.current, validity = (-1).days, validFromOffset = (-10).days)
        val verifier = PermissiveWalletTrustVerifier()
        val (server, _) = createFixture(walletTrustVerifier = verifier, clock = clock)
        val baseUrl = server.normalizedIssuerBaseUrl

        // Valid self-signed unknown wallet passes PAR.
        val ch = server.handleChallenge()
        val challenge = Json.parseToJsonElement(ch.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val okPar = server.handlePar(
            IssuerHttpRequest(
                method = "POST",
                headers = mapOf(
                    "OAuth-Client-Attestation" to listOf(goodWallet.walletAttestationJwt(clock.current)),
                    "OAuth-Client-Attestation-PoP" to listOf(goodWallet.walletAttestationPopJwt(baseUrl, challenge, clock.current)),
                    "DPoP" to listOf(goodWallet.dpopJwt("POST", "$baseUrl/par", clock.current)),
                ),
                formParameters = mapOf(
                    "client_id" to goodWallet.clientId,
                    "response_type" to "code",
                    "scope" to "mDL",
                    "redirect_uri" to "https://wallet.example.com/cb",
                    "code_challenge" to pkceChallenge("b".repeat(43)),
                    "code_challenge_method" to "S256",
                ),
            )
        )
        assertEquals(201, okPar.statusCode)

        // Expired wallet cert MUST still be rejected by PermissiveWalletTrustVerifier!
        val ch2 = server.handleChallenge()
        val challenge2 = Json.parseToJsonElement(ch2.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val expiredErr = assertFailsWith<OpenId4VciException> {
            server.handlePar(
                IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "OAuth-Client-Attestation" to listOf(expiredWallet.walletAttestationJwt(clock.current)),
                        "OAuth-Client-Attestation-PoP" to listOf(expiredWallet.walletAttestationPopJwt(baseUrl, challenge2, clock.current)),
                        "DPoP" to listOf(expiredWallet.dpopJwt("POST", "$baseUrl/par", clock.current)),
                    ),
                    formParameters = mapOf(
                        "client_id" to expiredWallet.clientId,
                        "response_type" to "code",
                        "scope" to "mDL",
                        "redirect_uri" to "https://wallet.example.com/cb",
                        "code_challenge" to pkceChallenge("c".repeat(43)),
                        "code_challenge_method" to "S256",
                    ),
                )
            )
        }
        assertEquals("invalid_client_attestation", expiredErr.error)

        // Bad PoP signature MUST still be rejected!
        val wrongPopKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val ch3 = server.handleChallenge()
        val challenge3 = Json.parseToJsonElement(ch3.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val badPopErr = assertFailsWith<OpenId4VciException> {
            server.handlePar(
                IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "OAuth-Client-Attestation" to listOf(goodWallet.walletAttestationJwt(clock.current)),
                        "OAuth-Client-Attestation-PoP" to listOf(
                            goodWallet.walletAttestationPopJwt(baseUrl, challenge3, clock.current, overrideKey = wrongPopKey)
                        ),
                        "DPoP" to listOf(goodWallet.dpopJwt("POST", "$baseUrl/par", clock.current)),
                    ),
                    formParameters = mapOf(
                        "client_id" to goodWallet.clientId,
                        "response_type" to "code",
                        "scope" to "mDL",
                        "redirect_uri" to "https://wallet.example.com/cb",
                        "code_challenge" to pkceChallenge("d".repeat(43)),
                        "code_challenge_method" to "S256",
                    ),
                )
            )
        }
        assertEquals("invalid_client_attestation", badPopErr.error)
    }

    @Test
    fun opaqueTokenCipherNonceStoreAndSessionBucketIsolation() = runTest {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val storage = EphemeralStorage(clock = clock)

        // OpaqueTokenCipher round-trip, wrong tag, tamper, expiry, reload persistence.
        val cipher1 = OpaqueTokenCipher.loadOrCreate(storage, clock = clock)
        val token = cipher1.encrypt(OpaqueTokenPurpose.AUTHORIZATION_CODE, "sess-123", 10.seconds)
        assertEquals("sess-123", cipher1.decrypt(OpaqueTokenPurpose.AUTHORIZATION_CODE, token))
        assertFailsWith<IllegalArgumentException> { cipher1.decrypt(OpaqueTokenPurpose.ACCESS_TOKEN, token) }
        val custom = cipher1.encrypt(purposeTag = 6, id = "admin-42", expiresIn = 10.seconds)
        assertEquals("admin-42", cipher1.decrypt(expectedPurposeTag = 6, token = custom))
        val cipherReloaded = OpaqueTokenCipher.loadOrCreate(storage, clock = clock)
        assertEquals("sess-123", cipherReloaded.decrypt(OpaqueTokenPurpose.AUTHORIZATION_CODE, token))
        val tampered = token.dropLast(2) + if (token.endsWith("AA")) "BB" else "AA"
        assertFailsWith<IllegalArgumentException> { cipherReloaded.decrypt(OpaqueTokenPurpose.AUTHORIZATION_CODE, tampered) }
        clock.advance(20.seconds)
        assertFailsWith<IllegalArgumentException> { cipherReloaded.decrypt(OpaqueTokenPurpose.AUTHORIZATION_CODE, token) }

        // IssuerNonceStore bucket isolation & replay rejection.
        val nonces = IssuerNonceStore(clock = clock, nonceTtl = 30.seconds)
        val asNonce = nonces.issueAsDPoPNonce()
        assertFailsWith<ChallengeInvalidException> { nonces.consumeRsDPoPNonce(asNonce) }
        nonces.consumeAsDPoPNonce(asNonce)
        assertFailsWith<ChallengeInvalidException> { nonces.consumeAsDPoPNonce(asNonce) }
        nonces.recordJti("dpop:c1", "jti-1", clock.current + 60.seconds)
        assertFailsWith<IllegalArgumentException> { nonces.recordJti("dpop:c1", "jti-1", clock.current + 60.seconds) }

        // IssuanceSessionStore isolated buckets: unredeemed pre-auth offers cannot evict auth-code sessions.
        val sessions = IssuanceSessionStore.create(
            storage = storage,
            clock = clock,
            maxAuthCodeSessions = 5,
            maxPreAuthSessions = 2,
        )
        val authSession = sessions.createSession { id ->
            IssuanceSession(
                id = id,
                flowType = IssuanceSession.FLOW_AUTH_CODE,
                configurationId = "mDL",
                scope = "mDL",
                walletId = "w1",
                expiresAtEpochSeconds = (clock.current + 1.hours).epochSeconds,
            )
        }
        val preIds = (1..5).map {
            sessions.createSession { id ->
                IssuanceSession(
                    id = id,
                    flowType = IssuanceSession.FLOW_PRE_AUTHORIZED,
                    configurationId = "mDL",
                    scope = "mDL",
                    expiresAtEpochSeconds = (clock.current + 1.hours).epochSeconds,
                )
            }.id
        }
        assertNotNull(sessions.getSession(authSession.id))
        assertNull(sessions.getSession(preIds[0]))
        assertNotNull(sessions.getSession(preIds.last()))
        assertTrue(sessions.revokeSession(authSession.id))
        assertTrue(sessions.getSession(authSession.id)!!.revoked)
    }

    @Test
    fun x509WalletTrustVerifierFromJsonRejectsPrivateKeyAndDuplicates() = runTest {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val w = createTestWallet("jsonWallet", clock.current)
        val wPem = w.walletAttKey.certChain.certificates.first().toPem()
        val kPem = w.keyAttKey.certChain.certificates.first().toPem()
        val goodJson = buildJsonObject {
            putJsonArray("trusted_wallets") {
                add(buildJsonObject {
                    put("name", "My Wallet")
                    put("wallet_attestation_cert_pem", wPem)
                    put("key_attestation_cert_pem", kPem)
                })
            }
        }.toString()
        val verifier = X509WalletTrustVerifier.fromJson(goodJson)
        val matched = verifier.verifyWalletAttestation(w.walletAttKey.certChain, clock.current)
        assertNotNull(matched)
        assertEquals("my wallet", matched.id)
        assertEquals("My Wallet", matched.displayName)
        assertTrue(verifier.verifyKeyAttestation(w.keyAttKey.certChain, matched.id, clock.current))
        assertNotEquals(true, verifier.verifyKeyAttestation(w.keyAttKey.certChain, "other", clock.current))

        assertFailsWith<IllegalArgumentException> {
            X509WalletTrustVerifier.parseSingleX509Cert("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----")
        }
        val dupJson = buildJsonArray {
            add(buildJsonObject {
                put("name", "Dup")
                put("wallet_attestation_cert_pem", wPem)
                put("key_attestation_cert_pem", kPem)
            })
            add(buildJsonObject {
                put("name", "dup")
                put("wallet_attestation_cert_pem", wPem)
                put("key_attestation_cert_pem", kPem)
            })
        }.toString()
        assertFailsWith<IllegalArgumentException> { X509WalletTrustVerifier.fromJson(dupJson) }
    }

    @Test
    fun securityReviewRegressionsForAlgorithmsClaimsHeadersDerAndBoundaryJti() = runTest {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val wallet = createTestWallet("sec", clock.current)
        val storage = EphemeralStorage(clock = clock)
        val cipher = OpaqueTokenCipher.loadOrCreate(storage, clock = clock)
        val sessions = IssuanceSessionStore.create(storage, clock = clock)
        val nonces = IssuerNonceStore(clock = clock)
        val baseUrl = "https://issuer.example.com"
        val configs = listOf(
            OpenId4VciCredentialConfiguration(
                configurationId = "mDL",
                scope = "mDL",
                format = CredentialFormat.Mdoc("org.iso.18013.5.1.mDL"),
                displayName = "mDL",
            )
        )

        // F2: constructor rejects 'none' / empty algorithm allowlists.
        assertFailsWith<IllegalArgumentException> {
            OpenId4VciServer(
                issuerBaseUrl = baseUrl,
                display = emptyList(),
                configurations = configs,
                walletTrustVerifier = X509WalletTrustVerifier(listOf(wallet.toTrustedEntry())),
                credentialMinter = { CredentialMintResult(emptyList()) },
                tokenCipher = cipher,
                sessionStore = sessions,
                nonceStore = nonces,
                dpopSigningAlgorithms = listOf("none"),
                clock = clock,
            )
        }

        // F7: IssuerNonceStore validates bounds and prevents replay when exp == now.
        assertFailsWith<IllegalArgumentException> { IssuerNonceStore(clock = clock, nonceTtl = 0.seconds) }
        assertFailsWith<IllegalArgumentException> { IssuerNonceStore(clock = clock, maxEntriesPerBucket = 0) }
        nonces.recordJti("dpop:boundary", "jti-eq-now", clock.current)
        assertFailsWith<IllegalArgumentException> {
            nonces.recordJti("dpop:boundary", "jti-eq-now", clock.current)
        }

        // F4: PermissiveWalletTrustVerifier fails closed on malformed single-cert DER bytes.
        val permissive = PermissiveWalletTrustVerifier()
        val corruptChain = X509CertChain(listOf(X509Cert(ByteString(byteArrayOf(0x00, 0x01, 0x02)))))
        assertNull(permissive.verifyWalletAttestation(corruptChain, clock.current))
        assertEquals(false, permissive.verifyKeyAttestation(corruptChain, "any", clock.current))

        // F8: permissive ProofPolicyResolver still cannot bypass single-path-segment slug validation.
        val server = OpenId4VciServer(
            issuerBaseUrl = baseUrl,
            display = emptyList(),
            configurations = configs,
            walletTrustVerifier = X509WalletTrustVerifier(listOf(wallet.toTrustedEntry())),
            credentialMinter = { CredentialMintResult(it.authenticationKeys.map { "ok" }) },
            tokenCipher = cipher,
            sessionStore = sessions,
            nonceStore = nonces,
            proofPolicyResolver = ProofPolicyResolver { ProofPolicy.defaultKeyBound() },
            dpopSigningAlgorithms = listOf("ES256"),
            clock = clock,
        )
        for (badSlug in listOf("", ".", "..", "a/b", "a\\b", "a?b", "a#b", "a b")) {
            assertEquals(
                "invalid_request",
                assertFailsWith<OpenId4VciException> { server.buildCredentialIssuerMetadata(badSlug) }.error,
            )
        }

        // F3: Client Attestation missing 'exp' or 'iss' is rejected.
        val noExpAtt = buildJwt(
            type = "oauth-client-attestation+jwt",
            key = wallet.walletAttKey,
            creationTime = clock.current,
            expiresIn = null,
        ) {
            put("iss", "https://wallet-backend.example.com")
            put("sub", wallet.clientId)
            putJsonObject("cnf") { put("jwk", wallet.clientPopKey.publicKey.toJwk()) }
        }
        val noIssAtt = buildJwt(
            type = "oauth-client-attestation+jwt",
            key = wallet.walletAttKey,
            creationTime = clock.current,
            expiresIn = 1.hours,
        ) {
            put("sub", wallet.clientId)
            putJsonObject("cnf") { put("jwk", wallet.clientPopKey.publicKey.toJwk()) }
        }
        val parParams = mapOf(
            "client_id" to wallet.clientId,
            "response_type" to "code",
            "scope" to "mDL",
            "redirect_uri" to "https://wallet.example.com/cb",
            "code_challenge" to pkceChallenge("z".repeat(43)),
            "code_challenge_method" to "S256",
        )
        for (badAtt in listOf(noExpAtt, noIssAtt)) {
            val ch = server.handleChallenge()
            val challenge = Json.parseToJsonElement(ch.body.toByteArray().decodeToString())
                .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
            val err = assertFailsWith<OpenId4VciException> {
                server.handlePar(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "OAuth-Client-Attestation" to listOf(badAtt),
                            "OAuth-Client-Attestation-PoP" to listOf(wallet.walletAttestationPopJwt(baseUrl, challenge, clock.current)),
                            "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/par", clock.current)),
                        ),
                        formParameters = parParams,
                    )
                )
            }
            assertEquals("invalid_client_attestation", err.error)
        }

        // F6: Duplicate OAuth-Client-Attestation and DPoP headers are rejected.
        val chDup = server.handleChallenge()
        val challengeDup = Json.parseToJsonElement(chDup.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val validAtt = wallet.walletAttestationJwt(clock.current)
        assertEquals(
            "invalid_client_attestation",
            assertFailsWith<OpenId4VciException> {
                server.handlePar(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "OAuth-Client-Attestation" to listOf(validAtt, validAtt),
                            "OAuth-Client-Attestation-PoP" to listOf(wallet.walletAttestationPopJwt(baseUrl, challengeDup, clock.current)),
                        ),
                        formParameters = parParams,
                    )
                )
            }.error,
        )
        assertEquals(
            "invalid_request",
            assertFailsWith<OpenId4VciException> {
                server.handlePar(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "OAuth-Client-Attestation" to listOf(validAtt),
                            "OAuth-Client-Attestation-PoP" to listOf(wallet.walletAttestationPopJwt(baseUrl, challengeDup, clock.current)),
                            "DPoP" to listOf(
                                wallet.dpopJwt("POST", "$baseUrl/par", clock.current),
                                wallet.dpopJwt("POST", "$baseUrl/par", clock.current),
                            ),
                        ),
                        formParameters = parParams,
                    )
                )
            }.error,
        )

        // F2: Missing/disallowed alg and mismatched/missing DPoP jwk rejected.
        val missingAlgHeader = ByteString(buildJsonObject {
            put("typ", "dpop+jwt")
            put("jwk", wallet.dpopKey.publicKey.toJwk())
        }.toString().encodeToByteArray()).toBase64Url()
        val missingAlgPayload = ByteString(buildJsonObject {
            put("htm", "POST")
            put("htu", "$baseUrl/par")
            put("jti", Uuid.random().toString())
            put("iat", clock.current.epochSeconds)
        }.toString().encodeToByteArray()).toBase64Url()
        val missingAlgDpop = "$missingAlgHeader.$missingAlgPayload.AAAA"
        val chMissingAlg = server.handleChallenge()
        val challengeMissingAlg = Json.parseToJsonElement(chMissingAlg.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        assertEquals(
            "invalid_request",
            assertFailsWith<OpenId4VciException> {
                server.handlePar(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "OAuth-Client-Attestation" to listOf(validAtt),
                            "OAuth-Client-Attestation-PoP" to listOf(wallet.walletAttestationPopJwt(baseUrl, challengeMissingAlg, clock.current)),
                            "DPoP" to listOf(missingAlgDpop),
                        ),
                        formParameters = parParams,
                    )
                )
            }.error,
        )

        val es384DpopKey = Crypto.createEcPrivateKey(EcCurve.P384)
        val es384Dpop = buildJwt(
            type = "dpop+jwt",
            key = AsymmetricKey.anonymous(es384DpopKey, Algorithm.ESP384),
            creationTime = clock.current,
            expiresIn = 5.minutes,
            header = { put("jwk", es384DpopKey.publicKey.toJwk()) },
        ) {
            put("htm", "POST")
            put("htu", "$baseUrl/par")
            put("jti", Uuid.random().toString())
        }
        val chAlg = server.handleChallenge()
        val challengeAlg = Json.parseToJsonElement(chAlg.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        assertEquals(
            "invalid_request",
            assertFailsWith<OpenId4VciException> {
                server.handlePar(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "OAuth-Client-Attestation" to listOf(validAtt),
                            "OAuth-Client-Attestation-PoP" to listOf(wallet.walletAttestationPopJwt(baseUrl, challengeAlg, clock.current)),
                            "DPoP" to listOf(es384Dpop),
                        ),
                        formParameters = parParams,
                    )
                )
            }.error,
        )

        // Pre-auth token to exercise /credential checks for F2 (mismatched/missing DPoP jwk), F5 (android_keystore_attestation), F8 (non-string config id).
        val offer = server.createPreAuthorizedOffer(PreAuthorizedOfferRequest("mDL"))
        val preCode = Json.parseToJsonElement(offer.offerJson)
            .jsonObject["grants"]!!.jsonObject[OpenId4VciServer.PRE_AUTHORIZED_GRANT_TYPE]!!
            .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
        val chTok = server.handleChallenge()
        val challengeTok = Json.parseToJsonElement(chTok.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val tok = server.handleToken(
            IssuerHttpRequest(
                method = "POST",
                headers = mapOf(
                    "OAuth-Client-Attestation" to listOf(validAtt),
                    "OAuth-Client-Attestation-PoP" to listOf(wallet.walletAttestationPopJwt(baseUrl, challengeTok, clock.current)),
                    "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/token", clock.current)),
                ),
                formParameters = mapOf(
                    "grant_type" to OpenId4VciServer.PRE_AUTHORIZED_GRANT_TYPE,
                    "pre-authorized_code" to preCode,
                ),
            )
        )
        val accessToken = Json.parseToJsonElement(tok.body.toByteArray().decodeToString())
            .jsonObject["access_token"]!!.jsonPrimitive.content

        // F2: DPoP omitting 'jwk' header rejected on /credential.
        val rsN0 = server.handleNonce().headers.getValue("DPoP-Nonce")
        assertEquals(
            "invalid_request",
            assertFailsWith<OpenId4VciException> {
                server.handleCredential(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "Authorization" to listOf("DPoP $accessToken"),
                            "DPoP" to listOf(
                                wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = rsN0, accessToken = accessToken, includeJwk = false)
                            ),
                        ),
                        body = "{}",
                    )
                )
            }.error,
        )

        // F2: DPoP with mismatched 'jwk' header rejected on /credential.
        val otherKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val mismatchDpop = buildJwt(
            type = "dpop+jwt",
            key = AsymmetricKey.anonymous(wallet.dpopKey, Algorithm.ESP256),
            creationTime = clock.current,
            expiresIn = 5.minutes,
            header = { put("jwk", otherKey.publicKey.toJwk()) },
        ) {
            put("htm", "POST")
            put("htu", "$baseUrl/credential")
            put("jti", Uuid.random().toString())
            put("nonce", rsN0)
            put("ath", Crypto.digest(Algorithm.SHA256, ByteString(accessToken.encodeToByteArray())).toBase64Url())
        }
        assertEquals(
            "invalid_request",
            assertFailsWith<OpenId4VciException> {
                server.handleCredential(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "Authorization" to listOf("DPoP $accessToken"),
                            "DPoP" to listOf(mismatchDpop),
                        ),
                        body = "{}",
                    )
                )
            }.error,
        )

        // F8: Non-string credential_configuration_id rejected with 400 invalid_request.
        val rsN1 = server.handleNonce().headers.getValue("DPoP-Nonce")
        assertEquals(
            "invalid_request",
            assertFailsWith<OpenId4VciException> {
                server.handleCredential(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "Authorization" to listOf("DPoP $accessToken"),
                            "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = rsN1, accessToken = accessToken)),
                        ),
                        body = """{"credential_configuration_id": 123}""",
                    )
                )
            }.error,
        )

        // F5: android_keystore_attestation negative checks (non-array, invalid DER/base64, untrusted cert).
        val untrustedChainB64 = wallet.keyAttKey.certChain.certificates.first().encoded.toBase64()
        for (proofJson in listOf(
            """{"proofs":{"android_keystore_attestation":["not-an-array"]}}""",
            """{"proofs":{"android_keystore_attestation":[["%%%invalid-base64%%%"]]}}""",
            """{"proofs":{"android_keystore_attestation":[["$untrustedChainB64"]]}}""",
        )) {
            val rsN = server.handleNonce().headers.getValue("DPoP-Nonce")
            val err = assertFailsWith<OpenId4VciException> {
                server.handleCredential(
                    IssuerHttpRequest(
                        method = "POST",
                        headers = mapOf(
                            "Authorization" to listOf("DPoP $accessToken"),
                            "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = rsN, accessToken = accessToken)),
                        ),
                        body = proofJson,
                    )
                )
            }
            assertEquals("invalid_proof", err.error)
            assertEquals(400, err.statusCode)
        }

        // F6: Duplicate Authorization header rejected with 401 invalid_token.
        val rsNDupAuth = server.handleNonce().headers.getValue("DPoP-Nonce")
        val dupAuthErr = assertFailsWith<OpenId4VciException> {
            server.handleCredential(
                IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "Authorization" to listOf("DPoP $accessToken", "DPoP $accessToken"),
                        "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = rsNDupAuth, accessToken = accessToken)),
                    ),
                    body = "{}",
                )
            )
        }
        assertEquals(401, dupAuthErr.statusCode)
        assertEquals("invalid_token", dupAuthErr.error)

        // F5: policy-disabled android_keystore_attestation returns 400 invalid_proof.
        val jwtOnlyServer = OpenId4VciServer(
            issuerBaseUrl = baseUrl,
            display = emptyList(),
            configurations = listOf(
                OpenId4VciCredentialConfiguration(
                    configurationId = "jwt_only",
                    scope = "jwt_only",
                    format = CredentialFormat.Mdoc("org.iso.18013.5.1.mDL"),
                    displayName = "mDL JWT Only",
                    defaultProofPolicy = ProofPolicy(
                        acceptJwt = true,
                        acceptAttestation = false,
                        acceptAndroidKeystoreAttestation = false,
                    ),
                )
            ),
            walletTrustVerifier = X509WalletTrustVerifier(listOf(wallet.toTrustedEntry())),
            credentialMinter = { CredentialMintResult(it.authenticationKeys.map { "ok" }) },
            tokenCipher = cipher,
            sessionStore = sessions,
            nonceStore = nonces,
            clock = clock,
        )
        val joOffer = jwtOnlyServer.createPreAuthorizedOffer(PreAuthorizedOfferRequest("jwt_only"))
        val joPre = Json.parseToJsonElement(joOffer.offerJson)
            .jsonObject["grants"]!!.jsonObject[OpenId4VciServer.PRE_AUTHORIZED_GRANT_TYPE]!!
            .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
        val joCh = jwtOnlyServer.handleChallenge()
        val joChal = Json.parseToJsonElement(joCh.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val joTok = jwtOnlyServer.handleToken(
            IssuerHttpRequest(
                method = "POST",
                headers = mapOf(
                    "OAuth-Client-Attestation" to listOf(validAtt),
                    "OAuth-Client-Attestation-PoP" to listOf(wallet.walletAttestationPopJwt(baseUrl, joChal, clock.current)),
                    "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/token", clock.current)),
                ),
                formParameters = mapOf(
                    "grant_type" to OpenId4VciServer.PRE_AUTHORIZED_GRANT_TYPE,
                    "pre-authorized_code" to joPre,
                ),
            )
        )
        val joAccess = Json.parseToJsonElement(joTok.body.toByteArray().decodeToString())
            .jsonObject["access_token"]!!.jsonPrimitive.content
        val joRsN = jwtOnlyServer.handleNonce().headers.getValue("DPoP-Nonce")
        val disabledErr = assertFailsWith<OpenId4VciException> {
            jwtOnlyServer.handleCredential(
                IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "Authorization" to listOf("DPoP $joAccess"),
                        "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = joRsN, accessToken = joAccess)),
                    ),
                    body = """{"proofs":{"android_keystore_attestation":[["$untrustedChainB64"]]}}""",
                )
            )
        }
        assertEquals(400, disabledErr.statusCode)
        assertEquals("invalid_proof", disabledErr.error)
    }

    @Test
    fun parSupportsAuthorizationDetailsForSharedScopeAndValidatesLocations() = runTest {
        val clock = MutableTestClock(Instant.fromEpochSeconds(1_760_000_000L))
        val wallet = createTestWallet("auth-details-wallet", clock.current)
        val resolver = ProofPolicyResolver { slug ->
            when (slug) {
                "jwt-only" -> ProofPolicy(
                    acceptJwt = true,
                    acceptAttestation = false,
                    acceptAndroidKeystoreAttestation = false,
                )
                else -> throw IllegalArgumentException("Unknown profile '$slug'")
            }
        }
        val (server, _) = createFixture(
            walletTrustVerifier = X509WalletTrustVerifier(listOf(wallet.toTrustedEntry())),
            clock = clock,
            proofPolicyResolver = resolver,
            configs = listOf(
                OpenId4VciCredentialConfiguration(
                    configurationId = "pid_mdoc",
                    scope = "core",
                    format = CredentialFormat.Mdoc("eu.europa.ec.eudi.pid.1"),
                    displayName = "PID",
                    supportsKeyless = false,
                ),
                OpenId4VciCredentialConfiguration(
                    configurationId = "mDoc-AgeVerification",
                    scope = "core",
                    format = CredentialFormat.Mdoc("eu.europa.ec.av.1"),
                    displayName = "Age Verification",
                    supportsKeyless = false,
                ),
            ),
        )
        val baseUrl = server.normalizedIssuerBaseUrl
        val verifier = "a".repeat(43)
        val redirectUri = "https://wallet.example.com/cb"

        suspend fun sendPar(authDetails: String, profileSlug: String? = null): IssuerHttpResponse {
            val effectiveUrl = if (profileSlug == null) baseUrl else "$baseUrl/p/$profileSlug"
            val chResp = server.handleChallenge()
            val challenge = Json.parseToJsonElement(chResp.body.toByteArray().decodeToString())
                .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
            return server.handlePar(
                request = IssuerHttpRequest(
                    method = "POST",
                    headers = mapOf(
                        "OAuth-Client-Attestation" to listOf(wallet.walletAttestationJwt(clock.current)),
                        "OAuth-Client-Attestation-PoP" to listOf(
                            wallet.walletAttestationPopJwt(effectiveUrl, challenge, clock.current)
                        ),
                        "DPoP" to listOf(wallet.dpopJwt("POST", "$effectiveUrl/par", clock.current)),
                    ),
                    formParameters = mapOf(
                        "client_id" to wallet.clientId,
                        "response_type" to "code",
                        "authorization_details" to authDetails,
                        "redirect_uri" to redirectUri,
                        "code_challenge" to pkceChallenge(verifier),
                        "code_challenge_method" to "S256",
                        "state" to "state-1",
                    ),
                ),
                profileSlug = profileSlug,
            )
        }

        // 1. Positive control (root) with matching locations selects mDoc-AgeVerification (not pid_mdoc).
        val parResp = sendPar(
            buildJsonArray {
                addJsonObject {
                    put("type", "openid_credential")
                    put("credential_configuration_id", "mDoc-AgeVerification")
                    putJsonArray("locations") { add(baseUrl) }
                }
            }.toString()
        )
        assertEquals(201, parResp.statusCode)
        val requestUri = Json.parseToJsonElement(parResp.body.toByteArray().decodeToString())
            .jsonObject["request_uri"]!!.jsonPrimitive.content
        assertEquals("mDoc-AgeVerification", server.getPendingAuthorization(requestUri).configuration.configurationId)

        val redirectUrl = server.approveAuthorization(requestUri, buildJsonObject { put("holder", "erika") })
        val authCode = parseQuery(redirectUrl).getValue("code")
        val tokCh = server.handleChallenge()
        val tokChallenge = Json.parseToJsonElement(tokCh.body.toByteArray().decodeToString())
            .jsonObject["attestation_challenge"]!!.jsonPrimitive.content
        val tokNonce = tokCh.headers.getValue("DPoP-Nonce")
        val tokenResp = server.handleToken(
            IssuerHttpRequest(
                method = "POST",
                headers = mapOf(
                    "OAuth-Client-Attestation" to listOf(wallet.walletAttestationJwt(clock.current)),
                    "OAuth-Client-Attestation-PoP" to listOf(
                        wallet.walletAttestationPopJwt(baseUrl, tokChallenge, clock.current)
                    ),
                    "DPoP" to listOf(wallet.dpopJwt("POST", "$baseUrl/token", clock.current, nonce = tokNonce)),
                ),
                formParameters = mapOf(
                    "grant_type" to "authorization_code",
                    "code" to authCode,
                    "redirect_uri" to redirectUri,
                    "code_verifier" to verifier,
                ),
            )
        )
        assertEquals(200, tokenResp.statusCode)
        val accessToken = Json.parseToJsonElement(tokenResp.body.toByteArray().decodeToString())
            .jsonObject["access_token"]!!.jsonPrimitive.content

        val nonceResp = server.handleNonce()
        val cNonce = Json.parseToJsonElement(nonceResp.body.toByteArray().decodeToString())
            .jsonObject["c_nonce"]!!.jsonPrimitive.content
        val rsNonce = nonceResp.headers.getValue("DPoP-Nonce")
        val holderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val credResp = server.handleCredential(
            IssuerHttpRequest(
                method = "POST",
                headers = mapOf(
                    "Authorization" to listOf("DPoP $accessToken"),
                    "DPoP" to listOf(
                        wallet.dpopJwt("POST", "$baseUrl/credential", clock.current, nonce = rsNonce, accessToken = accessToken)
                    ),
                ),
                body = buildJsonObject {
                    put("credential_configuration_id", "mDoc-AgeVerification")
                    putJsonObject("proofs") {
                        putJsonArray("attestation") {
                            add(wallet.keyAttestationProofJwt(cNonce, holderKey, clock.current))
                        }
                    }
                }.toString(),
            )
        )
        assertEquals(200, credResp.statusCode)
        val issuedCred = Json.parseToJsonElement(credResp.body.toByteArray().decodeToString())
            .jsonObject["credentials"]!!.jsonArray.single()
            .jsonObject["credential"]!!.jsonPrimitive.content
        assertEquals("cred:mDoc-AgeVerification:0:true", issuedCred)

        // 2. Positive control without locations still succeeds.
        val noLocResp = sendPar(
            """[{"type":"openid_credential","credential_configuration_id":"mDoc-AgeVerification"}]"""
        )
        assertEquals(201, noLocResp.statusCode)

        // 3. Positive control on scoped /p/jwt-only profile with matching scoped locations succeeds.
        val scopedOkResp = sendPar(
            """[{"type":"openid_credential","credential_configuration_id":"mDoc-AgeVerification","locations":["$baseUrl/p/jwt-only"]}]""",
            profileSlug = "jwt-only",
        )
        assertEquals(201, scopedOkResp.statusCode)

        // 4. Negative cases must all fail with 400 invalid_request.
        val invalidCases = listOf(
            // Mismatched location
            """[{"type":"openid_credential","credential_configuration_id":"mDoc-AgeVerification","locations":["https://other.example"]}]""" to null,
            // Root location sent to scoped profile
            """[{"type":"openid_credential","credential_configuration_id":"mDoc-AgeVerification","locations":["$baseUrl"]}]""" to "jwt-only",
            // Non-array locations
            """[{"type":"openid_credential","credential_configuration_id":"mDoc-AgeVerification","locations":"$baseUrl"}]""" to null,
            // Null locations
            """[{"type":"openid_credential","credential_configuration_id":"mDoc-AgeVerification","locations":null}]""" to null,
            // Empty locations
            """[{"type":"openid_credential","credential_configuration_id":"mDoc-AgeVerification","locations":[]}]""" to null,
            // Non-string location entry
            """[{"type":"openid_credential","credential_configuration_id":"mDoc-AgeVerification","locations":[123]}]""" to null,
            // Blank location entry
            """[{"type":"openid_credential","credential_configuration_id":"mDoc-AgeVerification","locations":[""]}]""" to null,
            // Unsupported type
            """[{"type":"payment_initiation","credential_configuration_id":"mDoc-AgeVerification"}]""" to null,
            // Multi-element array
            """[{"type":"openid_credential","credential_configuration_id":"pid_mdoc"},{"type":"openid_credential","credential_configuration_id":"mDoc-AgeVerification"}]""" to null,
            // Missing credential_configuration_id
            """[{"type":"openid_credential"}]""" to null,
            // Unknown credential_configuration_id
            """[{"type":"openid_credential","credential_configuration_id":"unknown"}]""" to null,
        )
        for ((payload, slug) in invalidCases) {
            val err = assertFailsWith<OpenId4VciException>("Expected failure for payload=$payload slug=$slug") {
                sendPar(payload, profileSlug = slug)
            }
            assertEquals(400, err.statusCode, "payload=$payload slug=$slug")
            assertEquals("invalid_request", err.error, "payload=$payload slug=$slug")
        }
    }
}
