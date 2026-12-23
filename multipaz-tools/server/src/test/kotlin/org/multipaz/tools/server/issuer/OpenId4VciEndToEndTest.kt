@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import org.multipaz.issuer.openid4vci.IssuanceSession
import org.multipaz.issuer.openid4vci.IssuanceSessionStore
import org.multipaz.issuer.openid4vci.IssuerNonceStore

import io.ktor.client.HttpClient
import io.ktor.client.request.forms.submitForm
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.contentType
import io.ktor.http.encodeURLParameter
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.Tagged
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.documenttype.knowntypes.AgeVerification
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.documenttype.knowntypes.PhotoID
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.presentment.TransactionProtocol
import org.multipaz.sdjwt.SdJwt
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction
import org.multipaz.provisioning.AuthorizationChallenge
import org.multipaz.provisioning.AuthorizationResponse
import org.multipaz.provisioning.CredentialKeyAttestation
import org.multipaz.provisioning.KeyBindingInfo
import org.multipaz.provisioning.openid4vci.OpenID4VCI
import org.multipaz.provisioning.openid4vci.OpenID4VCIBackend
import org.multipaz.provisioning.openid4vci.OpenID4VCIBackendUtil
import org.multipaz.provisioning.openid4vci.OpenID4VCIClientPreferences
import org.multipaz.provisioning.openid4vci.OpenID4VCILocalBackend
import org.multipaz.rpc.backend.BackendEnvironment
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.KeyAttestation
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaProvider
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.tools.server.TrustedIssuersService
import org.multipaz.tools.server.configureTrustedIssuersEndpoints
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.webtoken.buildJwt
import java.net.URI
import java.net.URLDecoder
import java.nio.file.Files
import java.util.UUID
import kotlin.reflect.KClass
import kotlin.reflect.cast
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes

class OpenId4VciEndToEndTest {

    private val issuerBase = "https://tools.multipaz.org/issuer"
    private val json = Json { ignoreUnknownKeys = true }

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
            subject = X500Name.fromName("CN=$name Wallet Attestation,C=US"),
            issuer = X500Name.fromName("CN=$name Wallet Attestation,C=US"),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        ).includeSubjectKeyIdentifier().build()

        val kPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val kCert = X509Cert.Builder(
            publicKey = kPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(kPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer.fromRandom(64),
            subject = X500Name.fromName("CN=$name Key Attestation,C=US"),
            issuer = X500Name.fromName("CN=$name Key Attestation,C=US"),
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

    private suspend fun buildWalletAttestation(w: TestWalletKeys): String =
        OpenID4VCIBackendUtil.createWalletAttestation(
            signingKey = w.walletAttKey,
            clientId = w.clientId,
            attestationIssuer = w.walletAttKey.subject,
            attestedKey = w.clientPopKey.publicKey,
            nonce = null,
            walletName = w.name,
            walletLink = "https://wallet.example",
        )

    private suspend fun buildClientPop(
        w: TestWalletKeys,
        challenge: String,
        jti: String = UUID.randomUUID().toString(),
    ): String = buildJwt(
        type = "oauth-client-attestation-pop+jwt",
        key = w.clientPopKey,
        expiresIn = 5.minutes,
    ) {
        put("iss", w.clientId)
        put("aud", issuerBase)
        put("jti", jti)
        put("challenge", challenge)
    }

    private suspend fun buildDPoP(
        w: TestWalletKeys,
        htu: String,
        nonce: String?,
        accessToken: String? = null,
        jti: String = UUID.randomUUID().toString(),
    ): String = buildJwt(
        type = "dpop+jwt",
        key = w.dpopKey,
        header = { put("jwk", w.dpopKey.publicKey.toJwk()) },
        expiresIn = 5.minutes,
    ) {
        put("htm", "POST")
        put("htu", htu)
        put("jti", jti)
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

    private fun extractMdocElement(credentialB64: String, ns: String, elemId: String): String {
        val issuerSigned = Cbor.decode(credentialB64.fromBase64Url()) as CborMap
        val items = (issuerSigned["nameSpaces"] as CborMap)[ns].asArray
        val entry = items.map { it.asTaggedEncodedCbor as CborMap }
            .first { it["elementIdentifier"].asTstr == elemId }
        return entry["elementValue"].asTstr
    }

    private fun withEnv(
        block: suspend (
            keys: IssuerKeyService,
            wallets: TrustedWalletStore,
            sor: SystemOfRecordStore,
            service: OpenId4VciService,
            trustedIssuers: TrustedIssuersService,
        ) -> Unit,
    ) = runTest {
        val dir = Files.createTempDirectory("multipaz-openid4vci-e2e")
        val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase)
        val wallets = TrustedWalletStore.create(storage)
        val sor = SystemOfRecordStore.create(storage)
        val sessions = IssuanceSessionStore.create(storage)
        val nonces = IssuerNonceStore()
        val service = OpenId4VciService(issuerBase, keys, wallets, sor, sessions, nonces)
        val trustedIssuers = TrustedIssuersService.fromJson("""{"trusted_issuers":[]}""")
            .withAdditionalEntries(keys.toTrustedIssuerEntryDtos())
        try {
            block(keys, wallets, sor, service, trustedIssuers)
        } finally {
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    private suspend fun assertF4JwtProofHeaderRejections(
        client: HttpClient,
        service: OpenId4VciService,
        walletA: TestWalletKeys,
        accessToken: String,
    ): X509Cert {
        // Default loyalty policy rejects jwt proofs with invalid_proof.
        val holderPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val holderKey = AsymmetricKey.AnonymousExplicit(holderPriv, Algorithm.ESP256)
        val (cNonceDefaultJwt, rsDnDefaultJwt) = fetchCNonce(client)
        val validDefaultJwtProof = buildJwt(
            type = "openid4vci-proof+jwt",
            key = holderKey,
            header = { put("jwk", holderPriv.publicKey.toJwk()) },
            expiresIn = 5.minutes,
        ) {
            put("aud", issuerBase)
            put("nonce", cNonceDefaultJwt)
        }
        val defaultJwtDpop = buildDPoP(walletA, "$issuerBase/credential", rsDnDefaultJwt, accessToken)
        val defaultJwtResp = client.post("/issuer/credential") {
            header("Authorization", "DPoP $accessToken")
            header("DPoP", defaultJwtDpop)
            contentType(ContentType.Application.Json)
            setBody(
                buildJsonObject {
                    put("credential_configuration_id", "loyalty")
                    putJsonObject("proofs") { putJsonArray("jwt") { add(validDefaultJwtProof) } }
                }.toString()
            )
        }
        assertEquals(HttpStatusCode.BadRequest, defaultJwtResp.status)
        val defaultJwtErr = json.parseToJsonElement(defaultJwtResp.bodyAsText()).jsonObject
        assertEquals("invalid_proof", defaultJwtErr["error"]!!.jsonPrimitive.content)
        assertTrue("jwt proof is not accepted" in defaultJwtErr["error_description"]!!.jsonPrimitive.content)

        // Issue a scoped t-jwt offer for loyalty so F4 x5c/kid header checks are exercised.
        val jwtOffer = service.createPreauthorizedOffer(
            PreauthorizedOfferRequestDto(
                configurationId = "loyalty",
                identityId = "erika_mustermann",
                proofPolicy = ProofPolicyDto(
                    acceptJwt = true,
                    acceptAttestation = false,
                    acceptAndroidKeystoreAttestation = false,
                ),
            )
        )
        val jwtOfferJson = json.parseToJsonElement(jwtOffer.offerJson).jsonObject
        val jwtIssuerUrl = "$issuerBase/p/t-jwt"
        assertEquals(jwtIssuerUrl, jwtOfferJson["credential_issuer"]!!.jsonPrimitive.content)
        val jwtPreAuthCode = jwtOfferJson["grants"]!!.jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!
            .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
        val (jCh, jDn) = fetchChallenge(client)
        val jWa = buildWalletAttestation(walletA)
        val jPop = buildJwt(
            type = "oauth-client-attestation-pop+jwt",
            key = walletA.clientPopKey,
            expiresIn = 5.minutes,
        ) {
            put("iss", walletA.clientId)
            put("aud", jwtIssuerUrl)
            put("jti", UUID.randomUUID().toString())
            put("challenge", jCh)
        }
        val jDpop = buildDPoP(walletA, "$jwtIssuerUrl/token", jDn)
        val jTokResp = client.submitForm(
            url = "/issuer/p/t-jwt/token",
            formParameters = Parameters.build {
                append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                append("pre-authorized_code", jwtPreAuthCode)
            },
        ) {
            header("OAuth-Client-Attestation", jWa)
            header("OAuth-Client-Attestation-PoP", jPop)
            header("DPoP", jDpop)
        }
        assertEquals(HttpStatusCode.OK, jTokResp.status, jTokResp.bodyAsText())
        val jwtAccessToken = json.parseToJsonElement(jTokResp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content

        // F4: jwt proof with both jwk and x5c rejected with invalid_proof.
        val attackerLeafPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val attackerLeafKey = AsymmetricKey.AnonymousExplicit(attackerLeafPriv, Algorithm.ESP256)
        val now = Clock.System.now()
        val signedByHolderCert = X509Cert.Builder(
            publicKey = attackerLeafPriv.publicKey,
            signingKey = holderKey,
            serialNumber = ASN1Integer.fromRandom(64),
            subject = X500Name.fromName("CN=Attacker Leaf,C=US"),
            issuer = X500Name.fromName("CN=Target Holder,C=US"),
            validFrom = now - 1.days,
            validUntil = now + 30.days,
        ).includeSubjectKeyIdentifier().build()
        val (cNonceX5c, rsDnX5c) = fetchCNonce(client)
        val spoofedProofJwt = buildJwt(
            type = "openid4vci-proof+jwt",
            key = attackerLeafKey,
            header = {
                put("jwk", holderPriv.publicKey.toJwk())
                putJsonArray("x5c") { add(signedByHolderCert.encoded.toByteArray().let { ByteString(it).toBase64Url() }) }
            },
            expiresIn = 5.minutes,
        ) {
            put("aud", jwtIssuerUrl)
            put("nonce", cNonceX5c)
        }
        val x5cProofDpop = buildDPoP(walletA, "$jwtIssuerUrl/credential", rsDnX5c, jwtAccessToken)
        val x5cProofResp = client.post("/issuer/p/t-jwt/credential") {
            header("Authorization", "DPoP $jwtAccessToken")
            header("DPoP", x5cProofDpop)
            contentType(ContentType.Application.Json)
            setBody(
                buildJsonObject {
                    put("credential_configuration_id", "loyalty")
                    putJsonObject("proofs") { putJsonArray("jwt") { add(spoofedProofJwt) } }
                }.toString()
            )
        }
        assertEquals(HttpStatusCode.BadRequest, x5cProofResp.status)
        val x5cErr = json.parseToJsonElement(x5cProofResp.bodyAsText()).jsonObject
        assertEquals("invalid_proof", x5cErr["error"]!!.jsonPrimitive.content)
        assertTrue("x5c" in x5cErr["error_description"]!!.jsonPrimitive.content)

        // F4: jwt proof with both jwk and kid rejected with invalid_proof.
        val (cNonceKid, rsDnKid) = fetchCNonce(client)
        val kidProofJwt = buildJwt(
            type = "openid4vci-proof+jwt",
            key = holderKey,
            header = {
                put("jwk", holderPriv.publicKey.toJwk())
                put("kid", "some-kid")
            },
            expiresIn = 5.minutes,
        ) {
            put("aud", jwtIssuerUrl)
            put("nonce", cNonceKid)
        }
        val kidProofDpop = buildDPoP(walletA, "$jwtIssuerUrl/credential", rsDnKid, jwtAccessToken)
        val kidProofResp = client.post("/issuer/p/t-jwt/credential") {
            header("Authorization", "DPoP $jwtAccessToken")
            header("DPoP", kidProofDpop)
            contentType(ContentType.Application.Json)
            setBody(
                buildJsonObject {
                    put("credential_configuration_id", "loyalty")
                    putJsonObject("proofs") { putJsonArray("jwt") { add(kidProofJwt) } }
                }.toString()
            )
        }
        assertEquals(HttpStatusCode.BadRequest, kidProofResp.status)
        val kidErr = json.parseToJsonElement(kidProofResp.bodyAsText()).jsonObject
        assertEquals("invalid_proof", kidErr["error"]!!.jsonPrimitive.content)
        assertTrue("kid" in kidErr["error_description"]!!.jsonPrimitive.content)
        return signedByHolderCert
    }

    @Test
    fun authCodeFlowWithCustomizationAndAutoTrustedIaca() = withEnv { keys, wallets, _, service, trustedIssuers ->
        val walletA = createWalletKeys("Wallet A", "client-a")
        wallets.addWallet(
            walletA.name,
            walletA.walletAttKey.certChain.certificates.first().toPem(),
            walletA.keyAttKey.certChain.certificates.first().toPem(),
        )

        testApplication {
            application {
                routing {
                    configureIssuerEndpoints(service)
                    configureTrustedIssuersEndpoints(trustedIssuers)
                }
            }

            // 1. Metadata discovery.
            assertEquals(HttpStatusCode.OK, client.get("/.well-known/openid-credential-issuer/issuer").status)
            val oauthMetaResp = client.get("/.well-known/oauth-authorization-server/issuer")
            assertEquals(HttpStatusCode.OK, oauthMetaResp.status)
            val oauthMeta = json.parseToJsonElement(oauthMetaResp.bodyAsText()).jsonObject
            assertEquals(
                listOf("openid_credential"),
                oauthMeta["authorization_details_types_supported"]!!.jsonArray.map { it.jsonPrimitive.content },
            )

            // 2. Server IACA auto-injected into trusted-issuers with test_only = false.
            val tiResp = client.get("/api/verifier/trusted-issuers")
            assertEquals(HttpStatusCode.OK, tiResp.status)
            val tiArr = json.parseToJsonElement(tiResp.bodyAsText()).jsonObject["trusted_issuers"]!!.jsonArray
            for (profile in IacaRootProfile.entries) {
                val toolsIssuer = tiArr.map { it.jsonObject }
                    .firstOrNull { it["display_name"]?.jsonPrimitive?.content == profile.trustedIssuerDisplayName }
                assertNotNull(toolsIssuer, "${profile.trustedIssuerDisplayName} IACA must be auto-trusted")
                assertFalse(toolsIssuer["test_only"]?.jsonPrimitive?.content?.toBoolean() ?: false)
                assertFalse(trustedIssuers.getEntries().first { it.displayName == profile.trustedIssuerDisplayName }.testOnly)
            }

            // 3. PAR request with PKCE S256.
            val verifier = "a".repeat(64)
            val codeChallenge = Crypto.digest(Algorithm.SHA256, ByteString(verifier.encodeToByteArray())).toBase64Url()
            val (parChallenge, parDpopNonce) = fetchChallenge(client)
            val parWa = buildWalletAttestation(walletA)
            val parPop = buildClientPop(walletA, parChallenge)
            val parDpop = buildDPoP(walletA, "$issuerBase/par", parDpopNonce)
            val parResp = client.submitForm(
                url = "/issuer/par",
                formParameters = Parameters.build {
                    append("client_id", walletA.clientId)
                    append("response_type", "code")
                    append("code_challenge", codeChallenge)
                    append("code_challenge_method", "S256")
                    append("redirect_uri", "https://wallet.example/callback")
                    append("state", "xyz-state")
                    append("scope", "mDL")
                },
            ) {
                header("OAuth-Client-Attestation", parWa)
                header("OAuth-Client-Attestation-PoP", parPop)
                header("DPoP", parDpop)
            }
            assertEquals(HttpStatusCode.Created, parResp.status)
            val requestUri = json.parseToJsonElement(parResp.bodyAsText()).jsonObject["request_uri"]!!.jsonPrimitive.content

            // 4. Customize family_name via /api/issuer/authorize-decision.
            val draftText = client.get("/api/issuer/draft?configuration_id=mDL&identity_id=erika_mustermann").bodyAsText()
            val baseDraft = json.decodeFromString(CredentialClaimsDraft.serializer(), draftText)
            val customDraft = baseDraft.copy(
                groups = baseDraft.groups.map { g ->
                    g.copy(fields = g.fields.map { f ->
                        if (f.id == "family_name") f.copy(value = "CustomName") else f
                    })
                }
            )
            val decisionResp = client.post("/api/issuer/authorize-decision") {
                contentType(ContentType.Application.Json)
                setBody(
                    json.encodeToString(
                        AuthorizeDecisionRequestDto.serializer(),
                        AuthorizeDecisionRequestDto(
                            requestUri = requestUri,
                            approved = true,
                            identityId = "erika_mustermann",
                            draft = customDraft,
                        ),
                    )
                )
            }
            assertEquals(HttpStatusCode.OK, decisionResp.status)
            val redirectUrl = json.decodeFromString(AuthorizeDecisionResponseDto.serializer(), decisionResp.bodyAsText()).redirectUrl
            val query = URI(redirectUrl).rawQuery.split('&').associate {
                val idx = it.indexOf('=')
                it.substring(0, idx) to it.substring(idx + 1)
            }
            val authCode = assertNotNull(query["code"])
            assertEquals("xyz-state", query["state"])

            // 5. Exchange auth code -> access token (RFC 6749 §4.1.3 requires matching redirect_uri).
            val (tokChallenge, tokDpopNonce) = fetchChallenge(client)
            val tokWa = buildWalletAttestation(walletA)
            val tokPop = buildClientPop(walletA, tokChallenge)
            val tokDpop = buildDPoP(walletA, "$issuerBase/token", tokDpopNonce)
            val tokResp = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", "authorization_code")
                    append("code", authCode)
                    append("code_verifier", verifier)
                    append("redirect_uri", "https://wallet.example/callback")
                },
            ) {
                header("OAuth-Client-Attestation", tokWa)
                header("OAuth-Client-Attestation-PoP", tokPop)
                header("DPoP", tokDpop)
            }
            assertEquals(HttpStatusCode.OK, tokResp.status)
            val accessToken = json.parseToJsonElement(tokResp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content

            // 6. Replaying authorization_code fails.
            val (replayChallenge, replayDpopNonce) = fetchChallenge(client)
            val replayWa = buildWalletAttestation(walletA)
            val replayPop = buildClientPop(walletA, replayChallenge)
            val replayDpop = buildDPoP(walletA, "$issuerBase/token", replayDpopNonce)
            val replayResp = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", "authorization_code")
                    append("code", authCode)
                    append("code_verifier", verifier)
                    append("redirect_uri", "https://wallet.example/callback")
                },
            ) {
                header("OAuth-Client-Attestation", replayWa)
                header("OAuth-Client-Attestation-PoP", replayPop)
                header("DPoP", replayDpop)
            }
            assertEquals(HttpStatusCode.BadRequest, replayResp.status)

            // 7. Fetch c_nonce & mint credential.
            val (cNonce, rsDpopNonce) = fetchCNonce(client)
            val holderKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
            val keyAttJwt = OpenID4VCIBackendUtil.createJwtKeyAttestation(
                signingKey = walletA.keyAttKey,
                attestationIssuer = walletA.keyAttKey.subject,
                keysToAttest = listOf(CredentialKeyAttestation("cred-1", KeyAttestation(holderKey, null))),
                challenge = cNonce,
            )
            val credDpop = buildDPoP(walletA, "$issuerBase/credential", rsDpopNonce, accessToken)
            val credResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $accessToken")
                header("DPoP", credDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") {
                            putJsonArray("attestation") { add(keyAttJwt) }
                        }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.OK, credResp.status)
            val credJson = json.parseToJsonElement(credResp.bodyAsText()).jsonObject
            val credB64 = credJson["credentials"]!!.jsonArray[0].jsonObject["credential"]!!.jsonPrimitive.content
            assertEquals("CustomName", extractMdocElement(credB64, "org.iso.18013.5.1", "family_name"))
            val displayArr = assertNotNull(credJson["display"]?.jsonArray, "Credential response must include display")
            val displayObj = displayArr[0].jsonObject
            assertEquals("Erika's Driver License", displayObj["name"]!!.jsonPrimitive.content)
            val logoUri = displayObj["logo"]!!.jsonObject["uri"]!!.jsonPrimitive.content
            assertTrue(logoUri.startsWith("data:image/jpeg;base64,"), "Expected inline JPEG data URI, got: ${logoUri.take(40)}")

            // Verify IssuerAuth chains to server IACA with default ISO 18013-5 ES256 (-7).
            val issuerSigned = Cbor.decode(credB64.fromBase64Url()) as CborMap
            val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
            val dsCert = issuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!.asX509CertChain.certificates.first()
            dsCert.verify(keys.iacaCert.publicKey)
            assertEquals(Algorithm.ES256.coseAlgorithmIdentifier, issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]!!.asNumber.toInt())
            Cose.coseSign1Check(dsCert.publicKey, null, issuerAuth, Algorithm.ES256)

            // 8. Reusing c_nonce fails with invalid_nonce.
            val (_, rsDpopNonce2) = fetchCNonce(client)
            val reuseDpop = buildDPoP(walletA, "$issuerBase/credential", rsDpopNonce2, accessToken)
            val reuseNonceResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $accessToken")
                header("DPoP", reuseDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(keyAttJwt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.BadRequest, reuseNonceResp.status)
            assertEquals(
                "invalid_nonce",
                json.parseToJsonElement(reuseNonceResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // 9. Cross-configuration substitution fails.
            val (cNonce3, rsDpopNonce3) = fetchCNonce(client)
            val keyAtt3 = OpenID4VCIBackendUtil.createJwtKeyAttestation(
                signingKey = walletA.keyAttKey,
                attestationIssuer = walletA.keyAttKey.subject,
                keysToAttest = listOf(CredentialKeyAttestation("cred-3", KeyAttestation(holderKey, null))),
                challenge = cNonce3,
            )
            val wrongConfigDpop = buildDPoP(walletA, "$issuerBase/credential", rsDpopNonce3, accessToken)
            val wrongConfigResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $accessToken")
                header("DPoP", wrongConfigDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "pid_mdoc")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(keyAtt3) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.BadRequest, wrongConfigResp.status)
        }
    }

    @Test
    fun realOpenId4VciProvisioningClientAuthCodeAndPreAuthWithTxCode() = withEnv { keys, wallets, _, service, _ ->
        val wallet = createWalletKeys("SDK Client Wallet", "sdk-wallet-client")
        val certPem = wallet.walletAttKey.certChain.certificates.first().toPem()
        wallets.addWallet(wallet.name, certPem, certPem)

        val storage = EphemeralStorage()
        val secureArea: SecureArea = SoftwareSecureArea.create(storage)
        val secureAreaProvider = SecureAreaProvider(Dispatchers.Default) { secureArea }
        val clientPrefs = OpenID4VCIClientPreferences(
            clientId = wallet.clientId,
            redirectUrl = "https://wallet.example/redirect",
            locales = listOf("en-US"),
            signingAlgorithms = listOf(Algorithm.ESP256, Algorithm.ES256),
        )
        val backend = OpenID4VCILocalBackend(
            clientAssertionKey = wallet.walletAttKey,
            attestationKey = wallet.walletAttKey,
            clientId = wallet.clientId,
            walletName = wallet.name,
            walletLink = "https://wallet.example",
        )

        testApplication {
            externalServices {
                hosts("https://tools.multipaz.org") {
                    routing { configureIssuerEndpoints(service) }
                }
            }
            application {
                routing { configureIssuerEndpoints(service) }
            }
            val env = object : BackendEnvironment {
                override fun <T : Any> getInterface(clazz: KClass<T>): T? = when (clazz) {
                    HttpClient::class -> clazz.cast(client)
                    OpenID4VCIBackend::class -> clazz.cast(backend)
                    OpenID4VCIClientPreferences::class -> clazz.cast(clientPrefs)
                    SecureAreaProvider::class -> clazz.cast(secureAreaProvider)
                    else -> null
                }
            }

            withContext(env) {
                // A. Authorization Code Flow via OpenID4VCI.createClientFromOffer with customized claim.
                val authOfferJson = buildJsonObject {
                    put("credential_issuer", issuerBase)
                    putJsonArray("credential_configuration_ids") { add("mDL") }
                    putJsonObject("grants") {
                        putJsonObject("authorization_code") {}
                    }
                }.toString()
                val authOfferUri = "openid-credential-offer://?credential_offer=${authOfferJson.encodeURLParameter()}"
                val authClient = OpenID4VCI.createClientFromOffer(authOfferUri, clientPrefs)
                val authChallenges = authClient.getAuthorizationChallenges()
                assertEquals(1, authChallenges.size)
                val oauthChallenge = assertIs<AuthorizationChallenge.OAuth>(authChallenges.single())
                val reqUriEncoded = URI(oauthChallenge.url).rawQuery.split('&')
                    .map { it.split('=', limit = 2) }
                    .first { it[0] == "request_uri" }[1]
                val requestUri = URLDecoder.decode(reqUriEncoded, Charsets.UTF_8)

                val draftText = client.get("/api/issuer/draft?configuration_id=mDL&identity_id=erika_mustermann").bodyAsText()
                val baseDraft = json.decodeFromString(CredentialClaimsDraft.serializer(), draftText)
                val customDraft = baseDraft.copy(
                    groups = baseDraft.groups.map { g ->
                        g.copy(fields = g.fields.map { f ->
                            if (f.id == "family_name") f.copy(value = "SdkClientCustom") else f
                        })
                    }
                )
                val decisionResp = client.post("/api/issuer/authorize-decision") {
                    contentType(ContentType.Application.Json)
                    setBody(
                        json.encodeToString(
                            AuthorizeDecisionRequestDto.serializer(),
                            AuthorizeDecisionRequestDto(
                                requestUri = requestUri,
                                approved = true,
                                identityId = "erika_mustermann",
                                draft = customDraft,
                            ),
                        )
                    )
                }
                assertEquals(HttpStatusCode.OK, decisionResp.status)
                val redirectUrl = json.decodeFromString(AuthorizeDecisionResponseDto.serializer(), decisionResp.bodyAsText()).redirectUrl

                authClient.authorize(AuthorizationResponse.OAuth(oauthChallenge.id, redirectUrl))
                assertTrue(authClient.getAuthorizationChallenges().isEmpty())

                val authCNonce = authClient.getKeyBindingChallenge()
                val keyInfo = secureArea.createKey(
                    alias = "sdk-mdl-key",
                    createKeySettings = CreateKeySettings(nonce = ByteString(authCNonce.encodeToByteArray())),
                )
                val credResult = authClient.obtainCredentials(
                    KeyBindingInfo.Attestation(
                        listOf(CredentialKeyAttestation("sdk-mdl-key", keyInfo.attestation))
                    )
                )
                val mintedAuth = credResult.certifications.single().issuerData.toBase64Url()
                assertEquals("SdkClientCustom", extractMdocElement(mintedAuth, "org.iso.18013.5.1", "family_name"))
                val authDisplay = assertNotNull(credResult.display, "SDK client should receive display metadata")
                assertEquals("Erika's Driver License", authDisplay.text)
                val authLogo = assertNotNull(authDisplay.logo, "SDK client should receive custom card art logo")
                assertTrue(authLogo.size > 10_000, "Expected non-trivial JPEG card art, got ${authLogo.size} bytes")
                assertEquals(0xFF, authLogo[0].toInt() and 0xFF)
                assertEquals(0xD8, authLogo[1].toInt() and 0xFF)
                val staticMdlLogo = OpenId4VciEndToEndTest::class.java
                    .getResourceAsStream("/issuer/assets/card-mdl.jpg")!!.use { it.readAllBytes() }
                assertFalse(authLogo.toByteArray().contentEquals(staticMdlLogo), "Card art must be personalized")
                val authIssuerSigned = Cbor.decode(mintedAuth.fromBase64Url()) as CborMap
                val authIssuerAuth = CoseSign1.fromDataItem(authIssuerSigned["issuerAuth"])
                val authDsCert = authIssuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!
                    .asX509CertChain.certificates.first()
                authDsCert.verify(keys.iacaCert.publicKey)
                Cose.coseSign1Check(authDsCert.publicKey, null, authIssuerAuth, Algorithm.ES256)

                // B. Pre-authorized Offer Flow with tx_code via OpenID4VCI.createClientFromOffer.
                val preOffer = service.createPreauthorizedOffer(
                    PreauthorizedOfferRequestDto(
                        configurationId = "mDL",
                        identityId = "erika_mustermann",
                        txKind = "n4",
                    )
                )
                val preClient = OpenID4VCI.createClientFromOffer(preOffer.offerUri, clientPrefs)
                val preChallenges = preClient.getAuthorizationChallenges()
                assertEquals(1, preChallenges.size)
                val txChallenge = assertIs<AuthorizationChallenge.SecretText>(preChallenges.single())
                preClient.authorize(AuthorizationResponse.SecretText(txChallenge.id, assertNotNull(preOffer.txCode)))
                assertTrue(preClient.getAuthorizationChallenges().isEmpty())

                val preCNonce = preClient.getKeyBindingChallenge()
                val preKeyInfo = secureArea.createKey(
                    alias = "sdk-preauth-key",
                    createKeySettings = CreateKeySettings(nonce = ByteString(preCNonce.encodeToByteArray())),
                )
                val preCredResult = preClient.obtainCredentials(
                    KeyBindingInfo.Attestation(
                        listOf(CredentialKeyAttestation("sdk-preauth-key", preKeyInfo.attestation))
                    )
                )
                val mintedPre = preCredResult.certifications.single().issuerData.toBase64Url()
                assertEquals("Mustermann", extractMdocElement(mintedPre, "org.iso.18013.5.1", "family_name"))
                val preDisplay = assertNotNull(preCredResult.display, "Pre-auth SDK client should receive display metadata")
                assertEquals("Erika's Driver License", preDisplay.text)
                val preLogo = assertNotNull(preDisplay.logo, "Pre-auth SDK client should receive custom card art logo")
                assertTrue(preLogo.size > 10_000, "Expected non-trivial JPEG card art, got ${preLogo.size} bytes")
                assertEquals(0xFF, preLogo[0].toInt() and 0xFF)
                assertEquals(0xD8, preLogo[1].toInt() and 0xFF)
                val preIssuerSigned = Cbor.decode(mintedPre.fromBase64Url()) as CborMap
                val preIssuerAuth = CoseSign1.fromDataItem(preIssuerSigned["issuerAuth"])
                val preDsCert = preIssuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!
                    .asX509CertChain.certificates.first()
                preDsCert.verify(keys.iacaCert.publicKey)
                Cose.coseSign1Check(preDsCert.publicKey, null, preIssuerAuth, Algorithm.ES256)

                // C. Authorization Code Flow for mDoc-AgeVerification (shares scope "core" and mso_mdoc with pid_mdoc).
                val avOfferJson = buildJsonObject {
                    put("credential_issuer", issuerBase)
                    putJsonArray("credential_configuration_ids") { add("mDoc-AgeVerification") }
                    putJsonObject("grants") {
                        putJsonObject("authorization_code") {}
                    }
                }.toString()
                val avOfferUri = "openid-credential-offer://?credential_offer=${avOfferJson.encodeURLParameter()}"
                val avClient = OpenID4VCI.createClientFromOffer(avOfferUri, clientPrefs)
                val avChallenge = assertIs<AuthorizationChallenge.OAuth>(avClient.getAuthorizationChallenges().single())
                val avReqUriEncoded = URI(avChallenge.url).rawQuery.split('&')
                    .map { it.split('=', limit = 2) }
                    .first { it[0] == "request_uri" }[1]
                val avRequestUri = URLDecoder.decode(avReqUriEncoded, Charsets.UTF_8)

                val avDraftText = client.get("/api/issuer/draft?configuration_id=mDoc-AgeVerification&identity_id=erika_mustermann").bodyAsText()
                val avDraft = json.decodeFromString(CredentialClaimsDraft.serializer(), avDraftText)
                val avDecisionResp = client.post("/api/issuer/authorize-decision") {
                    contentType(ContentType.Application.Json)
                    setBody(
                        json.encodeToString(
                            AuthorizeDecisionRequestDto.serializer(),
                            AuthorizeDecisionRequestDto(
                                requestUri = avRequestUri,
                                approved = true,
                                identityId = "erika_mustermann",
                                draft = avDraft,
                            ),
                        )
                    )
                }
                assertEquals(HttpStatusCode.OK, avDecisionResp.status)
                val avRedirectUrl = json.decodeFromString(
                    AuthorizeDecisionResponseDto.serializer(),
                    avDecisionResp.bodyAsText(),
                ).redirectUrl

                avClient.authorize(AuthorizationResponse.OAuth(avChallenge.id, avRedirectUrl))
                assertTrue(avClient.getAuthorizationChallenges().isEmpty())

                val avCNonce = avClient.getKeyBindingChallenge()
                val avKeyInfo = secureArea.createKey(
                    alias = "sdk-av-key",
                    createKeySettings = CreateKeySettings(nonce = ByteString(avCNonce.encodeToByteArray())),
                )
                val avCredResult = avClient.obtainCredentials(
                    KeyBindingInfo.Attestation(
                        listOf(CredentialKeyAttestation("sdk-av-key", avKeyInfo.attestation))
                    )
                )
                val mintedAv = avCredResult.certifications.single().issuerData.toBase64Url()
                val avIssuerSigned = Cbor.decode(mintedAv.fromBase64Url()) as CborMap
                assertTrue(
                    (avIssuerSigned["nameSpaces"] as CborMap)[AgeVerification.AV_NAMESPACE].asArray.isNotEmpty()
                )
                val avIssuerAuth = CoseSign1.fromDataItem(avIssuerSigned["issuerAuth"])
                val avMso = MobileSecurityObject.fromDataItem(
                    Cbor.decode(avIssuerAuth.payload!!).asTaggedEncodedCbor
                )
                assertEquals(AgeVerification.AV_DOCTYPE, avMso.docType)
            }
        }
    }

    @Test
    fun negativeSecurityChecksCrossWalletBindingTxLockoutDeletionAndRedirects() = withEnv { _, wallets, _, service, _ ->
        val walletA = createWalletKeys("Wallet A", "client-a")
        val walletB = createWalletKeys("Wallet B", "client-b")
        val unregistered = createWalletKeys("Rogue Wallet", "client-rogue")
        wallets.addWallet(
            walletA.name,
            walletA.walletAttKey.certChain.certificates.first().toPem(),
            walletA.keyAttKey.certChain.certificates.first().toPem(),
        )
        wallets.addWallet(
            walletB.name,
            walletB.walletAttKey.certChain.certificates.first().toPem(),
            walletB.keyAttKey.certChain.certificates.first().toPem(),
        )

        testApplication {
            application {
                routing { configureIssuerEndpoints(service) }
            }

            // 1. Dangerous redirect_uri values rejected.
            val codeChallenge = Crypto.digest(Algorithm.SHA256, ByteString("v".repeat(48).encodeToByteArray())).toBase64Url()
            for (badRedirect in listOf("javascript:alert(1)", "https://app.example/cb#fragment")) {
                val (ch, dn) = fetchChallenge(client)
                val wa = buildWalletAttestation(walletA)
                val pop = buildClientPop(walletA, ch)
                val dpop = buildDPoP(walletA, "$issuerBase/par", dn)
                val r = client.submitForm(
                    url = "/issuer/par",
                    formParameters = Parameters.build {
                        append("client_id", walletA.clientId)
                        append("response_type", "code")
                        append("code_challenge", codeChallenge)
                        append("code_challenge_method", "S256")
                        append("redirect_uri", badRedirect)
                        append("scope", "mDL")
                    },
                ) {
                    header("OAuth-Client-Attestation", wa)
                    header("OAuth-Client-Attestation-PoP", pop)
                    header("DPoP", dpop)
                }
                assertEquals(HttpStatusCode.BadRequest, r.status, "Should reject redirect_uri=$badRedirect")
            }

            // 2. Unregistered wallet rejected at /par.
            val (uCh, uDn) = fetchChallenge(client)
            val uWa = buildWalletAttestation(unregistered)
            val uPop = buildClientPop(unregistered, uCh)
            val uDpop = buildDPoP(unregistered, "$issuerBase/par", uDn)
            val unregResp = client.submitForm(
                url = "/issuer/par",
                formParameters = Parameters.build {
                    append("client_id", unregistered.clientId)
                    append("response_type", "code")
                    append("code_challenge", codeChallenge)
                    append("code_challenge_method", "S256")
                    append("redirect_uri", "https://wallet.example/cb")
                    append("scope", "mDL")
                },
            ) {
                header("OAuth-Client-Attestation", uWa)
                header("OAuth-Client-Attestation-PoP", uPop)
                header("DPoP", uDpop)
            }
            assertEquals(HttpStatusCode.BadRequest, unregResp.status)
            assertEquals(
                "invalid_client_attestation",
                json.parseToJsonElement(unregResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // 3. Cross-wallet key-attestation mismatch rejected at /issuer/credential.
            val preAuthNoPin = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(configurationId = "mDL", identityId = "erika_mustermann", txKind = "none")
            )
            val offerJson = json.parseToJsonElement(
                URLDecoder.decode(preAuthNoPin.offerUri.substringAfter("credential_offer="), Charsets.UTF_8)
            ).jsonObject
            val preCode = offerJson["grants"]!!.jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!
                .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content

            val (pCh, pDn) = fetchChallenge(client)
            val pWa = buildWalletAttestation(walletA)
            val pPop = buildClientPop(walletA, pCh)
            val pDpop = buildDPoP(walletA, "$issuerBase/token", pDn)
            val pTok = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", preCode)
                    append("client_id", walletA.clientId)
                },
            ) {
                header("OAuth-Client-Attestation", pWa)
                header("OAuth-Client-Attestation-PoP", pPop)
                header("DPoP", pDpop)
            }
            assertEquals(HttpStatusCode.OK, pTok.status)
            val accessToken = json.parseToJsonElement(pTok.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content

            val (cNonce, rsDn) = fetchCNonce(client)
            val holderKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
            // Wallet B signs key-attestation+jwt while session belongs to Wallet A!
            val wrongWalletKeyAtt = OpenID4VCIBackendUtil.createJwtKeyAttestation(
                signingKey = walletB.keyAttKey,
                attestationIssuer = walletB.keyAttKey.subject,
                keysToAttest = listOf(CredentialKeyAttestation("cred-x", KeyAttestation(holderKey, null))),
                challenge = cNonce,
            )
            val crossDpop = buildDPoP(walletA, "$issuerBase/credential", rsDn, accessToken)
            val crossResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $accessToken")
                header("DPoP", crossDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(wrongWalletKeyAtt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.BadRequest, crossResp.status)
            assertEquals(
                "invalid_proof",
                json.parseToJsonElement(crossResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // 4. Deleting Wallet A immediately blocks issuance even for keyless credential sessions.
            val keylessOffer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(configurationId = "utopia_movie_ticket_mdoc", identityId = "erika_mustermann", txKind = "none")
            )
            val keylessCode = json.parseToJsonElement(
                URLDecoder.decode(keylessOffer.offerUri.substringAfter("credential_offer="), Charsets.UTF_8)
            ).jsonObject["grants"]!!.jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!
                .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
            val (kCh, kDn) = fetchChallenge(client)
            val kWa = buildWalletAttestation(walletA)
            val kPop = buildClientPop(walletA, kCh)
            val kDpop = buildDPoP(walletA, "$issuerBase/token", kDn)
            val kTok = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", keylessCode)
                    append("client_id", walletA.clientId)
                },
            ) {
                header("OAuth-Client-Attestation", kWa)
                header("OAuth-Client-Attestation-PoP", kPop)
                header("DPoP", kDpop)
            }
            val keylessToken = json.parseToJsonElement(kTok.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content
            wallets.deleteWallet(walletA.name)

            val (_, kRsDn) = fetchCNonce(client)
            val kCredDpop = buildDPoP(walletA, "$issuerBase/credential", kRsDn, keylessToken)
            val deletedWalletCredResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $keylessToken")
                header("DPoP", kCredDpop)
                contentType(ContentType.Application.Json)
                setBody("""{"credential_configuration_id":"utopia_movie_ticket_mdoc"}""")
            }
            assertEquals(HttpStatusCode.Unauthorized, deletedWalletCredResp.status)

            // 5. Wrong tx_code locks out after 5 attempts (using Wallet B).
            val pinOffer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(configurationId = "utopia_movie_ticket_mdoc", identityId = "erika_mustermann", txKind = "n4")
            )
            val realPin = assertNotNull(pinOffer.txCode)
            val pinCode = json.parseToJsonElement(
                URLDecoder.decode(pinOffer.offerUri.substringAfter("credential_offer="), Charsets.UTF_8)
            ).jsonObject["grants"]!!.jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!
                .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content

            repeat(IssuanceSession.MAX_TX_CODE_ATTEMPTS) {
                val (ch, dn) = fetchChallenge(client)
                val wa = buildWalletAttestation(walletB)
                val pop = buildClientPop(walletB, ch)
                val dpop = buildDPoP(walletB, "$issuerBase/token", dn)
                val badTx = client.submitForm(
                    url = "/issuer/token",
                    formParameters = Parameters.build {
                        append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                        append("pre-authorized_code", pinCode)
                        append("tx_code", "XXXX")
                        append("client_id", walletB.clientId)
                    },
                ) {
                    header("OAuth-Client-Attestation", wa)
                    header("OAuth-Client-Attestation-PoP", pop)
                    header("DPoP", dpop)
                }
                assertEquals(HttpStatusCode.BadRequest, badTx.status)
            }
            // Even correct PIN is rejected once locked out.
            val (lockCh, lockDn) = fetchChallenge(client)
            val lockWa = buildWalletAttestation(walletB)
            val lockPop = buildClientPop(walletB, lockCh)
            val lockDpop = buildDPoP(walletB, "$issuerBase/token", lockDn)
            val lockedResp = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", pinCode)
                    append("tx_code", realPin)
                    append("client_id", walletB.clientId)
                },
            ) {
                header("OAuth-Client-Attestation", lockWa)
                header("OAuth-Client-Attestation-PoP", lockPop)
                header("DPoP", lockDpop)
            }
            assertEquals(HttpStatusCode.BadRequest, lockedResp.status)
            assertTrue(lockedResp.bodyAsText().contains("locked", ignoreCase = true))

            // 6. Replayed jti rejected.
            val (jCh1, jDn1) = fetchChallenge(client)
            val fixedJti = "fixed-jti-replay-check"
            val jWa1 = buildWalletAttestation(walletB)
            val jPop1 = buildClientPop(walletB, jCh1, jti = fixedJti)
            val jDpop1 = buildDPoP(walletB, "$issuerBase/par", jDn1)
            val firstJti = client.submitForm(
                url = "/issuer/par",
                formParameters = Parameters.build {
                    append("client_id", walletB.clientId)
                    append("response_type", "code")
                    append("code_challenge", codeChallenge)
                    append("code_challenge_method", "S256")
                    append("redirect_uri", "https://wallet.example/cb")
                    append("scope", "mDL")
                },
            ) {
                header("OAuth-Client-Attestation", jWa1)
                header("OAuth-Client-Attestation-PoP", jPop1)
                header("DPoP", jDpop1)
            }
            assertEquals(HttpStatusCode.Created, firstJti.status)

            val (jCh2, jDn2) = fetchChallenge(client)
            val jWa2 = buildWalletAttestation(walletB)
            val jPop2 = buildClientPop(walletB, jCh2, jti = fixedJti)
            val jDpop2 = buildDPoP(walletB, "$issuerBase/par", jDn2)
            val replayJti = client.submitForm(
                url = "/issuer/par",
                formParameters = Parameters.build {
                    append("client_id", walletB.clientId)
                    append("response_type", "code")
                    append("code_challenge", codeChallenge)
                    append("code_challenge_method", "S256")
                    append("redirect_uri", "https://wallet.example/cb")
                    append("scope", "mDL")
                },
            ) {
                header("OAuth-Client-Attestation", jWa2)
                header("OAuth-Client-Attestation-PoP", jPop2)
                header("DPoP", jDpop2)
            }
            assertEquals(HttpStatusCode.BadRequest, replayJti.status)
        }
    }

    @Test
    fun securityReviewRegressionsRateLimitEvictionDpopPinningRedirectUriAndX5c() = runTest {
        val dir = Files.createTempDirectory("multipaz-sec-regressions")
        try {
            val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
            val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase)
            val wallets = TrustedWalletStore.create(storage)
            val sor = SystemOfRecordStore.create(storage)
            val sessions = IssuanceSessionStore.create(
                storage = storage,
                maxAuthCodeSessions = 5,
                maxPreAuthSessions = 2,
                maxAuthCodeTotalBytes = 1024L * 1024L,
                maxPreAuthTotalBytes = 1024L * 1024L,
            )
            val nonces = IssuerNonceStore()
            val service = OpenId4VciService(issuerBase, keys, wallets, sor, sessions, nonces)
            val walletA = createWalletKeys("Wallet A", "client-a")
            val attackerDpopKey = AsymmetricKey.AnonymousExplicit(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ESP256)
            wallets.addWallet(
                walletA.name,
                walletA.walletAttKey.certChain.certificates.first().toPem(),
                walletA.keyAttKey.certChain.certificates.first().toPem(),
            )

            try {
                // F1: Pre-authorized offer flood cannot evict an active authenticated PAR session.
                val parSession = sessions.createSession { id ->
                    IssuanceSession(
                        id = id,
                        flowType = IssuanceSession.FLOW_AUTH_CODE,
                        configurationId = "mDL",
                        scope = "mDL",
                        expiresAtEpochSeconds = Clock.System.now().epochSeconds + 300,
                    )
                }
                val preIds = (1..4).map {
                    sessions.createSession { id ->
                        IssuanceSession(
                            id = id,
                            flowType = IssuanceSession.FLOW_PRE_AUTHORIZED,
                            configurationId = "mDL",
                            scope = "mDL",
                            expiresAtEpochSeconds = Clock.System.now().epochSeconds + 3600,
                        )
                    }.id
                }
                assertNotNull(sessions.getSession(parSession.id), "Pre-auth flood must never evict PAR session")
                assertEquals(null, sessions.getSession(preIds[0]), "Oldest pre-auth session should be evicted")
                assertEquals(null, sessions.getSession(preIds[1]), "Second oldest pre-auth session should be evicted")
                assertNotNull(sessions.getSession(preIds[2]))
                assertNotNull(sessions.getSession(preIds[3]))

                testApplication {
                    application {
                        routing {
                            configureIssuerEndpoints(
                                service = service,
                                offerRateLimitPerMinute = 2,
                                previewRateLimitPerMinute = 2,
                            )
                        }
                    }

                    // F1: Rate limiting on POST /api/issuer/preauthorized-offer and /api/issuer/preview-image.
                    val offerBody = """{"configuration_id":"utopia_movie_ticket_mdoc","identity_id":"erika_mustermann"}"""
                    repeat(2) {
                        assertEquals(
                            HttpStatusCode.OK,
                            client.post("/api/issuer/preauthorized-offer") {
                                contentType(ContentType.Application.Json)
                                setBody(offerBody)
                            }.status,
                        )
                    }
                    assertEquals(
                        HttpStatusCode.TooManyRequests,
                        client.post("/api/issuer/preauthorized-offer") {
                            contentType(ContentType.Application.Json)
                            setBody(offerBody)
                        }.status,
                    )

                    val previewBody = """{"raw_base64":"AQIDBAUG"}"""
                    repeat(2) {
                        assertEquals(
                            HttpStatusCode.BadRequest,
                            client.post("/api/issuer/preview-image") {
                                contentType(ContentType.Application.Json)
                                setBody(previewBody)
                            }.status,
                        )
                    }
                    assertEquals(
                        HttpStatusCode.TooManyRequests,
                        client.post("/api/issuer/preview-image") {
                            contentType(ContentType.Application.Json)
                            setBody(previewBody)
                        }.status,
                    )

                    // F2 + F3: PAR without DPoP, reject missing/mismatched redirect_uri & client_id,
                    // then persist DPoP key on authorization_code exchange and reject attacker key on refresh_token.
                    val verifier = "r".repeat(64)
                    val codeChallenge = Crypto.digest(Algorithm.SHA256, ByteString(verifier.encodeToByteArray())).toBase64Url()
                    val redirectUri = "https://wallet.example/cb"
                    val (parCh, _) = fetchChallenge(client)
                    val parWa = buildWalletAttestation(walletA)
                    val parPop = buildClientPop(walletA, parCh)
                    val parNoDpopResp = client.submitForm(
                        url = "/issuer/par",
                        formParameters = Parameters.build {
                            append("client_id", walletA.clientId)
                            append("response_type", "code")
                            append("code_challenge", codeChallenge)
                            append("code_challenge_method", "S256")
                            append("redirect_uri", redirectUri)
                            append("scope", "loyalty")
                        },
                    ) {
                        header("OAuth-Client-Attestation", parWa)
                        header("OAuth-Client-Attestation-PoP", parPop)
                    }
                    assertEquals(HttpStatusCode.Created, parNoDpopResp.status)
                    val requestUri = json.parseToJsonElement(parNoDpopResp.bodyAsText())
                        .jsonObject["request_uri"]!!.jsonPrimitive.content

                    val nzBase = json.decodeFromString(
                        CredentialClaimsDraft.serializer(),
                        client.get("/api/issuer/draft?configuration_id=loyalty&identity_id=erika_mustermann").bodyAsText(),
                    )
                    val decisionResp = client.post("/api/issuer/authorize-decision") {
                        contentType(ContentType.Application.Json)
                        setBody(
                            json.encodeToString(
                                AuthorizeDecisionRequestDto.serializer(),
                                AuthorizeDecisionRequestDto(
                                    requestUri = requestUri,
                                    approved = true,
                                    identityId = "erika_mustermann",
                                    draft = nzBase,
                                ),
                            )
                        )
                    }
                    assertEquals(HttpStatusCode.OK, decisionResp.status)
                    val redirectUrl = json.decodeFromString(
                        AuthorizeDecisionResponseDto.serializer(),
                        decisionResp.bodyAsText(),
                    ).redirectUrl
                    val authCode = URI(redirectUrl).rawQuery.split('&')
                        .map { it.split('=', limit = 2) }
                        .first { it[0] == "code" }[1]

                    // Missing redirect_uri -> invalid_grant.
                    val (mCh, mDn) = fetchChallenge(client)
                    val mWa = buildWalletAttestation(walletA)
                    val mPop = buildClientPop(walletA, mCh)
                    val mDpop = buildDPoP(walletA, "$issuerBase/token", mDn)
                    val missingRedirectResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "authorization_code")
                            append("code", authCode)
                            append("code_verifier", verifier)
                        },
                    ) {
                        header("OAuth-Client-Attestation", mWa)
                        header("OAuth-Client-Attestation-PoP", mPop)
                        header("DPoP", mDpop)
                    }
                    assertEquals(HttpStatusCode.BadRequest, missingRedirectResp.status)
                    assertEquals(
                        "invalid_grant",
                        json.parseToJsonElement(missingRedirectResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
                    )

                    // Mismatched redirect_uri -> invalid_grant.
                    val (mmCh, mmDn) = fetchChallenge(client)
                    val mmWa = buildWalletAttestation(walletA)
                    val mmPop = buildClientPop(walletA, mmCh)
                    val mmDpop = buildDPoP(walletA, "$issuerBase/token", mmDn)
                    val mismatchedRedirectResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "authorization_code")
                            append("code", authCode)
                            append("code_verifier", verifier)
                            append("redirect_uri", "https://evil.example/cb")
                        },
                    ) {
                        header("OAuth-Client-Attestation", mmWa)
                        header("OAuth-Client-Attestation-PoP", mmPop)
                        header("DPoP", mmDpop)
                    }
                    assertEquals(HttpStatusCode.BadRequest, mismatchedRedirectResp.status)
                    assertEquals(
                        "invalid_grant",
                        json.parseToJsonElement(mismatchedRedirectResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
                    )

                    // Mismatched explicit client_id -> invalid_grant.
                    val (mcCh, mcDn) = fetchChallenge(client)
                    val mcWa = buildWalletAttestation(walletA)
                    val mcPop = buildClientPop(walletA, mcCh)
                    val mcDpop = buildDPoP(walletA, "$issuerBase/token", mcDn)
                    val mismatchedClientResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "authorization_code")
                            append("code", authCode)
                            append("code_verifier", verifier)
                            append("redirect_uri", redirectUri)
                            append("client_id", "wrong-client")
                        },
                    ) {
                        header("OAuth-Client-Attestation", mcWa)
                        header("OAuth-Client-Attestation-PoP", mcPop)
                        header("DPoP", mcDpop)
                    }
                    assertEquals(HttpStatusCode.BadRequest, mismatchedClientResp.status)
                    assertEquals(
                        "invalid_grant",
                        json.parseToJsonElement(mismatchedClientResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
                    )

                    // Valid token exchange pins DPoP key despite PAR omitting DPoP.
                    val (okCh, okDn) = fetchChallenge(client)
                    val okWa = buildWalletAttestation(walletA)
                    val okPop = buildClientPop(walletA, okCh)
                    val okDpop = buildDPoP(walletA, "$issuerBase/token", okDn)
                    val okTokResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "authorization_code")
                            append("code", authCode)
                            append("code_verifier", verifier)
                            append("redirect_uri", redirectUri)
                        },
                    ) {
                        header("OAuth-Client-Attestation", okWa)
                        header("OAuth-Client-Attestation-PoP", okPop)
                        header("DPoP", okDpop)
                    }
                    assertEquals(HttpStatusCode.OK, okTokResp.status)
                    val tokJson = json.parseToJsonElement(okTokResp.bodyAsText()).jsonObject
                    val accessToken = tokJson["access_token"]!!.jsonPrimitive.content
                    val refreshToken = tokJson["refresh_token"]!!.jsonPrimitive.content

                    // F2: Refresh with attacker DPoP key must be rejected.
                    val (rfBadCh, rfBadDn) = fetchChallenge(client)
                    val rfBadWa = buildWalletAttestation(walletA)
                    val rfBadPop = buildClientPop(walletA, rfBadCh)
                    val attackerDpop = buildJwt(
                        type = "dpop+jwt",
                        key = attackerDpopKey,
                        header = { put("jwk", attackerDpopKey.publicKey.toJwk()) },
                        expiresIn = 5.minutes,
                    ) {
                        put("htm", "POST")
                        put("htu", "$issuerBase/token")
                        put("jti", UUID.randomUUID().toString())
                        put("nonce", rfBadDn)
                    }
                    val badRefreshResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "refresh_token")
                            append("refresh_token", refreshToken)
                        },
                    ) {
                        header("OAuth-Client-Attestation", rfBadWa)
                        header("OAuth-Client-Attestation-PoP", rfBadPop)
                        header("DPoP", attackerDpop)
                    }
                    assertEquals(HttpStatusCode.BadRequest, badRefreshResp.status)

                    // F2: Refresh with pinned DPoP key succeeds.
                    val (rfOkCh, rfOkDn) = fetchChallenge(client)
                    val rfOkWa = buildWalletAttestation(walletA)
                    val rfOkPop = buildClientPop(walletA, rfOkCh)
                    val rfOkDpop = buildDPoP(walletA, "$issuerBase/token", rfOkDn)
                    val okRefreshResp = client.submitForm(
                        url = "/issuer/token",
                        formParameters = Parameters.build {
                            append("grant_type", "refresh_token")
                            append("refresh_token", refreshToken)
                        },
                    ) {
                        header("OAuth-Client-Attestation", rfOkWa)
                        header("OAuth-Client-Attestation-PoP", rfOkPop)
                        header("DPoP", rfOkDpop)
                    }
                    assertEquals(HttpStatusCode.OK, okRefreshResp.status)

                    val signedByHolderCert = assertF4JwtProofHeaderRejections(client, service, walletA, accessToken)

                    // F4: DPoP with x5c rejected.
                    val (dxCh, dxDn) = fetchChallenge(client)
                    val dxWa = buildWalletAttestation(walletA)
                    val dxPop = buildClientPop(walletA, dxCh)
                    val dpopWithX5c = buildJwt(
                        type = "dpop+jwt",
                        key = walletA.dpopKey,
                        header = {
                            put("jwk", walletA.dpopKey.publicKey.toJwk())
                            putJsonArray("x5c") { add(signedByHolderCert.encoded.toByteArray().let { ByteString(it).toBase64Url() }) }
                        },
                        expiresIn = 5.minutes,
                    ) {
                        put("htm", "POST")
                        put("htu", "$issuerBase/par")
                        put("jti", UUID.randomUUID().toString())
                        put("nonce", dxDn)
                    }
                    val dxResp = client.submitForm(
                        url = "/issuer/par",
                        formParameters = Parameters.build {
                            append("client_id", walletA.clientId)
                            append("response_type", "code")
                            append("code_challenge", codeChallenge)
                            append("code_challenge_method", "S256")
                            append("redirect_uri", redirectUri)
                            append("scope", "mDL")
                        },
                    ) {
                        header("OAuth-Client-Attestation", dxWa)
                        header("OAuth-Client-Attestation-PoP", dxPop)
                        header("DPoP", dpopWithX5c)
                    }
                    assertEquals(HttpStatusCode.BadRequest, dxResp.status)
                }
            } finally {
                keys.close()
            }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun reloadedKeysFromPersistedSqliteServeMetadataAndMintMdocAndSdJwt() = runTest {
        val dir = Files.createTempDirectory("issuer-restart-test")
        val dbPath = dir.resolve("issuer.db").toString()
        try {
            // Boot 1: generate and persist IACA + DS keys into SQLite.
            val storage1 = openIssuerDatabase(dbPath)
            val keys1 = IssuerKeyService.create(storage1, issuerBaseUrl = issuerBase)
            try {
                assertEquals(Algorithm.ESP256, keys1.getDsSigningKey().algorithm)
                assertEquals(Algorithm.ESP384.name, keys1.iacaSummary.algorithm)
            } finally {
                keys1.close()
            }

            // Boot 2: reload persisted keys from the exact same SQLite database.
            val storage2 = openIssuerDatabase(dbPath)
            val keys2 = IssuerKeyService.create(storage2, issuerBaseUrl = issuerBase)
            try {
                val reloadedDsKey = keys2.getDsSigningKey()
                assertEquals(Algorithm.ESP256, reloadedDsKey.algorithm)
                assertEquals(Algorithm.ESP384.name, keys2.iacaSummary.algorithm)

                val wallets = TrustedWalletStore.create(storage2)
                val sor = SystemOfRecordStore.create(storage2)
                val sessions = IssuanceSessionStore.create(storage2)
                val nonces = IssuerNonceStore()
                val registry = ToolsCredentialFactoryRegistry()
                val service = OpenId4VciService(issuerBase, keys2, wallets, sor, sessions, nonces, registry = registry)

                testApplication {
                    application {
                        routing {
                            configureIssuerEndpoints(service)
                        }
                    }
                    for (path in listOf(
                        "/.well-known/openid-credential-issuer/issuer",
                        "/issuer/.well-known/openid-credential-issuer",
                    )) {
                        val resp = client.get(path)
                        assertEquals(HttpStatusCode.OK, resp.status, "GET $path failed: ${resp.bodyAsText()}")
                        val metadata = json.parseToJsonElement(resp.bodyAsText()).jsonObject
                        val configs = metadata["credential_configurations_supported"]!!.jsonObject
                        assertEquals(10, configs.size)
                        assertTrue(configs.containsKey("photo_id"))
                        assertTrue(configs.containsKey("loyalty"))
                        assertFalse(configs.containsKey("utopia_naturalization"))
                        assertFalse(configs.containsKey("utopia_wholesale"))

                        val mdlAlgs = configs["mDL"]!!.jsonObject["credential_signing_alg_values_supported"]!!.jsonArray
                            .map { it.jsonPrimitive.content.toInt() }.toSet()
                        for (expected in listOf(-7, -35, -36, -8, -9, -261, -19, -49, -56)) {
                            assertTrue(expected in mdlAlgs, "Missing mDL COSE alg $expected in $mdlAlgs")
                        }
                        for (forbiddenRsa in listOf(-257, -258, -259, -37, -38, -39)) {
                            assertFalse(forbiddenRsa in mdlAlgs, "RSA COSE alg $forbiddenRsa must not be advertised for mDL")
                        }

                        val pidSdJwtAlgs = configs["pid_sd_jwt"]!!.jsonObject["credential_signing_alg_values_supported"]!!.jsonArray
                            .map { it.jsonPrimitive.content }.toSet()
                        for (expected in listOf("ES256", "ESB256", "Ed25519", "RS256", "PS256", "ML-DSA-65", "ML-DSA-65-ES384")) {
                            assertTrue(expected in pidSdJwtAlgs, "Missing SD-JWT alg $expected in $pidSdJwtAlgs")
                        }
                    }
                }

                // Mint both an ISO mdoc and an SD-JWT VC using the reloaded DS signing key.
                val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
                val deviceKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
                val now = Clock.System.now()
                for (configId in listOf("mDL", "pid_sd_jwt")) {
                    val factory = assertNotNull(registry.byId[configId])
                    val baseDraft = factory.buildDraft(erika, systemOfRecordStore = sor, now = now)
                    val resolved = validateAndResolveDraft(
                        baseDraft = baseDraft,
                        submittedDraft = baseDraft,
                        systemOfRecordStore = sor,
                        now = now,
                        recomputeDerivedAge = factory::recomputeDerivedAge,
                    )
                    val minted = factory.mint(
                        resolvedDraft = resolved,
                        signingKey = reloadedDsKey,
                        issuerBaseUrl = issuerBase,
                        authenticationKey = deviceKey,
                        now = now,
                    )
                    assertTrue(minted.credential.isNotBlank(), "Empty credential for $configId")
                }
            } finally {
                keys2.close()
            }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun preAuthOfferEndToEndWithCustomPqMdocAndRsaSdJwtCryptoOptions() = withEnv { keys, wallets, sor, service, _ ->
        val wallet = createWalletKeys("Crypto Wallet", "crypto-wallet-client")
        val certPem = wallet.walletAttKey.certChain.certificates.first().toPem()
        wallets.addWallet(wallet.name, certPem, certPem)

        val storage = EphemeralStorage()
        val secureArea: SecureArea = SoftwareSecureArea.create(storage)
        val secureAreaProvider = SecureAreaProvider(Dispatchers.Default) { secureArea }
        val clientPrefs = OpenID4VCIClientPreferences(
            clientId = wallet.clientId,
            redirectUrl = "https://wallet.example/redirect",
            locales = listOf("en-US"),
            signingAlgorithms = listOf(Algorithm.ESP256, Algorithm.ES256),
        )
        val backend = OpenID4VCILocalBackend(
            clientAssertionKey = wallet.walletAttKey,
            attestationKey = wallet.walletAttKey,
            clientId = wallet.clientId,
            walletName = wallet.name,
            walletLink = "https://wallet.example",
        )
        val now = Clock.System.now()
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
        val registry = ToolsCredentialFactoryRegistry()

        testApplication {
            externalServices {
                hosts("https://tools.multipaz.org") {
                    routing { configureIssuerEndpoints(service) }
                }
            }
            application { routing { configureIssuerEndpoints(service) } }

            val env = object : BackendEnvironment {
                override fun <T : Any> getInterface(clazz: KClass<T>): T? = when (clazz) {
                    HttpClient::class -> clazz.cast(client)
                    OpenID4VCIBackend::class -> clazz.cast(backend)
                    OpenID4VCIClientPreferences::class -> clazz.cast(clientPrefs)
                    SecureAreaProvider::class -> clazz.cast(secureAreaProvider)
                    else -> null
                }
            }

            withContext(env) {
                // 1. mDL with ML-DSA-65 IACA + ML-DSA-65 DS + SHA-512.
                val mdlBase = registry.byId.getValue("mDL").buildDraft(erika, sor, now)
                val mdlOffer = service.createPreauthorizedOffer(
                    PreauthorizedOfferRequestDto(
                        configurationId = "mDL",
                        identityId = erika.id,
                        txKind = "n4",
                        draft = mdlBase.copy(
                            cryptoOptions = CredentialCryptoOptionsDto(
                                profiles = listOf(
                                    CredentialSigningProfileDto(
                                        iacaRoot = "mldsa65",
                                        issuerSigningAlgorithm = "ML_DSA_65",
                                        digestAlgorithm = "SHA512",
                                        coseAlgStyle = "fully_specified",
                                    )
                                )
                            )
                        ),
                    )
                )
                val mdlClient = OpenID4VCI.createClientFromOffer(mdlOffer.offerUri, clientPrefs)
                val mdlTx = assertIs<AuthorizationChallenge.SecretText>(mdlClient.getAuthorizationChallenges().single())
                mdlClient.authorize(AuthorizationResponse.SecretText(mdlTx.id, assertNotNull(mdlOffer.txCode)))
                val mdlNonce = mdlClient.getKeyBindingChallenge()
                val mdlKeyInfo = secureArea.createKey(
                    alias = "pq-mdl-key",
                    createKeySettings = CreateKeySettings(nonce = ByteString(mdlNonce.encodeToByteArray())),
                )
                val mdlCred = mdlClient.obtainCredentials(
                    KeyBindingInfo.Attestation(listOf(CredentialKeyAttestation("pq-mdl-key", mdlKeyInfo.attestation)))
                ).certifications.single().issuerData.toBase64Url()
                val issuerSigned = Cbor.decode(mdlCred.fromBase64Url()) as CborMap
                val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
                assertEquals(
                    Algorithm.ML_DSA_65.coseAlgorithmIdentifier,
                    issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]!!.asNumber.toInt(),
                )
                val dsCert = issuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!
                    .asX509CertChain.certificates.first()
                dsCert.verify(keys.getIacaCert(IacaRootProfile.ML_DSA_65).publicKey)
                Cose.coseSign1Check(dsCert.publicKey, null, issuerAuth, Algorithm.ML_DSA_65)
                val mso = MobileSecurityObject.fromDataItem(Cbor.decode(issuerAuth.payload!!).asTaggedEncodedCbor)
                assertEquals(Algorithm.SHA512, mso.digestAlgorithm)

                // 2. pid_sd_jwt with P-384 IACA + RSA-2048 (RS256) DS + SHA-384.
                val sdBase = registry.byId.getValue("pid_sd_jwt").buildDraft(erika, sor, now)
                val sdOffer = service.createPreauthorizedOffer(
                    PreauthorizedOfferRequestDto(
                        configurationId = "pid_sd_jwt",
                        identityId = erika.id,
                        txKind = "n4",
                        draft = sdBase.copy(
                            cryptoOptions = CredentialCryptoOptionsDto(
                                profiles = listOf(
                                    CredentialSigningProfileDto(
                                        iacaRoot = "p384",
                                        issuerSigningAlgorithm = "RS256_2048",
                                        digestAlgorithm = "SHA384",
                                        coseAlgStyle = "fully_specified",
                                    )
                                )
                            )
                        ),
                    )
                )
                val sdClient = OpenID4VCI.createClientFromOffer(sdOffer.offerUri, clientPrefs)
                val sdTx = assertIs<AuthorizationChallenge.SecretText>(sdClient.getAuthorizationChallenges().single())
                sdClient.authorize(AuthorizationResponse.SecretText(sdTx.id, assertNotNull(sdOffer.txCode)))
                val sdNonce = sdClient.getKeyBindingChallenge()
                val sdKeyInfo = secureArea.createKey(
                    alias = "rsa-sd-key",
                    createKeySettings = CreateKeySettings(nonce = ByteString(sdNonce.encodeToByteArray())),
                )
                val sdCompact = sdClient.obtainCredentials(
                    KeyBindingInfo.Attestation(listOf(CredentialKeyAttestation("rsa-sd-key", sdKeyInfo.attestation)))
                ).certifications.single().issuerData.toByteArray().decodeToString()
                val sdJwt = SdJwt.fromCompactSerialization(sdCompact)
                assertEquals("RS256", sdJwt.jwtHeader["alg"]!!.jsonPrimitive.content)
                assertEquals("sha-384", sdJwt.jwtBody["_sd_alg"]!!.jsonPrimitive.content)
                val sdDsCert = sdJwt.x5c!!.certificates.first()
                sdDsCert.verify(keys.getIacaCert(IacaRootProfile.P384).publicKey)
                sdJwt.verify(sdDsCert.publicKey)
            }
        }
    }

    @Test
    fun multiProfileBatchRoundRobinAndMsoRefreshPreservesCustomClaimsAndAlgorithms() = runTest {
        var nowInstant = Instant.fromEpochSeconds(Clock.System.now().epochSeconds, 0)
        val mutableClock = object : Clock {
            override fun now(): Instant = nowInstant
        }
        val dir = Files.createTempDirectory("multipaz-refresh-test")
        val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase, clock = mutableClock)
        val wallets = TrustedWalletStore.create(storage, clock = mutableClock)
        val sor = SystemOfRecordStore.create(storage, clock = mutableClock)
        val sessions = IssuanceSessionStore.create(
            storage = storage,
            clock = mutableClock,
            maxPreAuthSessions = 3,
        )
        val nonces = IssuerNonceStore(clock = mutableClock)
        val registry = ToolsCredentialFactoryRegistry()
        val service = OpenId4VciService(issuerBase, keys, wallets, sor, sessions, nonces, registry = registry, clock = mutableClock)

        try {
            val wallet = createWalletKeys("Refresh Wallet", "refresh-wallet-client")
            val walletCertPem = wallet.walletAttKey.certChain.certificates.first().toPem()
            val keyAttCertPem = wallet.keyAttKey.certChain.certificates.first().toPem()
            wallets.addWallet(wallet.name, walletCertPem, keyAttCertPem)

            suspend fun buildTimedWalletAtt(): String = buildJwt(
                type = "oauth-client-attestation+jwt",
                key = wallet.walletAttKey,
                creationTime = nowInstant,
                expiresIn = 5.minutes,
            ) {
                put("iss", wallet.walletAttKey.subject)
                put("sub", wallet.clientId)
                putJsonObject("cnf") { put("jwk", wallet.clientPopKey.publicKey.toJwk()) }
            }

            suspend fun buildTimedPop(challenge: String): String = buildJwt(
                type = "oauth-client-attestation-pop+jwt",
                key = wallet.clientPopKey,
                creationTime = nowInstant,
                expiresIn = 5.minutes,
            ) {
                put("iss", wallet.clientId)
                put("aud", issuerBase)
                put("jti", UUID.randomUUID().toString())
                put("challenge", challenge)
            }

            suspend fun buildTimedDPoP(htu: String, nonce: String?, accessToken: String? = null): String = buildJwt(
                type = "dpop+jwt",
                key = wallet.dpopKey,
                header = { put("jwk", wallet.dpopKey.publicKey.toJwk()) },
                creationTime = nowInstant,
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

            suspend fun buildTimedKeyAtt(cNonce: String, devicePub: org.multipaz.crypto.PublicKey): String = buildJwt(
                type = "key-attestation+jwt",
                key = wallet.keyAttKey,
                creationTime = nowInstant,
                expiresIn = 5.minutes,
            ) {
                put("nonce", cNonce)
                putJsonArray("attested_keys") { add(devicePub.toJwk()) }
            }

            val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
            val mdlBase = registry.byId.getValue("mDL").buildDraft(erika, sor, nowInstant)
            val customDraft = mdlBase.copy(
                groups = mdlBase.groups.map { g ->
                    g.copy(fields = g.fields.map { f ->
                        when (f.id) {
                            "family_name" -> f.copy(value = "RefreshedCustom")
                            "document_number" -> f.copy(value = "DL-KEEP-9999")
                            else -> f
                        }
                    })
                },
                cryptoOptions = CredentialCryptoOptionsDto(
                    profiles = listOf(
                        CredentialSigningProfileDto(
                            iacaRoot = "p384",
                            issuerSigningAlgorithm = "ESP256",
                            digestAlgorithm = "SHA256",
                            coseAlgStyle = "legacy",
                        ),
                        CredentialSigningProfileDto(
                            iacaRoot = "mldsa65",
                            issuerSigningAlgorithm = "ML_DSA_65",
                            digestAlgorithm = "SHA512",
                            coseAlgStyle = "fully_specified",
                        ),
                    )
                ),
            )
            val offer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(
                    configurationId = "mDL",
                    identityId = erika.id,
                    txKind = "n4",
                    draft = customDraft,
                )
            )
            val offerJsonStr = URLDecoder.decode(
                URI(offer.offerUri).rawQuery.substringAfter("credential_offer="),
                Charsets.UTF_8,
            )
            val preAuthCode = json.parseToJsonElement(offerJsonStr).jsonObject["grants"]!!
                .jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!
                .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content

            testApplication {
                application { routing { configureIssuerEndpoints(service) } }

                suspend fun verifyMdoc(
                    credB64: String,
                    expectedAlg: Algorithm,
                    expectedDigest: Algorithm,
                    expectedRoot: IacaRootProfile,
                    expectedValidFrom: Instant,
                ) {
                    assertEquals("RefreshedCustom", extractMdocElement(credB64, "org.iso.18013.5.1", "family_name"))
                    assertEquals("DL-KEEP-9999", extractMdocElement(credB64, "org.iso.18013.5.1", "document_number"))
                    val issuerSigned = Cbor.decode(credB64.fromBase64Url()) as CborMap
                    val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
                    assertEquals(
                        expectedAlg.coseAlgorithmIdentifier,
                        issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]!!.asNumber.toInt(),
                    )
                    val dsCert = issuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!
                        .asX509CertChain.certificates.first()
                    dsCert.verify(keys.getIacaCert(expectedRoot).publicKey)
                    Cose.coseSign1Check(dsCert.publicKey, null, issuerAuth, expectedAlg)
                    val mso = MobileSecurityObject.fromDataItem(Cbor.decode(issuerAuth.payload!!).asTaggedEncodedCbor)
                    assertEquals(expectedDigest, mso.digestAlgorithm)
                    assertEquals(expectedValidFrom, mso.validFrom)
                    assertEquals(expectedValidFrom + 30.days, mso.validUntil)
                }

                // 1. Exchange pre-authorized_code for access_token + refresh_token.
                val (ch1, dn1) = fetchChallenge(client)
                val wa1 = buildTimedWalletAtt()
                val pop1 = buildTimedPop(ch1)
                val dpop1 = buildTimedDPoP("$issuerBase/token", dn1)
                val tokResp1 = client.submitForm(
                    url = "/issuer/token",
                    formParameters = Parameters.build {
                        append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                        append("pre-authorized_code", preAuthCode)
                        append("tx_code", assertNotNull(offer.txCode))
                    },
                ) {
                    header("OAuth-Client-Attestation", wa1)
                    header("OAuth-Client-Attestation-PoP", pop1)
                    header("DPoP", dpop1)
                }
                assertEquals(HttpStatusCode.OK, tokResp1.status, tokResp1.bodyAsText())
                val tok1 = json.parseToJsonElement(tokResp1.bodyAsText()).jsonObject
                val accessToken1 = tok1["access_token"]!!.jsonPrimitive.content
                val refreshToken1 = tok1["refresh_token"]!!.jsonPrimitive.content

                // 2. Obtain batch of 4 credentials -> round-robin ES256 (-7), ML-DSA-65 (-49), ES256 (-7), ML-DSA-65 (-49).
                val (cNonce1, rsDn1) = fetchCNonce(client)
                val keyAtts1 = (0 until 4).map {
                    buildTimedKeyAtt(cNonce1, Crypto.createEcPrivateKey(EcCurve.P256).publicKey)
                }
                val credResp1 = client.post("/issuer/credential") {
                    header("Authorization", "DPoP $accessToken1")
                    header("DPoP", buildTimedDPoP("$issuerBase/credential", rsDn1, accessToken1))
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("credential_configuration_id", "mDL")
                            putJsonObject("proofs") { putJsonArray("attestation") { keyAtts1.forEach { add(it) } } }
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.OK, credResp1.status, credResp1.bodyAsText())
                val creds1 = json.parseToJsonElement(credResp1.bodyAsText()).jsonObject["credentials"]!!
                    .jsonArray.map { it.jsonObject["credential"]!!.jsonPrimitive.content }
                assertEquals(4, creds1.size)
                val t0 = nowInstant
                verifyMdoc(creds1[0], Algorithm.ES256, Algorithm.SHA256, IacaRootProfile.P384, t0)
                verifyMdoc(creds1[1], Algorithm.ML_DSA_65, Algorithm.SHA512, IacaRootProfile.ML_DSA_65, t0)
                verifyMdoc(creds1[2], Algorithm.ES256, Algorithm.SHA256, IacaRootProfile.P384, t0)
                verifyMdoc(creds1[3], Algorithm.ML_DSA_65, Algorithm.SHA512, IacaRootProfile.ML_DSA_65, t0)

                // 3. Flood 5 unredeemed pre-auth offers (> maxPreAuthSessions=3) — redeemed session MUST survive!
                repeat(5) {
                    service.createPreauthorizedOffer(
                        PreauthorizedOfferRequestDto(configurationId = "mDL", identityId = erika.id)
                    )
                }

                // 4. Advance clock by 25 days (past old 7-day limit, inside 365-day TTL) and refresh MSOs!
                nowInstant += 25.days
                val (ch2, dn2) = fetchChallenge(client)
                val wa2 = buildTimedWalletAtt()
                val pop2 = buildTimedPop(ch2)
                val dpop2 = buildTimedDPoP("$issuerBase/token", dn2)
                val tokResp2 = client.submitForm(
                    url = "/issuer/token",
                    formParameters = Parameters.build {
                        append("grant_type", "refresh_token")
                        append("refresh_token", refreshToken1)
                    },
                ) {
                    header("OAuth-Client-Attestation", wa2)
                    header("OAuth-Client-Attestation-PoP", pop2)
                    header("DPoP", dpop2)
                }
                assertEquals(HttpStatusCode.OK, tokResp2.status, tokResp2.bodyAsText())
                val accessToken2 = json.parseToJsonElement(tokResp2.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content

                val (cNonce2, rsDn2) = fetchCNonce(client)
                val keyAtts2 = (0 until 2).map {
                    buildTimedKeyAtt(cNonce2, Crypto.createEcPrivateKey(EcCurve.P256).publicKey)
                }
                val credResp2 = client.post("/issuer/credential") {
                    header("Authorization", "DPoP $accessToken2")
                    header("DPoP", buildTimedDPoP("$issuerBase/credential", rsDn2, accessToken2))
                    contentType(ContentType.Application.Json)
                    setBody(
                        buildJsonObject {
                            put("credential_configuration_id", "mDL")
                            putJsonObject("proofs") { putJsonArray("attestation") { keyAtts2.forEach { add(it) } } }
                        }.toString()
                    )
                }
                assertEquals(HttpStatusCode.OK, credResp2.status, credResp2.bodyAsText())
                val creds2 = json.parseToJsonElement(credResp2.bodyAsText()).jsonObject["credentials"]!!
                    .jsonArray.map { it.jsonObject["credential"]!!.jsonPrimitive.content }
                assertEquals(2, creds2.size)
                verifyMdoc(creds2[0], Algorithm.ES256, Algorithm.SHA256, IacaRootProfile.P384, nowInstant)
                verifyMdoc(creds2[1], Algorithm.ML_DSA_65, Algorithm.SHA512, IacaRootProfile.ML_DSA_65, nowInstant)
            }
        } finally {
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun defaultBundledMultipazTestAppWalletCompletesPreAuthIssuance() = withEnv { keys, wallets, _, service, _ ->
        assertTrue(wallets.listWallets().any { it.name == "Multipaz Test App" })

        val storage = EphemeralStorage()
        val secureArea: SecureArea = SoftwareSecureArea.create(storage)
        val secureAreaProvider = SecureAreaProvider(Dispatchers.Default) { secureArea }
        val clientId = "urn:uuid:418745b8-78a3-4810-88df-7898aff3ffb4"
        val clientPrefs = OpenID4VCIClientPreferences(
            clientId = clientId,
            redirectUrl = "https://tools.multipaz.org/redirect",
            locales = listOf("en-US"),
            signingAlgorithms = listOf(Algorithm.ESP256, Algorithm.ESP384, Algorithm.ESP512),
        )
        val backend = OpenID4VCILocalBackend(
            clientAssertionKey = AsymmetricKey.parseExplicit(
                """
                {
                    "kty": "EC",
                    "alg": "ES256",
                    "kid": "895b72b9-0808-4fcc-bb19-960d14a9e28f",
                    "crv": "P-256",
                    "x": "nSmAFnZx-SqgTEyqqOSmZyLESdbiSUIYlRlLLoWy5uc",
                    "y": "FN1qcif7nyVX1MHN_YSbo7o7RgG2kPJUjg27YX6AKsQ",
                    "d": "TdQhxDqbAUpzMJN5XXQqLea7-6LvQu2GFKzj5QmFDCw"
                }
                """.trimIndent()
            ),
            attestationKey = AsymmetricKey.parseExplicit(
                """
                {
                    "kty": "EC",
                    "alg": "ES256",
                    "crv": "P-256",
                    "x": "CoLFZ9sJfTqax-GarKIyw7_fX8-L446AoCTSHKJnZGs",
                    "y": "ALEJB1_YQMO_0qSFQb3urFTxRfANN8-MSeWLHYU7MVI",
                    "d": "nJXw7FqLff14yQLBEAwu70mu1gzlfOONh9UuealdsVM",
                    "x5c": [
                        "MIIBtDCCATugAwIBAgIJAPosC/l8rotwMAoGCCqGSM49BAMCMDgxNjA0BgNVBAMTLXVybjp1dWlkOjYwZjhjMTE3LWI2OTItNGRlOC04ZjdmLTYzNmZmODUyYmFhNjAeFw0yNTA5MzAwMjUxNDRaFw0zNTA5MjgwMjUxNDRaMDgxNjA0BgNVBAMMLXVybjp1dWlkOjRjNDY0NzJiLTdlYjItNDRiNi04NTNhLWY3ZGZlMTEzYzU3NTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAqCxWfbCX06msfhmqyiMsO/31/Pi+OOgKAk0hyiZ2RrALEJB1/YQMO/0qSFQb3urFTxRfANN8+MSeWLHYU7MVKjLjAsMB8GA1UdIwQYMBaAFPqAK5EjiQbxFAeWt//DCaWtC57aMAkGA1UdEwQCMAAwCgYIKoZIzj0EAwIDZwAwZAIwfDEviit5J188zK5qKjkzFWkPy3ljshUg650p2kNuQq7CiQvbKyVDIlCGgOhMZyy+AjBm6ehDicFMPVBEHLUEiXO4cHw7Ed6dFpPm/6GknWcADhax62KN1tIzExo6T1l06G4=",
                        "MIIBxTCCAUugAwIBAgIJAOQTL9qcQopZMAoGCCqGSM49BAMDMDgxNjA0BgNVBAMTLXVybjp1dWlkOjYwZjhjMTE3LWI2OTItNGRlOC04ZjdmLTYzNmZmODUyYmFhNjAeFw0yNDA5MjMyMjUxMzFaFw0zNDA5MjMyMjUxMzFaMDgxNjA0BgNVBAMTLXVybjp1dWlkOjYwZjhjMTE3LWI2OTItNGRlOC04ZjdmLTYzNmZmODUyYmFhNjB2MBAGByqGSM49AgEGBSuBBAAiA2IABN4D7fpNMAv4EtxyschbITpZ6iNH90rGapa6YEO/uhKnC6VpPt5RUrJyhbvwAs0edCPthRfIZwfwl5GSEOS0mKGCXzWdRv4GGX/Y0m7EYypox+tzfnRTmoVX3v6OxQiapKMhMB8wHQYDVR0OBBYEFPqAK5EjiQbxFAeWt//DCaWtC57aMAoGCCqGSM49BAMDA2gAMGUCMEO01fJKCy+iOTpaVp9LfO7jiXcXksn2BA22reiR9ahDRdGNCrH1E3Q2umQAssSQbQIxAIz1FTHbZPcEbA5uE5lCZlRG/DQxlZhk/rZrkPyXFhqEgfMnQ45IJ6f8Utlg+4Wiiw=="
                    ]
                }
                """.trimIndent()
            ),
            clientId = clientId,
            walletName = "Multipaz TestApp",
            walletLink = "https://apps.multipaz.org",
        )

        testApplication {
            externalServices {
                hosts("https://tools.multipaz.org") {
                    routing { configureIssuerEndpoints(service) }
                }
            }
            application {
                routing { configureIssuerEndpoints(service) }
            }
            val env = object : BackendEnvironment {
                override fun <T : Any> getInterface(clazz: KClass<T>): T? = when (clazz) {
                    HttpClient::class -> clazz.cast(client)
                    OpenID4VCIBackend::class -> clazz.cast(backend)
                    OpenID4VCIClientPreferences::class -> clazz.cast(clientPrefs)
                    SecureAreaProvider::class -> clazz.cast(secureAreaProvider)
                    else -> null
                }
            }

            withContext(env) {
                val offer = service.createPreauthorizedOffer(
                    PreauthorizedOfferRequestDto(
                        configurationId = "mDL",
                        identityId = "erika_mustermann",
                        txKind = "none",
                    )
                )
                val vciClient = OpenID4VCI.createClientFromOffer(offer.offerUri, clientPrefs)
                assertTrue(vciClient.getAuthorizationChallenges().isEmpty())

                val cNonce = vciClient.getKeyBindingChallenge()
                val keyInfo = secureArea.createKey(
                    alias = "testapp-mdl-key",
                    createKeySettings = CreateKeySettings(nonce = ByteString(cNonce.encodeToByteArray())),
                )
                val credResult = vciClient.obtainCredentials(
                    KeyBindingInfo.Attestation(
                        listOf(CredentialKeyAttestation("testapp-mdl-key", keyInfo.attestation))
                    )
                )
                val minted = credResult.certifications.single().issuerData.toBase64Url()
                assertEquals("Mustermann", extractMdocElement(minted, "org.iso.18013.5.1", "family_name"))
                val issuerSigned = Cbor.decode(minted.fromBase64Url()) as CborMap
                val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
                val dsCert = issuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!
                    .asX509CertChain.certificates.first()
                dsCert.verify(keys.iacaCert.publicKey)
                Cose.coseSign1Check(dsCert.publicKey, null, issuerAuth, Algorithm.ES256)
            }
        }
    }

    @Test
    fun photoIdPreAuthEndToEndIssuanceWithCustomCardArtAndCborBirthDate() = withEnv { keys, wallets, _, service, _ ->
        assertTrue(wallets.listWallets().any { it.name == "Multipaz Test App" })

        val storage = EphemeralStorage()
        val secureArea: SecureArea = SoftwareSecureArea.create(storage)
        val secureAreaProvider = SecureAreaProvider(Dispatchers.Default) { secureArea }
        val clientId = "urn:uuid:418745b8-78a3-4810-88df-7898aff3ffb4"
        val clientPrefs = OpenID4VCIClientPreferences(
            clientId = clientId,
            redirectUrl = "https://tools.multipaz.org/redirect",
            locales = listOf("en-US"),
            signingAlgorithms = listOf(Algorithm.ESP256, Algorithm.ESP384, Algorithm.ESP512),
        )
        val backend = OpenID4VCILocalBackend(
            clientAssertionKey = AsymmetricKey.parseExplicit(
                """
                {
                    "kty": "EC",
                    "alg": "ES256",
                    "kid": "895b72b9-0808-4fcc-bb19-960d14a9e28f",
                    "crv": "P-256",
                    "x": "nSmAFnZx-SqgTEyqqOSmZyLESdbiSUIYlRlLLoWy5uc",
                    "y": "FN1qcif7nyVX1MHN_YSbo7o7RgG2kPJUjg27YX6AKsQ",
                    "d": "TdQhxDqbAUpzMJN5XXQqLea7-6LvQu2GFKzj5QmFDCw"
                }
                """.trimIndent()
            ),
            attestationKey = AsymmetricKey.parseExplicit(
                """
                {
                    "kty": "EC",
                    "alg": "ES256",
                    "crv": "P-256",
                    "x": "CoLFZ9sJfTqax-GarKIyw7_fX8-L446AoCTSHKJnZGs",
                    "y": "ALEJB1_YQMO_0qSFQb3urFTxRfANN8-MSeWLHYU7MVI",
                    "d": "nJXw7FqLff14yQLBEAwu70mu1gzlfOONh9UuealdsVM",
                    "x5c": [
                        "MIIBtDCCATugAwIBAgIJAPosC/l8rotwMAoGCCqGSM49BAMCMDgxNjA0BgNVBAMTLXVybjp1dWlkOjYwZjhjMTE3LWI2OTItNGRlOC04ZjdmLTYzNmZmODUyYmFhNjAeFw0yNTA5MzAwMjUxNDRaFw0zNTA5MjgwMjUxNDRaMDgxNjA0BgNVBAMMLXVybjp1dWlkOjRjNDY0NzJiLTdlYjItNDRiNi04NTNhLWY3ZGZlMTEzYzU3NTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAqCxWfbCX06msfhmqyiMsO/31/Pi+OOgKAk0hyiZ2RrALEJB1/YQMO/0qSFQb3urFTxRfANN8+MSeWLHYU7MVKjLjAsMB8GA1UdIwQYMBaAFPqAK5EjiQbxFAeWt//DCaWtC57aMAkGA1UdEwQCMAAwCgYIKoZIzj0EAwIDZwAwZAIwfDEviit5J188zK5qKjkzFWkPy3ljshUg650p2kNuQq7CiQvbKyVDIlCGgOhMZyy+AjBm6ehDicFMPVBEHLUEiXO4cHw7Ed6dFpPm/6GknWcADhax62KN1tIzExo6T1l06G4=",
                        "MIIBxTCCAUugAwIBAgIJAOQTL9qcQopZMAoGCCqGSM49BAMDMDgxNjA0BgNVBAMTLXVybjp1dWlkOjYwZjhjMTE3LWI2OTItNGRlOC04ZjdmLTYzNmZmODUyYmFhNjAeFw0yNDA5MjMyMjUxMzFaFw0zNDA5MjMyMjUxMzFaMDgxNjA0BgNVBAMTLXVybjp1dWlkOjYwZjhjMTE3LWI2OTItNGRlOC04ZjdmLTYzNmZmODUyYmFhNjB2MBAGByqGSM49AgEGBSuBBAAiA2IABN4D7fpNMAv4EtxyschbITpZ6iNH90rGapa6YEO/uhKnC6VpPt5RUrJyhbvwAs0edCPthRfIZwfwl5GSEOS0mKGCXzWdRv4GGX/Y0m7EYypox+tzfnRTmoVX3v6OxQiapKMhMB8wHQYDVR0OBBYEFPqAK5EjiQbxFAeWt//DCaWtC57aMAoGCCqGSM49BAMDA2gAMGUCMEO01fJKCy+iOTpaVp9LfO7jiXcXksn2BA22reiR9ahDRdGNCrH1E3Q2umQAssSQbQIxAIz1FTHbZPcEbA5uE5lCZlRG/DQxlZhk/rZrkPyXFhqEgfMnQ45IJ6f8Utlg+4Wiiw=="
                    ]
                }
                """.trimIndent()
            ),
            clientId = clientId,
            walletName = "Multipaz TestApp",
            walletLink = "https://apps.multipaz.org",
        )

        testApplication {
            externalServices {
                hosts("https://tools.multipaz.org") {
                    routing { configureIssuerEndpoints(service) }
                }
            }
            application {
                routing { configureIssuerEndpoints(service) }
            }
            val env = object : BackendEnvironment {
                override fun <T : Any> getInterface(clazz: KClass<T>): T? = when (clazz) {
                    HttpClient::class -> clazz.cast(client)
                    OpenID4VCIBackend::class -> clazz.cast(backend)
                    OpenID4VCIClientPreferences::class -> clazz.cast(clientPrefs)
                    SecureAreaProvider::class -> clazz.cast(secureAreaProvider)
                    else -> null
                }
            }

            withContext(env) {
                assertEquals(HttpStatusCode.OK, client.get("/issuer/assets/card-photoid.jpg").status)

                val offer = service.createPreauthorizedOffer(
                    PreauthorizedOfferRequestDto(
                        configurationId = "photo_id",
                        identityId = "erika_mustermann",
                        txKind = "none",
                    )
                )
                val vciClient = OpenID4VCI.createClientFromOffer(offer.offerUri, clientPrefs)
                assertTrue(vciClient.getAuthorizationChallenges().isEmpty())

                val cNonce = vciClient.getKeyBindingChallenge()
                val keyInfo = secureArea.createKey(
                    alias = "testapp-photoid-key",
                    createKeySettings = CreateKeySettings(nonce = ByteString(cNonce.encodeToByteArray())),
                )
                val credResult = vciClient.obtainCredentials(
                    KeyBindingInfo.Attestation(
                        listOf(CredentialKeyAttestation("testapp-photoid-key", keyInfo.attestation))
                    )
                )
                val display = assertNotNull(credResult.display)
                assertEquals("Erika's Photo ID", display.text)
                val logo = assertNotNull(display.logo)
                assertTrue(logo.size > 10_000)
                val staticLogo = OpenId4VciEndToEndTest::class.java
                    .getResourceAsStream("/issuer/assets/card-photoid.jpg")!!.use { it.readAllBytes() }
                assertFalse(logo.toByteArray().contentEquals(staticLogo), "PhotoID card art must be personalized")

                val minted = credResult.certifications.single().issuerData.toBase64Url()
                val issuerSigned = Cbor.decode(minted.fromBase64Url()) as CborMap
                val nsMap = issuerSigned["nameSpaces"] as CborMap
                assertTrue(nsMap.hasKey(PhotoID.ISO_23220_2_NAMESPACE))
                assertTrue(nsMap.hasKey(PhotoID.PHOTO_ID_NAMESPACE))
                assertFalse(nsMap.hasKey(PhotoID.DATAGROUPS_NAMESPACE), "ICAO datagroups namespace must be omitted")

                val isoItems = nsMap[PhotoID.ISO_23220_2_NAMESPACE].asArray
                    .map { it.asTaggedEncodedCbor as CborMap }
                    .associate { it["elementIdentifier"].asTstr to it["elementValue"] }
                assertEquals("Republic of Utopia", isoItems.getValue("issuing_authority").asTstr)
                assertEquals("ZZ", isoItems.getValue("issuing_country").asTstr)
                val dobMap = assertIs<CborMap>(isoItems.getValue("birth_date"))
                val dobTagged = assertIs<Tagged>(dobMap["birth_date"])
                assertEquals(Tagged.FULL_DATE_STRING, dobTagged.tagNumber)
                assertTrue(dobTagged.asTagged.asTstr.matches(Regex("^\\d{4}-\\d{2}-\\d{2}$")))

                val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
                val dsCert = issuerAuth.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]!!
                    .asX509CertChain.certificates.first()
                dsCert.verify(keys.iacaCert.publicKey)
                Cose.coseSign1Check(dsCert.publicKey, null, issuerAuth, Algorithm.ES256)
            }
        }
    }

    @Test
    fun keyAuthorizationsPersistAcrossAuthCodePreAuthAndRefresh() = runTest {
        var nowInstant = Clock.System.now()
        val mutableClock = object : Clock {
            override fun now(): Instant = nowInstant
        }
        val dir = Files.createTempDirectory("multipaz-keyauth-e2e")
        val storage = openIssuerDatabase(dir.resolve("issuer.db").toString())
        val keys = IssuerKeyService.create(storage, issuerBaseUrl = issuerBase, clock = mutableClock)
        val wallets = TrustedWalletStore.create(storage, clock = mutableClock)
        val sor = SystemOfRecordStore.create(storage, clock = mutableClock)
        val sessions = IssuanceSessionStore.create(storage = storage, clock = mutableClock)
        val nonces = IssuerNonceStore(clock = mutableClock)
        val registry = ToolsCredentialFactoryRegistry()
        val service = OpenId4VciService(issuerBase, keys, wallets, sor, sessions, nonces, registry = registry, clock = mutableClock)

        try {
            val wallet = createWalletKeys("KeyAuth Wallet", "keyauth-wallet-client")
            wallets.addWallet(
                wallet.name,
                wallet.walletAttKey.certChain.certificates.first().toPem(),
                wallet.keyAttKey.certChain.certificates.first().toPem(),
            )

            suspend fun buildTimedWalletAtt(): String = buildJwt(
                type = "oauth-client-attestation+jwt",
                key = wallet.walletAttKey,
                creationTime = nowInstant,
                expiresIn = 5.minutes,
            ) {
                put("iss", wallet.walletAttKey.subject)
                put("sub", wallet.clientId)
                putJsonObject("cnf") { put("jwk", wallet.clientPopKey.publicKey.toJwk()) }
            }

            suspend fun buildTimedPop(challenge: String): String = buildJwt(
                type = "oauth-client-attestation-pop+jwt",
                key = wallet.clientPopKey,
                creationTime = nowInstant,
                expiresIn = 5.minutes,
            ) {
                put("iss", wallet.clientId)
                put("aud", issuerBase)
                put("jti", UUID.randomUUID().toString())
                put("challenge", challenge)
            }

            suspend fun buildTimedDPoP(htu: String, nonce: String?, accessToken: String? = null): String = buildJwt(
                type = "dpop+jwt",
                key = wallet.dpopKey,
                header = { put("jwk", wallet.dpopKey.publicKey.toJwk()) },
                creationTime = nowInstant,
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

            suspend fun buildTimedKeyAtt(cNonce: String, devicePub: org.multipaz.crypto.PublicKey): String = buildJwt(
                type = "key-attestation+jwt",
                key = wallet.keyAttKey,
                creationTime = nowInstant,
                expiresIn = 5.minutes,
            ) {
                put("nonce", cNonce)
                putJsonArray("attested_keys") { add(devicePub.toJwk()) }
            }

            fun txAuthorized(mso: MobileSecurityObject, txType: org.multipaz.documenttype.TransactionType<*>, proto: TransactionProtocol): Boolean {
                val ns = txType.getMdocResponseNamespace(proto)
                return when (proto) {
                    TransactionProtocol.ISO_18013_5 ->
                        mso.deviceKeyAuthorizedNamespaces.contains(ns) ||
                            mso.deviceKeyAuthorizedDataElements[ns]?.contains(txType.identifier) == true
                    TransactionProtocol.OPENID4VP ->
                        mso.deviceKeyAuthorizedNamespaces.contains(ns) ||
                            mso.deviceKeyAuthorizedDataElements[ns] != null
                }
            }

            fun chv1Authorized(mso: MobileSecurityObject): Boolean =
                mso.deviceKeyAuthorizedNamespaces.contains(ISO_23220_5_CHV_1_NAMESPACE) ||
                    mso.deviceKeyAuthorizedDataElements[ISO_23220_5_CHV_1_NAMESPACE]?.contains(ISO_23220_5_CHV_1_DATA_ELEMENT) == true

            val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
            val mdlBase = registry.byId.getValue("mDL").buildDraft(erika, sor, nowInstant)
            val customKeyAuth = KeyAuthorizationsDto(
                namespaces = listOf(PingTransaction.openId4VpMdocResponseNamespace),
                dataElements = mapOf(
                    ISO_18013_TRANSACTION_DATA_NAMESPACE to listOf(PingTransaction.identifier),
                    ISO_23220_5_CHV_1_NAMESPACE to listOf(ISO_23220_5_CHV_1_DATA_ELEMENT),
                    "org.example.custom" to listOf("flag"),
                ),
            )
            val preAuthOffer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(
                    configurationId = "mDL",
                    identityId = erika.id,
                    draft = mdlBase.copy(keyAuthorizations = customKeyAuth),
                )
            )
            val offerJsonStr = URLDecoder.decode(
                URI(preAuthOffer.offerUri).rawQuery.substringAfter("credential_offer="),
                Charsets.UTF_8,
            )
            val preAuthCode = json.parseToJsonElement(offerJsonStr).jsonObject["grants"]!!
                .jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!
                .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content

            testApplication {
                application { routing { configureIssuerEndpoints(service) } }

                suspend fun mintViaAccessToken(accessToken: String): MobileSecurityObject {
                    val (cNonce, rsDn) = fetchCNonce(client)
                    val keyAtt = buildTimedKeyAtt(cNonce, Crypto.createEcPrivateKey(EcCurve.P256).publicKey)
                    val credResp = client.post("/issuer/credential") {
                        header("Authorization", "DPoP $accessToken")
                        header("DPoP", buildTimedDPoP("$issuerBase/credential", rsDn, accessToken))
                        contentType(ContentType.Application.Json)
                        setBody(
                            buildJsonObject {
                                put("credential_configuration_id", "mDL")
                                putJsonObject("proofs") { putJsonArray("attestation") { add(keyAtt) } }
                            }.toString()
                        )
                    }
                    assertEquals(HttpStatusCode.OK, credResp.status, credResp.bodyAsText())
                    val credB64 = json.parseToJsonElement(credResp.bodyAsText()).jsonObject["credentials"]!!
                        .jsonArray.first().jsonObject["credential"]!!.jsonPrimitive.content
                    val issuerSigned = Cbor.decode(credB64.fromBase64Url()) as CborMap
                    val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
                    return MobileSecurityObject.fromDataItem(Cbor.decode(issuerAuth.payload!!).asTaggedEncodedCbor)
                }

                // 1. Pre-Authorized Offer: initial issuance + MSO refresh preserve customized keyAuthorizations.
                val (ch1, dn1) = fetchChallenge(client)
                val wa1 = buildTimedWalletAtt()
                val pop1 = buildTimedPop(ch1)
                val dpop1 = buildTimedDPoP("$issuerBase/token", dn1)
                val tok1Resp = client.submitForm(
                    url = "/issuer/token",
                    formParameters = Parameters.build {
                        append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                        append("pre-authorized_code", preAuthCode)
                    },
                ) {
                    header("OAuth-Client-Attestation", wa1)
                    header("OAuth-Client-Attestation-PoP", pop1)
                    header("DPoP", dpop1)
                }
                assertEquals(HttpStatusCode.OK, tok1Resp.status, tok1Resp.bodyAsText())
                val tok1 = json.parseToJsonElement(tok1Resp.bodyAsText()).jsonObject
                val access1 = tok1["access_token"]!!.jsonPrimitive.content
                val refresh1 = tok1["refresh_token"]!!.jsonPrimitive.content

                val preAuthMso = mintViaAccessToken(access1)
                assertEquals(listOf(PingTransaction.openId4VpMdocResponseNamespace), preAuthMso.deviceKeyAuthorizedNamespaces)
                assertEquals(customKeyAuth.dataElements, preAuthMso.deviceKeyAuthorizedDataElements)
                assertTrue(txAuthorized(preAuthMso, PingTransaction, TransactionProtocol.ISO_18013_5))
                assertTrue(txAuthorized(preAuthMso, PingTransaction, TransactionProtocol.OPENID4VP))
                assertFalse(txAuthorized(preAuthMso, PaymentTransaction, TransactionProtocol.ISO_18013_5))
                assertFalse(txAuthorized(preAuthMso, PaymentTransaction, TransactionProtocol.OPENID4VP))
                assertFalse(txAuthorized(preAuthMso, TextAcceptanceTransaction, TransactionProtocol.ISO_18013_5))
                assertTrue(chv1Authorized(preAuthMso))

                nowInstant += 5.days
                val (ch2, dn2) = fetchChallenge(client)
                val wa2 = buildTimedWalletAtt()
                val pop2 = buildTimedPop(ch2)
                val dpop2 = buildTimedDPoP("$issuerBase/token", dn2)
                val tok2Resp = client.submitForm(
                    url = "/issuer/token",
                    formParameters = Parameters.build {
                        append("grant_type", "refresh_token")
                        append("refresh_token", refresh1)
                    },
                ) {
                    header("OAuth-Client-Attestation", wa2)
                    header("OAuth-Client-Attestation-PoP", pop2)
                    header("DPoP", dpop2)
                }
                assertEquals(HttpStatusCode.OK, tok2Resp.status, tok2Resp.bodyAsText())
                val refreshedMso = mintViaAccessToken(
                    json.parseToJsonElement(tok2Resp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content
                )
                assertEquals(listOf(PingTransaction.openId4VpMdocResponseNamespace), refreshedMso.deviceKeyAuthorizedNamespaces)
                assertEquals(customKeyAuth.dataElements, refreshedMso.deviceKeyAuthorizedDataElements)

                // 2. Authorization Code Flow: explicit empty clear omits keyAuthorizations from MSO.
                val verifier = "a".repeat(64)
                val challenge = Crypto.digest(Algorithm.SHA256, ByteString(verifier.encodeToByteArray())).toBase64Url()
                val (ch3, dn3) = fetchChallenge(client)
                val wa3 = buildTimedWalletAtt()
                val pop3 = buildTimedPop(ch3)
                val dpop3 = buildTimedDPoP("$issuerBase/par", dn3)
                val parResp = client.submitForm(
                    url = "/issuer/par",
                    formParameters = Parameters.build {
                        append("client_id", wallet.clientId)
                        append("response_type", "code")
                        append("scope", "mDL")
                        append("redirect_uri", "https://wallet.example/cb")
                        append("code_challenge", challenge)
                        append("code_challenge_method", "S256")
                    },
                ) {
                    header("OAuth-Client-Attestation", wa3)
                    header("OAuth-Client-Attestation-PoP", pop3)
                    header("DPoP", dpop3)
                }
                assertEquals(HttpStatusCode.Created, parResp.status, parResp.bodyAsText())
                val requestUri = json.parseToJsonElement(parResp.bodyAsText()).jsonObject["request_uri"]!!.jsonPrimitive.content

                val decision = service.submitAuthorizeDecision(
                    AuthorizeDecisionRequestDto(
                        requestUri = requestUri,
                        approved = true,
                        identityId = erika.id,
                        draft = mdlBase.copy(keyAuthorizations = KeyAuthorizationsDto(emptyList(), emptyMap())),
                    )
                )
                val authCode = URI(decision.redirectUrl).rawQuery.split('&')
                    .first { it.startsWith("code=") }.substringAfter("code=")

                val (ch4, dn4) = fetchChallenge(client)
                val wa4 = buildTimedWalletAtt()
                val pop4 = buildTimedPop(ch4)
                val dpop4 = buildTimedDPoP("$issuerBase/token", dn4)
                val tok4Resp = client.submitForm(
                    url = "/issuer/token",
                    formParameters = Parameters.build {
                        append("grant_type", "authorization_code")
                        append("code", URLDecoder.decode(authCode, Charsets.UTF_8))
                        append("redirect_uri", "https://wallet.example/cb")
                        append("code_verifier", verifier)
                    },
                ) {
                    header("OAuth-Client-Attestation", wa4)
                    header("OAuth-Client-Attestation-PoP", pop4)
                    header("DPoP", dpop4)
                }
                assertEquals(HttpStatusCode.OK, tok4Resp.status, tok4Resp.bodyAsText())
                val clearedMso = mintViaAccessToken(
                    json.parseToJsonElement(tok4Resp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content
                )
                assertTrue(clearedMso.deviceKeyAuthorizedNamespaces.isEmpty())
                assertTrue(clearedMso.deviceKeyAuthorizedDataElements.isEmpty())
                assertFalse(txAuthorized(clearedMso, PingTransaction, TransactionProtocol.ISO_18013_5))
                assertFalse(txAuthorized(clearedMso, PaymentTransaction, TransactionProtocol.OPENID4VP))
                assertFalse(chv1Authorized(clearedMso))
            }
        } finally {
            keys.close()
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun configurableProofPoliciesAndScopedSubpathEndpoints() = withEnv { _, wallets, sor, service, _ ->
        val wallet = createWalletKeys("Policy Wallet", "client-policy")
        wallets.addWallet(
            wallet.name,
            wallet.walletAttKey.certChain.certificates.first().toPem(),
            wallet.keyAttKey.certChain.certificates.first().toPem(),
        )
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))

        suspend fun buildScopedPop(challenge: String, aud: String): String = buildJwt(
            type = "oauth-client-attestation-pop+jwt",
            key = wallet.clientPopKey,
            expiresIn = 5.minutes,
        ) {
            put("iss", wallet.clientId)
            put("aud", aud)
            put("jti", UUID.randomUUID().toString())
            put("challenge", challenge)
        }

        fun decodeMso(b64: String): MobileSecurityObject {
            val issuerSigned = Cbor.decode(b64.fromBase64Url()) as CborMap
            val cose = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
            return MobileSecurityObject.fromDataItem(
                Cbor.decode(cose.payload!!).asTaggedEncodedCbor
            )
        }

        testApplication {
            application {
                routing {
                    configureIssuerEndpoints(service)
                }
            }

            // 1. Pre-auth t-jwt for loyalty + endpoint downgrade rejection.
            val jwtOnlyPolicy = ProofPolicyDto(
                acceptJwt = true,
                acceptAttestation = false,
                acceptAndroidKeystoreAttestation = false,
            )
            val jwtIssuerUrl = "$issuerBase/p/t-jwt"
            val loyaltyOffer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(
                    configurationId = "loyalty",
                    identityId = erika.id,
                    proofPolicy = jwtOnlyPolicy,
                )
            )
            val loyaltyOfferObj = json.parseToJsonElement(loyaltyOffer.offerJson).jsonObject
            assertEquals(jwtIssuerUrl, loyaltyOfferObj["credential_issuer"]!!.jsonPrimitive.content)
            val loyaltyCode = loyaltyOfferObj["grants"]!!.jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!
                .jsonObject["pre-authorized_code"]!!.jsonPrimitive.content

            // Reject redeeming scoped offer on canonical /issuer/token.
            val (dCh, dDn) = fetchChallenge(client)
            val dWa = buildWalletAttestation(wallet)
            val dPop = buildClientPop(wallet, dCh)
            val dDpop = buildDPoP(wallet, "$issuerBase/token", dDn)
            val downgradeTokResp = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", loyaltyCode)
                },
            ) {
                header("OAuth-Client-Attestation", dWa)
                header("OAuth-Client-Attestation-PoP", dPop)
                header("DPoP", dDpop)
            }
            assertEquals(HttpStatusCode.BadRequest, downgradeTokResp.status)
            assertEquals(
                "invalid_grant",
                json.parseToJsonElement(downgradeTokResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // Redeem on /issuer/p/t-jwt/token.
            val (tCh, tDn) = fetchChallenge(client)
            val tWa = buildWalletAttestation(wallet)
            val tPop = buildScopedPop(tCh, jwtIssuerUrl)
            val tDpop = buildDPoP(wallet, "$jwtIssuerUrl/token", tDn)
            val tokResp = client.submitForm(
                url = "/issuer/p/t-jwt/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", loyaltyCode)
                },
            ) {
                header("OAuth-Client-Attestation", tWa)
                header("OAuth-Client-Attestation-PoP", tPop)
                header("DPoP", tDpop)
            }
            assertEquals(HttpStatusCode.OK, tokResp.status, tokResp.bodyAsText())
            val loyaltyAccessToken = json.parseToJsonElement(tokResp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content

            // Reject presenting scoped access token on canonical /issuer/credential.
            val (_, downRsDn) = fetchCNonce(client)
            val downCredDpop = buildDPoP(wallet, "$issuerBase/credential", downRsDn, loyaltyAccessToken)
            val downCredResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $loyaltyAccessToken")
                header("DPoP", downCredDpop)
                contentType(ContentType.Application.Json)
                setBody("""{"credential_configuration_id":"loyalty"}""")
            }
            assertEquals(HttpStatusCode.Unauthorized, downCredResp.status)

            // Valid JWT proof issued on /issuer/p/t-jwt/credential.
            val holderPriv = Crypto.createEcPrivateKey(EcCurve.P256)
            val holderKey = AsymmetricKey.AnonymousExplicit(holderPriv, Algorithm.ESP256)
            val (cNonce1, rsDn1) = fetchCNonce(client)
            val proofJwt1 = buildJwt(
                type = "openid4vci-proof+jwt",
                key = holderKey,
                header = { put("jwk", holderPriv.publicKey.toJwk()) },
                expiresIn = 5.minutes,
            ) {
                put("aud", jwtIssuerUrl)
                put("nonce", cNonce1)
            }
            val credDpop1 = buildDPoP(wallet, "$jwtIssuerUrl/credential", rsDn1, loyaltyAccessToken)
            val credResp1 = client.post("/issuer/p/t-jwt/credential") {
                header("Authorization", "DPoP $loyaltyAccessToken")
                header("DPoP", credDpop1)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "loyalty")
                        putJsonObject("proofs") { putJsonArray("jwt") { add(proofJwt1) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.OK, credResp1.status, credResp1.bodyAsText())
            val loyaltyCred = json.parseToJsonElement(credResp1.bodyAsText()).jsonObject["credentials"]!!
                .jsonArray[0].jsonObject["credential"]!!.jsonPrimitive.content
            assertNotNull(decodeMso(loyaltyCred).deviceKey)

            // 2. Full Auth Code Flow via /issuer/p/t-jwt (RFC 9207 iss matches scoped URL & tamper rejected).
            val verifier = "p".repeat(64)
            val challenge = Crypto.digest(Algorithm.SHA256, ByteString(verifier.encodeToByteArray())).toBase64Url()
            val (pCh, pDn) = fetchChallenge(client)
            val pWa = buildWalletAttestation(wallet)
            val pPop = buildScopedPop(pCh, jwtIssuerUrl)
            val pDpop = buildDPoP(wallet, "$jwtIssuerUrl/par", pDn)
            val parResp = client.submitForm(
                url = "/issuer/p/t-jwt/par",
                formParameters = Parameters.build {
                    append("client_id", wallet.clientId)
                    append("response_type", "code")
                    append("scope", "mDL")
                    append("redirect_uri", "https://wallet.example/cb")
                    append("code_challenge", challenge)
                    append("code_challenge_method", "S256")
                },
            ) {
                header("OAuth-Client-Attestation", pWa)
                header("OAuth-Client-Attestation-PoP", pPop)
                header("DPoP", pDpop)
            }
            assertEquals(HttpStatusCode.Created, parResp.status, parResp.bodyAsText())
            val requestUri = json.parseToJsonElement(parResp.bodyAsText()).jsonObject["request_uri"]!!.jsonPrimitive.content

            val sessionInfo = service.getAuthorizeSessionInfo(requestUri)
            assertEquals("t-jwt", sessionInfo.proofProfileSlug)
            assertTrue(sessionInfo.proofPolicy.acceptJwt)
            assertFalse(sessionInfo.proofPolicy.acceptAttestation)

            // Reject tampering proofPolicy during /issuer/authorize decision.
            val mdlDraft = service.registry.byId.getValue("mDL").buildDraft(erika, sor, Clock.System.now())
            try {
                service.submitAuthorizeDecision(
                    AuthorizeDecisionRequestDto(
                        requestUri = requestUri,
                        approved = true,
                        identityId = erika.id,
                        draft = mdlDraft.copy(proofPolicy = ProofPolicyDto.defaultFor(keyless = false)),
                    )
                )
                throw AssertionError("Expected tampering rejection")
            } catch (_: IllegalArgumentException) {
            }

            val decision = service.submitAuthorizeDecision(
                AuthorizeDecisionRequestDto(
                    requestUri = requestUri,
                    approved = true,
                    identityId = erika.id,
                )
            )
            val queryParams = URI(decision.redirectUrl).rawQuery.split('&').associate {
                val idx = it.indexOf('=')
                it.substring(0, idx) to URLDecoder.decode(it.substring(idx + 1), Charsets.UTF_8)
            }
            assertEquals(jwtIssuerUrl, queryParams["iss"])
            val authCode = assertNotNull(queryParams["code"])

            val (atCh, atDn) = fetchChallenge(client)
            val atWa = buildWalletAttestation(wallet)
            val atPop = buildScopedPop(atCh, jwtIssuerUrl)
            val atDpop = buildDPoP(wallet, "$jwtIssuerUrl/token", atDn)
            val authTokResp = client.submitForm(
                url = "/issuer/p/t-jwt/token",
                formParameters = Parameters.build {
                    append("grant_type", "authorization_code")
                    append("code", authCode)
                    append("redirect_uri", "https://wallet.example/cb")
                    append("code_verifier", verifier)
                },
            ) {
                header("OAuth-Client-Attestation", atWa)
                header("OAuth-Client-Attestation-PoP", atPop)
                header("DPoP", atDpop)
            }
            assertEquals(HttpStatusCode.OK, authTokResp.status, authTokResp.bodyAsText())
            val authAccessToken = json.parseToJsonElement(authTokResp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content
            val (acNonce, acDn) = fetchCNonce(client)
            val mdlJwtProof = buildJwt(
                type = "openid4vci-proof+jwt",
                key = holderKey,
                header = { put("jwk", holderPriv.publicKey.toJwk()) },
                expiresIn = 5.minutes,
            ) {
                put("aud", jwtIssuerUrl)
                put("nonce", acNonce)
            }
            val acDpop = buildDPoP(wallet, "$jwtIssuerUrl/credential", acDn, authAccessToken)
            val mdlResp = client.post("/issuer/p/t-jwt/credential") {
                header("Authorization", "DPoP $authAccessToken")
                header("DPoP", acDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("jwt") { add(mdlJwtProof) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.OK, mdlResp.status, mdlResp.bodyAsText())
        }
    }

    @Test
    fun proofPolicyRequirementsKeylessAndMovieKeyBound() = withEnv { _, wallets, sor, service, _ ->
        val wallet = createWalletKeys("Policy Wallet 2", "client-policy-2")
        wallets.addWallet(
            wallet.name,
            wallet.walletAttKey.certChain.certificates.first().toPem(),
            wallet.keyAttKey.certChain.certificates.first().toPem(),
        )
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
        val holderPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val holderKey = AsymmetricKey.AnonymousExplicit(holderPriv, Algorithm.ESP256)
        val jwtIssuerUrl = "$issuerBase/p/t-jwt"
        val jwtOnlyPolicy = ProofPolicyDto(
            acceptJwt = true,
            acceptAttestation = false,
            acceptAndroidKeystoreAttestation = false,
        )
        val verifier = "p".repeat(64)
        val challenge = Crypto.digest(Algorithm.SHA256, ByteString(verifier.encodeToByteArray())).toBase64Url()

        suspend fun buildScopedPop(ch: String, aud: String): String = buildJwt(
            type = "oauth-client-attestation-pop+jwt",
            key = wallet.clientPopKey,
            expiresIn = 5.minutes,
        ) {
            put("iss", wallet.clientId)
            put("aud", aud)
            put("jti", UUID.randomUUID().toString())
            put("challenge", ch)
        }

        fun decodeMso(b64: String): MobileSecurityObject {
            val issuerSigned = Cbor.decode(b64.fromBase64Url()) as CborMap
            val cose = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
            return MobileSecurityObject.fromDataItem(
                Cbor.decode(cose.payload!!).asTaggedEncodedCbor
            )
        }

        testApplication {
            application {
                routing {
                    configureIssuerEndpoints(service)
                }
            }

            // 3. key_storage / user_authentication + algorithm enforcement.
            val strictSlug = "t-att.ks-high.ua-high.a-ES256"
            val strictIssuerUrl = "$issuerBase/p/$strictSlug"
            val strictOffer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(
                    configurationId = "mDL",
                    identityId = erika.id,
                    proofPolicy = ProofPolicyDto(
                        acceptJwt = false,
                        acceptAttestation = true,
                        acceptAndroidKeystoreAttestation = false,
                        keyAttestationKeyStorage = listOf("iso_18045_high"),
                        keyAttestationUserAuthentication = listOf("iso_18045_high"),
                        proofSigningAlgorithms = listOf("ES256"),
                    ),
                )
            )
            val strictCode = json.parseToJsonElement(strictOffer.offerJson).jsonObject["grants"]!!
                .jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!.jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
            val (sCh, sDn) = fetchChallenge(client)
            val sWa = buildWalletAttestation(wallet)
            val sPop = buildScopedPop(sCh, strictIssuerUrl)
            val sDpop = buildDPoP(wallet, "$strictIssuerUrl/token", sDn)
            val sTokResp = client.submitForm(
                url = "/issuer/p/$strictSlug/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", strictCode)
                },
            ) {
                header("OAuth-Client-Attestation", sWa)
                header("OAuth-Client-Attestation-PoP", sPop)
                header("DPoP", sDpop)
            }
            assertEquals(HttpStatusCode.OK, sTokResp.status, sTokResp.bodyAsText())
            val sAccessToken = json.parseToJsonElement(sTokResp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content

            // Reject attestation missing key_storage.
            val (sn1, sd1) = fetchCNonce(client)
            val missingKsJwt = buildJwt(
                type = "key-attestation+jwt",
                key = wallet.keyAttKey,
                expiresIn = 5.minutes,
            ) {
                put("nonce", sn1)
                putJsonArray("attested_keys") { add(holderPriv.publicKey.toJwk()) }
            }
            val missingKsDpop = buildDPoP(wallet, "$strictIssuerUrl/credential", sd1, sAccessToken)
            val missingKsResp = client.post("/issuer/p/$strictSlug/credential") {
                header("Authorization", "DPoP $sAccessToken")
                header("DPoP", missingKsDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(missingKsJwt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.BadRequest, missingKsResp.status)
            assertTrue("key_storage" in missingKsResp.bodyAsText())

            // Reject ES384 attested leaf key when only ES256 is allowed.
            val p384Key = Crypto.createEcPrivateKey(EcCurve.P384).publicKey
            val (sn2, sd2) = fetchCNonce(client)
            val wrongCurveJwt = buildJwt(
                type = "key-attestation+jwt",
                key = wallet.keyAttKey,
                expiresIn = 5.minutes,
            ) {
                put("nonce", sn2)
                putJsonArray("key_storage") { add("iso_18045_high") }
                putJsonArray("user_authentication") { add("iso_18045_high") }
                putJsonArray("attested_keys") { add(p384Key.toJwk()) }
            }
            val wrongCurveDpop = buildDPoP(wallet, "$strictIssuerUrl/credential", sd2, sAccessToken)
            val wrongCurveResp = client.post("/issuer/p/$strictSlug/credential") {
                header("Authorization", "DPoP $sAccessToken")
                header("DPoP", wrongCurveDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(wrongCurveJwt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.BadRequest, wrongCurveResp.status)
            assertEquals(
                "invalid_proof",
                json.parseToJsonElement(wrongCurveResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // Accept matching ES256 key with iso_18045_high key_storage & user_authentication.
            val (sn3, sd3) = fetchCNonce(client)
            val okAttJwt = buildJwt(
                type = "key-attestation+jwt",
                key = wallet.keyAttKey,
                expiresIn = 5.minutes,
            ) {
                put("nonce", sn3)
                putJsonArray("key_storage") { add("iso_18045_high") }
                putJsonArray("user_authentication") { add("iso_18045_high") }
                putJsonArray("attested_keys") { add(holderPriv.publicKey.toJwk()) }
            }
            val okAttDpop = buildDPoP(wallet, "$strictIssuerUrl/credential", sd3, sAccessToken)
            val okAttResp = client.post("/issuer/p/$strictSlug/credential") {
                header("Authorization", "DPoP $sAccessToken")
                header("DPoP", okAttDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(okAttJwt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.OK, okAttResp.status, okAttResp.bodyAsText())

            // 4. Keyless photo_id via /issuer/p/keyless succeeds without proofs and rejects proofs.
            val keylessUrl = "$issuerBase/p/keyless"
            val photoOffer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(
                    configurationId = "photo_id",
                    identityId = erika.id,
                    proofPolicy = ProofPolicyDto(keyless = true),
                )
            )
            val photoCode = json.parseToJsonElement(photoOffer.offerJson).jsonObject["grants"]!!
                .jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!.jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
            val (kCh, kDn) = fetchChallenge(client)
            val kWa = buildWalletAttestation(wallet)
            val kPop = buildScopedPop(kCh, keylessUrl)
            val kDpop = buildDPoP(wallet, "$keylessUrl/token", kDn)
            val kTokResp = client.submitForm(
                url = "/issuer/p/keyless/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", photoCode)
                },
            ) {
                header("OAuth-Client-Attestation", kWa)
                header("OAuth-Client-Attestation-PoP", kPop)
                header("DPoP", kDpop)
            }
            assertEquals(HttpStatusCode.OK, kTokResp.status, kTokResp.bodyAsText())
            val kAccessToken = json.parseToJsonElement(kTokResp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content

            val (_, kDnProof) = fetchCNonce(client)
            val kProofDpop = buildDPoP(wallet, "$keylessUrl/credential", kDnProof, kAccessToken)
            val rejectProofResp = client.post("/issuer/p/keyless/credential") {
                header("Authorization", "DPoP $kAccessToken")
                header("DPoP", kProofDpop)
                contentType(ContentType.Application.Json)
                setBody("""{"credential_configuration_id":"photo_id","proofs":{"jwt":["x"]}}""")
            }
            assertEquals(HttpStatusCode.BadRequest, rejectProofResp.status)

            val (_, kDnOk) = fetchCNonce(client)
            val kOkDpop = buildDPoP(wallet, "$keylessUrl/credential", kDnOk, kAccessToken)
            val kCredResp = client.post("/issuer/p/keyless/credential") {
                header("Authorization", "DPoP $kAccessToken")
                header("DPoP", kOkDpop)
                contentType(ContentType.Application.Json)
                setBody("""{"credential_configuration_id":"photo_id"}""")
            }
            assertEquals(HttpStatusCode.OK, kCredResp.status, kCredResp.bodyAsText())
            val photoCred = json.parseToJsonElement(kCredResp.bodyAsText()).jsonObject["credentials"]!!
                .jsonArray[0].jsonObject["credential"]!!.jsonPrimitive.content
            assertEquals(null, decodeMso(photoCred).deviceKey)

            // 5. Key-bound utopia_movie_ticket_mdoc via /issuer/p/t-jwt binds deviceKey & keyAuthorizations.
            val movieOffer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(
                    configurationId = "utopia_movie_ticket_mdoc",
                    proofPolicy = jwtOnlyPolicy,
                )
            )
            val movieCode = json.parseToJsonElement(movieOffer.offerJson).jsonObject["grants"]!!
                .jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!.jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
            val (mCh, mDn) = fetchChallenge(client)
            val mWa = buildWalletAttestation(wallet)
            val mPop = buildScopedPop(mCh, jwtIssuerUrl)
            val mDpop = buildDPoP(wallet, "$jwtIssuerUrl/token", mDn)
            val mTokResp = client.submitForm(
                url = "/issuer/p/t-jwt/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", movieCode)
                },
            ) {
                header("OAuth-Client-Attestation", mWa)
                header("OAuth-Client-Attestation-PoP", mPop)
                header("DPoP", mDpop)
            }
            assertEquals(HttpStatusCode.OK, mTokResp.status, mTokResp.bodyAsText())
            val mAccessToken = json.parseToJsonElement(mTokResp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content
            val (mNonce, mRsDn) = fetchCNonce(client)
            val mJwtProof = buildJwt(
                type = "openid4vci-proof+jwt",
                key = holderKey,
                header = { put("jwk", holderPriv.publicKey.toJwk()) },
                expiresIn = 5.minutes,
            ) {
                put("aud", jwtIssuerUrl)
                put("nonce", mNonce)
            }
            val mCredDpop = buildDPoP(wallet, "$jwtIssuerUrl/credential", mRsDn, mAccessToken)
            val mCredResp = client.post("/issuer/p/t-jwt/credential") {
                header("Authorization", "DPoP $mAccessToken")
                header("DPoP", mCredDpop)
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "utopia_movie_ticket_mdoc")
                        putJsonObject("proofs") { putJsonArray("jwt") { add(mJwtProof) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.OK, mCredResp.status, mCredResp.bodyAsText())
            val movieCred = json.parseToJsonElement(mCredResp.bodyAsText()).jsonObject["credentials"]!!
                .jsonArray[0].jsonObject["credential"]!!.jsonPrimitive.content
            val movieMso = decodeMso(movieCred)
            assertNotNull(movieMso.deviceKey)
            assertTrue(ISO_18013_TRANSACTION_DATA_NAMESPACE in movieMso.deviceKeyAuthorizedNamespaces)

            // 6. mDL under /issuer/p/keyless/par is rejected with 400.
            val (mkCh, mkDn) = fetchChallenge(client)
            val mkWa = buildWalletAttestation(wallet)
            val mkPop = buildScopedPop(mkCh, keylessUrl)
            val mkDpop = buildDPoP(wallet, "$keylessUrl/par", mkDn)
            val mdlKeylessPar = client.submitForm(
                url = "/issuer/p/keyless/par",
                formParameters = Parameters.build {
                    append("client_id", wallet.clientId)
                    append("response_type", "code")
                    append("scope", "mDL")
                    append("redirect_uri", "https://wallet.example/cb")
                    append("code_challenge", challenge)
                    append("code_challenge_method", "S256")
                },
            ) {
                header("OAuth-Client-Attestation", mkWa)
                header("OAuth-Client-Attestation-PoP", mkPop)
                header("DPoP", mkDpop)
            }
            assertEquals(HttpStatusCode.BadRequest, mdlKeylessPar.status)
        }
    }

    @Test
    fun privateJwkParametersAndMalformedAttestedKeysAreRejected() = withEnv { _, wallets, sor, service, _ ->
        val wallet = createWalletKeys("Strict Jwk Wallet", "client-strict-jwk")
        wallets.addWallet(
            wallet.name,
            wallet.walletAttKey.certChain.certificates.first().toPem(),
            wallet.keyAttKey.certChain.certificates.first().toPem(),
        )
        val erika = assertNotNull(sor.getIdentity("erika_mustermann"))
        val holderPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val publicHolderJwk = holderPriv.publicKey.toJwk()
        val privateHolderJwk = buildJsonObject {
            for ((k, v) in publicHolderJwk) put(k, v)
            put("d", "ZmFrZS1wcml2YXRlLWRwYXJhbQ")
        }
        val privateDpopJwk = buildJsonObject {
            for ((k, v) in wallet.dpopKey.publicKey.toJwk()) put(k, v)
            put("d", "ZmFrZS1wcml2YXRlLWRwb3A")
        }
        val privateCnfJwk = buildJsonObject {
            for ((k, v) in wallet.clientPopKey.publicKey.toJwk()) put(k, v)
            put("d", "ZmFrZS1wcml2YXRlLWNuZg")
        }

        suspend fun buildScopedPop(challenge: String, aud: String): String = buildJwt(
            type = "oauth-client-attestation-pop+jwt",
            key = wallet.clientPopKey,
            expiresIn = 5.minutes,
        ) {
            put("iss", wallet.clientId)
            put("aud", aud)
            put("jti", UUID.randomUUID().toString())
            put("challenge", challenge)
        }

        testApplication {
            application {
                routing {
                    configureIssuerEndpoints(service)
                }
            }

            val verifier = "s".repeat(64)
            val challenge = Crypto.digest(Algorithm.SHA256, ByteString(verifier.encodeToByteArray())).toBase64Url()

            // 1. Initial DPoP header JWK containing private member "d" on /issuer/par -> 400 invalid_request.
            val (ch1, dn1) = fetchChallenge(client)
            val wa1 = buildWalletAttestation(wallet)
            val pop1 = buildClientPop(wallet, ch1)
            val badDpop = buildJwt(
                type = "dpop+jwt",
                key = wallet.dpopKey,
                header = { put("jwk", privateDpopJwk) },
                expiresIn = 5.minutes,
            ) {
                put("jti", UUID.randomUUID().toString())
                put("htm", "POST")
                put("htu", "$issuerBase/par")
                put("nonce", dn1)
            }
            val badDpopPar = client.submitForm(
                url = "/issuer/par",
                formParameters = Parameters.build {
                    append("client_id", wallet.clientId)
                    append("response_type", "code")
                    append("scope", "mDL")
                    append("redirect_uri", "https://wallet.example/cb")
                    append("code_challenge", challenge)
                    append("code_challenge_method", "S256")
                },
            ) {
                header("OAuth-Client-Attestation", wa1)
                header("OAuth-Client-Attestation-PoP", pop1)
                header("DPoP", badDpop)
            }
            assertEquals(HttpStatusCode.BadRequest, badDpopPar.status)
            assertEquals(
                "invalid_request",
                json.parseToJsonElement(badDpopPar.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // 2. OAuth-Client-Attestation cnf.jwk containing private member "d" -> 400 invalid_client_attestation.
            val (ch2, dn2) = fetchChallenge(client)
            val badWa = buildJwt(
                type = "oauth-client-attestation+jwt",
                key = wallet.walletAttKey,
                expiresIn = 5.minutes,
            ) {
                put("iss", wallet.walletAttKey.subject)
                put("sub", wallet.clientId)
                putJsonObject("cnf") { put("jwk", privateCnfJwk) }
            }
            val pop2 = buildClientPop(wallet, ch2)
            val dpop2 = buildDPoP(wallet, "$issuerBase/par", dn2)
            val badWaPar = client.submitForm(
                url = "/issuer/par",
                formParameters = Parameters.build {
                    append("client_id", wallet.clientId)
                    append("response_type", "code")
                    append("scope", "mDL")
                    append("redirect_uri", "https://wallet.example/cb")
                    append("code_challenge", challenge)
                    append("code_challenge_method", "S256")
                },
            ) {
                header("OAuth-Client-Attestation", badWa)
                header("OAuth-Client-Attestation-PoP", pop2)
                header("DPoP", dpop2)
            }
            assertEquals(HttpStatusCode.BadRequest, badWaPar.status)
            assertEquals(
                "invalid_client_attestation",
                json.parseToJsonElement(badWaPar.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // 3. Set up canonical pre-authorized mDL session for key-attestation+jwt checks.
            val attOffer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(configurationId = "mDL", identityId = erika.id)
            )
            val attCode = json.parseToJsonElement(attOffer.offerJson).jsonObject["grants"]!!
                .jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!.jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
            val (tCh, tDn) = fetchChallenge(client)
            val tWa = buildWalletAttestation(wallet)
            val tPop = buildClientPop(wallet, tCh)
            val tDpop = buildDPoP(wallet, "$issuerBase/token", tDn)
            val tTokResp = client.submitForm(
                url = "/issuer/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", attCode)
                },
            ) {
                header("OAuth-Client-Attestation", tWa)
                header("OAuth-Client-Attestation-PoP", tPop)
                header("DPoP", tDpop)
            }
            assertEquals(HttpStatusCode.OK, tTokResp.status, tTokResp.bodyAsText())
            val attAccessToken = json.parseToJsonElement(tTokResp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content

            // 3a. Non-object entry in attested_keys -> 400 invalid_proof.
            val (cn1, rdn1) = fetchCNonce(client)
            val nonObjAttJwt = buildJwt(
                type = "key-attestation+jwt",
                key = wallet.keyAttKey,
                expiresIn = 5.minutes,
            ) {
                put("nonce", cn1)
                putJsonArray("attested_keys") { add("not-a-jwk") }
            }
            val nonObjAttResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $attAccessToken")
                header("DPoP", buildDPoP(wallet, "$issuerBase/credential", rdn1, attAccessToken))
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(nonObjAttJwt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.BadRequest, nonObjAttResp.status)
            assertEquals(
                "invalid_proof",
                json.parseToJsonElement(nonObjAttResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // 3b. Private member "d" in attested_keys JWK -> 400 invalid_proof.
            val (cn2, rdn2) = fetchCNonce(client)
            val privAttJwt = buildJwt(
                type = "key-attestation+jwt",
                key = wallet.keyAttKey,
                expiresIn = 5.minutes,
            ) {
                put("nonce", cn2)
                putJsonArray("attested_keys") { add(privateHolderJwk) }
            }
            val privAttResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $attAccessToken")
                header("DPoP", buildDPoP(wallet, "$issuerBase/credential", rdn2, attAccessToken))
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(privAttJwt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.BadRequest, privAttResp.status)
            assertEquals(
                "invalid_proof",
                json.parseToJsonElement(privAttResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // 3c. Positive control: valid public JWK succeeds on the same session.
            val (cn3, rdn3) = fetchCNonce(client)
            val okAttJwt = buildJwt(
                type = "key-attestation+jwt",
                key = wallet.keyAttKey,
                expiresIn = 5.minutes,
            ) {
                put("nonce", cn3)
                putJsonArray("attested_keys") { add(publicHolderJwk) }
            }
            val okAttResp = client.post("/issuer/credential") {
                header("Authorization", "DPoP $attAccessToken")
                header("DPoP", buildDPoP(wallet, "$issuerBase/credential", rdn3, attAccessToken))
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("attestation") { add(okAttJwt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.OK, okAttResp.status, okAttResp.bodyAsText())

            // 4. openid4vci-proof+jwt header jwk containing "d" on /issuer/p/t-jwt/credential -> 400 invalid_proof; valid succeeds.
            val jwtIssuerUrl = "$issuerBase/p/t-jwt"
            val jwtOffer = service.createPreauthorizedOffer(
                PreauthorizedOfferRequestDto(
                    configurationId = "mDL",
                    identityId = erika.id,
                    proofPolicy = ProofPolicyDto(
                        acceptJwt = true,
                        acceptAttestation = false,
                        acceptAndroidKeystoreAttestation = false,
                    ),
                )
            )
            val jwtCode = json.parseToJsonElement(jwtOffer.offerJson).jsonObject["grants"]!!
                .jsonObject[OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE]!!.jsonObject["pre-authorized_code"]!!.jsonPrimitive.content
            val (jtCh, jtDn) = fetchChallenge(client)
            val jtWa = buildWalletAttestation(wallet)
            val jtPop = buildScopedPop(jtCh, jwtIssuerUrl)
            val jtDpop = buildDPoP(wallet, "$jwtIssuerUrl/token", jtDn)
            val jtTokResp = client.submitForm(
                url = "/issuer/p/t-jwt/token",
                formParameters = Parameters.build {
                    append("grant_type", OpenId4VciService.PRE_AUTHORIZED_GRANT_TYPE)
                    append("pre-authorized_code", jwtCode)
                },
            ) {
                header("OAuth-Client-Attestation", jtWa)
                header("OAuth-Client-Attestation-PoP", jtPop)
                header("DPoP", jtDpop)
            }
            assertEquals(HttpStatusCode.OK, jtTokResp.status, jtTokResp.bodyAsText())
            val jwtAccessToken = json.parseToJsonElement(jtTokResp.bodyAsText()).jsonObject["access_token"]!!.jsonPrimitive.content

            val (jn1, jdn1) = fetchCNonce(client)
            val privProofJwt = buildJwt(
                type = "openid4vci-proof+jwt",
                key = AsymmetricKey.AnonymousExplicit(holderPriv, Algorithm.ESP256),
                header = { put("jwk", privateHolderJwk) },
                expiresIn = 5.minutes,
            ) {
                put("aud", jwtIssuerUrl)
                put("nonce", jn1)
            }
            val privProofResp = client.post("/issuer/p/t-jwt/credential") {
                header("Authorization", "DPoP $jwtAccessToken")
                header("DPoP", buildDPoP(wallet, "$jwtIssuerUrl/credential", jdn1, jwtAccessToken))
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("jwt") { add(privProofJwt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.BadRequest, privProofResp.status)
            assertEquals(
                "invalid_proof",
                json.parseToJsonElement(privProofResp.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content,
            )

            // Positive control: valid public JWK succeeds on the same session.
            val (jn2, jdn2) = fetchCNonce(client)
            val okProofJwt = buildJwt(
                type = "openid4vci-proof+jwt",
                key = AsymmetricKey.AnonymousExplicit(holderPriv, Algorithm.ESP256),
                header = { put("jwk", publicHolderJwk) },
                expiresIn = 5.minutes,
            ) {
                put("aud", jwtIssuerUrl)
                put("nonce", jn2)
            }
            val okProofResp = client.post("/issuer/p/t-jwt/credential") {
                header("Authorization", "DPoP $jwtAccessToken")
                header("DPoP", buildDPoP(wallet, "$jwtIssuerUrl/credential", jdn2, jwtAccessToken))
                contentType(ContentType.Application.Json)
                setBody(
                    buildJsonObject {
                        put("credential_configuration_id", "mDL")
                        putJsonObject("proofs") { putJsonArray("jwt") { add(okProofJwt) } }
                    }.toString()
                )
            }
            assertEquals(HttpStatusCode.OK, okProofResp.status, okProofResp.bodyAsText())
        }
    }
}
