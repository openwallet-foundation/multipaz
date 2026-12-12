package org.multipaz.openid

import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockEngineConfig
import io.ktor.client.engine.mock.respond
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.http.parseUrlEncodedParameters
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Cbor
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.HybridKemPrivateKey
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.MlKemPrivateKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.openid.vp.AuthorizationRequest
import org.multipaz.openid.vp.AuthorizationResponse
import org.multipaz.openid.vp.buildAuthorizationRequest
import org.multipaz.openid.vp.buildVpToken
import org.multipaz.openid.vp.computeOpenID4VPDcApiHpkeSessionInfo
import org.multipaz.openid.vp.computeOpenID4VPHpkeSessionInfo
import org.multipaz.openid.vp.computeOpenID4VPSessionTranscript
import org.multipaz.presentment.DocumentStoreTestHarness
import org.multipaz.presentment.digitalCredentialsPresentment
import org.multipaz.presentment.uriSchemePresentment
import org.multipaz.securearea.KeyLockedException
import org.multipaz.securearea.PassphraseConstraints
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.multipaz.verification.OpenID4VPDcResponse
import org.multipaz.verification.QueryData
import org.multipaz.verification.VerificationSession
import org.multipaz.verification.VerificationUtil
import org.multipaz.verification.VerifierIdentity
import org.multipaz.verification.fromCbor
import org.multipaz.verification.toCbor
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock

class OpenID4VPHpkeTest {
    companion object {
        private const val DNS_NAME = "hpke-verifier.example"
        private const val ORIGIN = "https://$DNS_NAME"
        private const val RESPONSE_URI = "https://$DNS_NAME/oid4vp/response"
        private const val CLIENT_ID = "x509_san_dns:$DNS_NAME"
    }

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private fun mdlDcql(): JsonObject = buildJsonObject {
        putJsonArray("credentials") {
            add(
                buildJsonObject {
                    put("id", "mdl")
                    put("format", "mso_mdoc")
                    putJsonObject("meta") {
                        put("doctype_value", DrivingLicense.MDL_DOCTYPE)
                    }
                    putJsonArray("claims") {
                        add(
                            buildJsonObject {
                                putJsonArray("path") {
                                    add(DrivingLicense.MDL_NAMESPACE)
                                    add("given_name")
                                }
                                put("intent_to_retain", false)
                            }
                        )
                    }
                }
            )
        }
    }

    private fun sdJwtDcql(): JsonObject = buildJsonObject {
        putJsonArray("credentials") {
            add(
                buildJsonObject {
                    put("id", "pid")
                    put("format", "dc+sd-jwt")
                    putJsonObject("meta") {
                        putJsonArray("vct_values") { add(EUPersonalID.EUPID_VCT) }
                    }
                    putJsonArray("claims") {
                        add(
                            buildJsonObject {
                                putJsonArray("path") { add("given_name") }
                            }
                        )
                    }
                }
            )
        }
    }

    private suspend fun createVerifierIdentity(harness: DocumentStoreTestHarness): VerifierIdentity {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCerts = harness.readerRootKey.certChain.certificates
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = key.publicKey,
            subject = X500Name.fromName("CN=HPKE Test Verifier"),
            dnsName = DNS_NAME,
            serial = ASN1Integer.fromRandom(128),
            validFrom = rootCerts.first().validityNotBefore,
            validUntil = rootCerts.first().validityNotAfter,
        )
        return VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(
                privateKey = key,
                certChain = X509CertChain(listOf(readerCert) + rootCerts),
            ),
            clientId = CLIENT_ID,
        )
    }

    private suspend fun createHpkePrivateKey(alg: Algorithm): PrivateKey {
        val kem = alg.hpkeCipherSuite!!.kem
        return when {
            kem.curve != null -> Crypto.createEcPrivateKey(kem.curve)
            kem.kemAlgorithm?.isMlKem == true -> Crypto.createMlKemPrivateKey(kem.kemAlgorithm)
            kem.kemAlgorithm?.isHybridKem == true -> Crypto.createHybridKemPrivateKey(kem.kemAlgorithm)
            else -> error("Unsupported HPKE KEM $kem")
        }
    }

    private fun toAsymmetricKey(privateKey: PrivateKey): AsymmetricKey = when (privateKey) {
        is EcPrivateKey -> AsymmetricKey.anonymous(
            privateKey = privateKey,
            algorithm = privateKey.curve.defaultKeyAgreementAlgorithm,
        )
        is MlKemPrivateKey -> AsymmetricKey.anonymous(privateKey, privateKey.algorithm)
        is HybridKemPrivateKey -> AsymmetricKey.anonymous(privateKey, privateKey.algorithm)
        else -> error("Unsupported key type ${privateKey::class}")
    }

    @Test
    fun sessionInfoOfficialTestVectorsAndValidation() {
        // Official OpenID4VP 1.1 Working Draft Section 8.3.1 KAT #1 (direct_post.jwt)
        val redirectInfo = computeOpenID4VPHpkeSessionInfo(
            clientId = "x509_san_dns:example.com",
            nonce = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA",
            responseUri = "https://example.com/response",
        )
        assertEquals(
            "4f70656e49443456502d7369ff" +
                "783530395f73616e5f646e733a6578616d706c652e636f6dff" +
                "6578633767426b786a7831726463397564527276654b7653734a4971383061766c58654c48684777717441ff" +
                "68747470733a2f2f6578616d706c652e636f6d2f726573706f6e7365",
            redirectInfo.toByteArray().toHex(),
        )

        // Official OpenID4VP 1.1 Working Draft Section 8.3.1 KAT #2 (dc_api.jwt)
        val dcApiInfo = computeOpenID4VPDcApiHpkeSessionInfo(
            origin = "https://example.com",
            nonce = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA",
        )
        assertEquals(
            "4f70656e494434565044434150492d7369ff" +
                "68747470733a2f2f6578616d706c652e636f6dff" +
                "6578633767426b786a7831726463397564527276654b7653734a4971383061766c58654c48684777717441",
            dcApiInfo.toByteArray().toHex(),
        )

        // Validation guards: empty, origin: / web-origin: prefix, non-ASCII (including 0xFF)
        assertFailsWith<IllegalArgumentException> {
            computeOpenID4VPDcApiHpkeSessionInfo("origin:https://example.com", "nonce")
        }
        assertFailsWith<IllegalArgumentException> {
            computeOpenID4VPDcApiHpkeSessionInfo("web-origin:https://example.com", "nonce")
        }
        assertFailsWith<IllegalArgumentException> {
            computeOpenID4VPDcApiHpkeSessionInfo("", "nonce")
        }
        assertFailsWith<IllegalArgumentException> {
            computeOpenID4VPDcApiHpkeSessionInfo("https://example.com", "")
        }
        assertFailsWith<IllegalArgumentException> {
            computeOpenID4VPDcApiHpkeSessionInfo("https://exämple.com", "nonce")
        }
        assertFailsWith<IllegalArgumentException> {
            computeOpenID4VPDcApiHpkeSessionInfo("https://example.com", "bad\u00ffnonce")
        }
        assertFailsWith<IllegalArgumentException> {
            computeOpenID4VPHpkeSessionInfo("", "nonce", RESPONSE_URI)
        }
        assertFailsWith<IllegalArgumentException> {
            computeOpenID4VPHpkeSessionInfo(CLIENT_ID, "", RESPONSE_URI)
        }
        assertFailsWith<IllegalArgumentException> {
            computeOpenID4VPHpkeSessionInfo(CLIENT_ID, "nonce", "")
        }
        assertFailsWith<IllegalArgumentException> {
            computeOpenID4VPHpkeSessionInfo("x509_san_dns:exämple.com", "nonce", RESPONSE_URI)
        }
    }

    @Test
    fun clientMetadataHpkeKeySelectionValidationAndEncOmission() = runTest {
        val supported = JsonWebEncryption.supportedHpkeAlgorithms()
        val algs = listOf(
            Algorithm.HPKE_0,
            Algorithm.HPKE_0_KE,
            Algorithm.HPKE_7,
            Algorithm.HPKE_3,
            Algorithm.HPKE_8,
            Algorithm.HPKE_8_KE,
            Algorithm.HPKE_9,
            Algorithm.HPKE_10,
            Algorithm.HPKE_12,
            Algorithm.HPKE_12_KE,
            Algorithm.HPKE_13,
        ).filter { it in supported }
        assertTrue(Algorithm.HPKE_0 in algs && Algorithm.HPKE_0_KE in algs)

        for (alg in algs) {
            val priv = createHpkePrivateKey(alg)
            val jwk = OpenID4VPClientMetadata.createEncryptionJwk(
                publicKey = priv.publicKey,
                kid = "k-${alg.joseAlgorithmIdentifier}",
                alg = alg.joseAlgorithmIdentifier!!,
            )
            val meta = OpenID4VPClientMetadata(jwks = listOf(jwk))
            val selected = meta.selectEncryptionKey()
            assertEquals(alg, selected.algorithm)
            assertEquals("k-${alg.joseAlgorithmIdentifier}", selected.kid)
            assertEquals(alg, meta.findEncryptionKey(priv.publicKey)?.algorithm)
            assertEquals("k-${alg.joseAlgorithmIdentifier}", meta.findKidForKey(priv.publicKey))
            assertEquals(alg.isJoseHpkeIntegrated, meta.allEncryptionKeysAreHpkeIntegrated())

            // AuthorizationRequest.Builder omits encrypted_response_enc_values_supported for
            // Integrated HPKE and retains it for Key Encryption
            val req = buildAuthorizationRequest(
                responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
                nonce = "nonce-${alg.name}",
                dcqlQuery = DcqlQuery.fromJson(mdlDcql()),
            ) {
                responseEncryptionKey = priv.publicKey
                responseEncryptionAlg = alg
                responseEncryptionKeyId = "k-${alg.joseAlgorithmIdentifier}"
            }
            if (alg.isJoseHpkeIntegrated) {
                assertNull(
                    req.clientMetadata?.encryptedResponseEncValuesSupported,
                    "Integrated $alg must omit encrypted_response_enc_values_supported",
                )
            } else {
                assertNotNull(
                    req.clientMetadata?.encryptedResponseEncValuesSupported,
                    "Key Encryption $alg must advertise encrypted_response_enc_values_supported",
                )
            }
            val resolved = req.resolveResponseEncryptionParameters()!!
            assertEquals(alg, resolved.alg)
            assertEquals(if (alg.isJoseHpkeIntegrated) null else Algorithm.A256GCM, resolved.encAlgorithm)
        }

        // OpenID4VP 1.1 §5.1: encrypted_response_enc_values_supported MUST be ignored (even if
        // containing unknown/unsupported values) when Integrated HPKE is selected
        val p256Key = Crypto.createEcPrivateKey(EcCurve.P256)
        val hpke0Jwk = OpenID4VPClientMetadata.createEncryptionJwk(p256Key.publicKey, kid = "hpke0", alg = "HPKE-0")
        val reqWithIgnoredEnc = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
            nonce = "nonce-ignore-enc",
            dcqlQuery = DcqlQuery.fromJson(mdlDcql()),
        ) {
            responseEncryptionKey = p256Key.publicKey
            responseEncryptionAlg = Algorithm.HPKE_0
            clientMetadata = OpenID4VPClientMetadata(
                jwks = listOf(hpke0Jwk),
                encryptedResponseEncValuesSupported = listOf("A999GCM"),
            )
        }
        val ignoredEncParams = reqWithIgnoredEnc.resolveResponseEncryptionParameters()!!
        assertEquals(Algorithm.HPKE_0, ignoredEncParams.alg)
        assertNull(ignoredEncParams.encAlgorithm)

        // Mismatched curve / KEM / key_ops / duplicate cross-alg conflicts are rejected
        val p384Key = Crypto.createEcPrivateKey(EcCurve.P384)
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPClientMetadata.createEncryptionJwk(p384Key.publicKey, kid = "bad", alg = "HPKE-0")
        }
        if (Algorithm.HPKE_12 in supported && Algorithm.HPKE_13 in supported) {
            val mlKem1024 = Crypto.createMlKemPrivateKey(Algorithm.ML_KEM_1024)
            assertFailsWith<IllegalArgumentException> {
                OpenID4VPClientMetadata.createEncryptionJwk(mlKem1024.publicKey, kid = "bad", alg = "HPKE-12")
            }
            assertFailsWith<IllegalArgumentException> {
                OpenID4VPClientMetadata.createEncryptionJwk(mlKem1024.publicKey, kid = "bad", alg = "ECDH-ES")
            }
            // AKP key without alg in computeOpenID4VPSessionTranscript fails closed
            assertFailsWith<IllegalArgumentException> {
                computeOpenID4VPSessionTranscript(
                    requestorId = ORIGIN,
                    nonce = "n",
                    responseEncryptionKey = mlKem1024.publicKey,
                    responseUri = null,
                    responseEncryptionAlg = null,
                )
            }
            // With explicit alg, computes RFC 9964 §3.2 thumbprint cleanly
            val transcript1 = computeOpenID4VPSessionTranscript(
                requestorId = ORIGIN,
                nonce = "n",
                responseEncryptionKey = mlKem1024.publicKey,
                responseUri = null,
                responseEncryptionAlg = Algorithm.HPKE_13,
            )
            val transcript2 = computeOpenID4VPSessionTranscript(
                requestorId = ORIGIN,
                nonce = "n",
                responseEncryptionKey = mlKem1024.publicKey,
                responseUri = null,
                responseEncryptionAlg = Algorithm.HPKE_13_KE,
            )
            // RFC 9964 §3.2 includes "alg" in AKP thumbprint so HPKE-13 != HPKE-13-KE
            assertFalse(Cbor.encode(transcript1).contentEquals(Cbor.encode(transcript2)))
        }

        // Signing key_ops rejected on HPKE JWK
        val sigOpsHpkeJwk = buildJsonObject {
            hpke0Jwk.forEach { (k, v) -> put(k, v) }
            putJsonArray("key_ops") { add("sign") }
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPClientMetadata(jwks = listOf(sigOpsHpkeJwk)).selectEncryptionKey()
        }

        // Same public key advertised under two different algs fails findEncryptionKey when expectedAlg is null
        val ecdhSameKeyJwk = OpenID4VPClientMetadata.createEncryptionJwk(p256Key.publicKey, kid = "ecdh0", alg = "ECDH-ES")
        val conflictingMeta = OpenID4VPClientMetadata(jwks = listOf(hpke0Jwk, ecdhSameKeyJwk))
        assertFailsWith<IllegalArgumentException> {
            conflictingMeta.findEncryptionKey(p256Key.publicKey)
        }
        assertEquals(Algorithm.HPKE_0, conflictingMeta.findEncryptionKey(p256Key.publicKey, Algorithm.HPKE_0)?.algorithm)
        assertEquals(Algorithm.ECDH_ES, conflictingMeta.findEncryptionKey(p256Key.publicKey, Algorithm.ECDH_ES)?.algorithm)

        // Priority: explicit use="enc" beats omitted use
        val omittedUseJwk = buildJsonObject {
            OpenID4VPClientMetadata.createEncryptionJwk(p384Key.publicKey, kid = "no-use", alg = "HPKE-1")
                .forEach { (k, v) -> if (k != "use") put(k, v) }
        }
        val priorityMeta = OpenID4VPClientMetadata(jwks = listOf(omittedUseJwk, hpke0Jwk))
        assertEquals("hpke0", priorityMeta.selectEncryptionKey().kid)
    }

    @Test
    fun authorizationResponseHpkeDirectPostAndDcApiRoundTripsAndNegatives() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        val verifierId = createVerifierIdentity(harness)
        val supported = JsonWebEncryption.supportedHpkeAlgorithms()
        val algs = listOf(
            Algorithm.HPKE_0,
            Algorithm.HPKE_7,
            Algorithm.HPKE_0_KE,
            Algorithm.HPKE_3,
            Algorithm.HPKE_8,
            Algorithm.HPKE_8_KE,
            Algorithm.HPKE_9,
            Algorithm.HPKE_12,
            Algorithm.HPKE_12_KE,
            Algorithm.HPKE_13,
        ).filter { it in supported }
        val vpToken = buildVpToken { addPresentation("mdl", "cGxhY2Vob2xkZXI") }

        for (alg in algs) {
            val priv = createHpkePrivateKey(alg)
            val asym = toAsymmetricKey(priv)
            val kid = "kid-${alg.joseAlgorithmIdentifier}"

            // 1. direct_post.jwt (Success + Error, both AuthorizationRequest & explicit overloads)
            val dpReq = buildAuthorizationRequest(
                responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST_JWT,
                nonce = "dp-nonce-${alg.name}",
                dcqlQuery = DcqlQuery.fromJson(mdlDcql()),
            ) {
                responseUri = RESPONSE_URI
                state = "dp-state-${alg.name}"
                responseEncryptionKey = priv.publicKey
                responseEncryptionAlg = alg
                responseEncryptionKeyId = kid
                addVerifierIdentity(verifierId)
            }
            val dpParams = AuthorizationResponse.Success(vpToken, state = dpReq.state)
                .toEncryptedDirectPostParams(authorizationRequest = dpReq)
            val dpParsed = assertIs<AuthorizationResponse.Success>(
                AuthorizationResponse.fromDirectPostParams(
                    params = dpParams,
                    authorizationRequest = dpReq,
                    responseEncryptionKey = asym,
                    requireApv = true,
                )
            )
            assertEquals(dpReq.state, dpParsed.state)
            assertEquals(vpToken.presentations, dpParsed.vpToken.presentations)

            // Explicit-param overload for direct_post.jwt
            val dpExplicitParams = AuthorizationResponse.Error(
                error = OpenID4VPErrorCode.ACCESS_DENIED,
                errorDescription = "User declined",
                state = dpReq.state,
            ).toEncryptedDirectPostParams(
                recipientPublicKey = priv.publicKey,
                encAlgorithm = if (alg.isJoseHpkeIntegrated) null else Algorithm.A256GCM,
                nonce = dpReq.nonce,
                kid = kid,
                alg = alg,
                clientId = CLIENT_ID,
                responseUri = RESPONSE_URI,
            )
            val dpExplicitErr = assertIs<AuthorizationResponse.Error>(
                AuthorizationResponse.fromDirectPostParams(
                    params = dpExplicitParams,
                    responseEncryptionKey = asym,
                    expectedNonce = dpReq.nonce,
                    clientMetadata = dpReq.clientMetadata,
                    expectedState = dpReq.state,
                    expectedClientId = CLIENT_ID,
                    expectedResponseUri = RESPONSE_URI,
                )
            )
            assertEquals(OpenID4VPErrorCode.ACCESS_DENIED, dpExplicitErr.error)

            // Negative direct_post.jwt: wrong client_id / response_uri / nonce, missing session_info params
            assertFailsWith<IllegalStateException> {
                AuthorizationResponse.fromDirectPostParams(
                    params = dpParams,
                    responseEncryptionKey = asym,
                    expectedNonce = dpReq.nonce,
                    clientMetadata = dpReq.clientMetadata,
                    expectedState = dpReq.state,
                    expectedClientId = "x509_san_dns:wrong.example",
                    expectedResponseUri = RESPONSE_URI,
                )
            }
            assertFailsWith<IllegalStateException> {
                AuthorizationResponse.fromDirectPostParams(
                    params = dpParams,
                    responseEncryptionKey = asym,
                    expectedNonce = dpReq.nonce,
                    clientMetadata = dpReq.clientMetadata,
                    expectedState = dpReq.state,
                    expectedClientId = CLIENT_ID,
                    expectedResponseUri = "https://wrong.example/response",
                )
            }
            assertFailsWith<IllegalStateException> {
                AuthorizationResponse.fromDirectPostParams(
                    params = dpParams,
                    responseEncryptionKey = asym,
                    expectedNonce = "wrong-nonce",
                    clientMetadata = dpReq.clientMetadata,
                    expectedState = dpReq.state,
                    expectedClientId = CLIENT_ID,
                    expectedResponseUri = RESPONSE_URI,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                AuthorizationResponse.fromDirectPostParams(
                    params = dpParams,
                    responseEncryptionKey = asym,
                    expectedNonce = dpReq.nonce,
                    clientMetadata = dpReq.clientMetadata,
                    expectedState = dpReq.state,
                    expectedClientId = null,
                    expectedResponseUri = RESPONSE_URI,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                AuthorizationResponse.fromDirectPostParams(
                    params = dpParams,
                    responseEncryptionKey = asym,
                    expectedNonce = dpReq.nonce,
                    clientMetadata = dpReq.clientMetadata,
                    expectedState = dpReq.state,
                    expectedClientId = CLIENT_ID,
                    expectedResponseUri = null,
                )
            }

            // 2. dc_api.jwt (both AuthorizationRequest & explicit overloads)
            val dcReq = buildAuthorizationRequest(
                responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
                nonce = "dc-nonce-${alg.name}",
                dcqlQuery = DcqlQuery.fromJson(mdlDcql()),
            ) {
                responseEncryptionKey = priv.publicKey
                responseEncryptionAlg = alg
                responseEncryptionKeyId = kid
                expectedOrigins = listOf(ORIGIN)
                addVerifierIdentity(verifierId)
            }
            val dcData = AuthorizationResponse.Success(vpToken, state = null)
                .toEncryptedDcApiData(authorizationRequest = dcReq, origin = ORIGIN)
            val dcParsed = assertIs<AuthorizationResponse.Success>(
                AuthorizationResponse.fromDcApiData(
                    data = dcData,
                    authorizationRequest = dcReq,
                    responseEncryptionKey = asym,
                    requireApv = true,
                    origin = ORIGIN,
                )
            )
            assertEquals(vpToken.presentations, dcParsed.vpToken.presentations)

            // Negative dc_api.jwt: wrong origin, missing origin, origin:-prefixed origin
            assertFailsWith<IllegalStateException> {
                AuthorizationResponse.fromDcApiData(
                    data = dcData,
                    authorizationRequest = dcReq,
                    responseEncryptionKey = asym,
                    origin = "https://attacker.example",
                )
            }
            assertFailsWith<IllegalArgumentException> {
                AuthorizationResponse.fromDcApiData(
                    data = dcData,
                    authorizationRequest = dcReq,
                    responseEncryptionKey = asym,
                    origin = null,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                AuthorizationResponse.fromDcApiData(
                    data = dcData,
                    authorizationRequest = dcReq,
                    responseEncryptionKey = asym,
                    origin = "origin:$ORIGIN",
                )
            }
            assertFailsWith<IllegalArgumentException> {
                AuthorizationResponse.Success(vpToken)
                    .toEncryptedDcApiData(authorizationRequest = dcReq, origin = null)
            }
        }

        // Cross-algorithm substitution & disallowed enc & injected mismatched apv
        val ecPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val ecAsym = toAsymmetricKey(ecPriv)
        val hpke0Req = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
            nonce = "cross-alg-nonce",
            dcqlQuery = DcqlQuery.fromJson(mdlDcql()),
        ) {
            responseEncryptionKey = ecPriv.publicKey
            responseEncryptionAlg = Algorithm.HPKE_0
            responseEncryptionKeyId = "k-cross"
        }
        val ecdhReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
            nonce = "cross-alg-nonce",
            dcqlQuery = DcqlQuery.fromJson(mdlDcql()),
        ) {
            responseEncryptionKey = ecPriv.publicKey
            responseEncryptionAlg = Algorithm.ECDH_ES
            responseEncryptionKeyId = "k-cross"
        }
        val hpke0KeReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
            nonce = "cross-alg-nonce",
            dcqlQuery = DcqlQuery.fromJson(mdlDcql()),
        ) {
            responseEncryptionKey = ecPriv.publicKey
            responseEncryptionAlg = Algorithm.HPKE_0_KE
            responseEncryptionKeyId = "k-cross"
            clientMetadata = OpenID4VPClientMetadata(
                encryptedResponseEncValuesSupported = listOf("A256GCM"),
            )
        }
        val ecdhData = AuthorizationResponse.Success(vpToken).toEncryptedDcApiData(ecdhReq)
        val hpke0Data = AuthorizationResponse.Success(vpToken).toEncryptedDcApiData(hpke0Req, origin = ORIGIN)
        val hpke0KeData = AuthorizationResponse.Success(vpToken).toEncryptedDcApiData(hpke0KeReq, origin = ORIGIN)

        // ECDH-ES sent to HPKE-0 verifier -> rejected
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(ecdhData, hpke0Req, ecAsym, origin = ORIGIN)
        }
        // HPKE-0 sent to ECDH-ES verifier -> rejected
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(hpke0Data, ecdhReq, ecAsym, origin = ORIGIN)
        }
        // HPKE-0-KE sent to HPKE-0 verifier -> rejected
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(hpke0KeData, hpke0Req, ecAsym, origin = ORIGIN)
        }
        // HPKE-0 sent to HPKE-0-KE verifier -> rejected
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(hpke0Data, hpke0KeReq, ecAsym, origin = ORIGIN)
        }
        // Disallowed enc on HPKE-0-KE -> rejected
        val disallowedEncKeData = AuthorizationResponse.Success(vpToken).toEncryptedDcApiData(
            recipientPublicKey = ecPriv.publicKey,
            encAlgorithm = Algorithm.A128CBC_HS256,
            nonce = hpke0KeReq.nonce,
            kid = "k-cross",
            alg = Algorithm.HPKE_0_KE,
            origin = ORIGIN,
        )
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(disallowedEncKeData, hpke0KeReq, ecAsym, origin = ORIGIN)
        }
        // Injected wrong apv header on HPKE JWE fails closed
        val wrongApvHpkeJwe = JsonWebEncryption.encryptHpke(
            claimsSet = AuthorizationResponse.Success(vpToken).toJson(),
            recipientPublicKey = ecPriv.publicKey,
            alg = Algorithm.HPKE_0,
            kid = "k-cross",
            info = computeOpenID4VPDcApiHpkeSessionInfo(ORIGIN, hpke0Req.nonce),
            protectedHeaderAdditionalClaims = buildJsonObject {
                put("apv", "wrong-nonce".encodeToByteString().toByteArray().toBase64Url())
            },
        )
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(
                data = buildJsonObject { put("response", wrongApvHpkeJwe) },
                authorizationRequest = hpke0Req,
                responseEncryptionKey = ecAsym,
                origin = ORIGIN,
            )
        }

        // Explicit expectedAlg on fromDcApiData(authorizationRequest) and fromDirectPostParams(authorizationRequest)
        val noJwksDcReq = AuthorizationRequest.fromJson(
            buildJsonObject {
                put("response_type", "vp_token")
                put("response_mode", "dc_api.jwt")
                put("nonce", hpke0Req.nonce)
                put("dcql_query", mdlDcql())
            }
        )
        val noJwksDcParsed = assertIs<AuthorizationResponse.Success>(
            AuthorizationResponse.fromDcApiData(
                data = hpke0Data,
                authorizationRequest = noJwksDcReq,
                responseEncryptionKey = ecAsym,
                origin = ORIGIN,
                expectedAlg = Algorithm.HPKE_0,
            )
        )
        assertEquals(vpToken.presentations, noJwksDcParsed.vpToken.presentations)
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(
                data = ecdhData,
                authorizationRequest = noJwksDcReq,
                responseEncryptionKey = ecAsym,
                origin = ORIGIN,
                expectedAlg = Algorithm.HPKE_0,
            )
        }
        val noJwksDpReq = AuthorizationRequest.fromJson(
            buildJsonObject {
                put("response_type", "vp_token")
                put("response_mode", "direct_post.jwt")
                put("client_id", CLIENT_ID)
                put("response_uri", RESPONSE_URI)
                put("nonce", hpke0Req.nonce)
                put("dcql_query", mdlDcql())
            }
        )
        val hpke0DpParams = AuthorizationResponse.Success(vpToken).toEncryptedDirectPostParams(
            recipientPublicKey = ecPriv.publicKey,
            encAlgorithm = null,
            nonce = noJwksDpReq.nonce,
            kid = "k-cross",
            alg = Algorithm.HPKE_0,
            clientId = CLIENT_ID,
            responseUri = RESPONSE_URI,
        )
        val noJwksDpParsed = assertIs<AuthorizationResponse.Success>(
            AuthorizationResponse.fromDirectPostParams(
                params = hpke0DpParams,
                authorizationRequest = noJwksDpReq,
                responseEncryptionKey = ecAsym,
                expectedAlg = Algorithm.HPKE_0,
            )
        )
        assertEquals(vpToken.presentations, noJwksDpParsed.vpToken.presentations)
        val ecdhDpParams = AuthorizationResponse.Success(vpToken).toEncryptedDirectPostParams(
            recipientPublicKey = ecPriv.publicKey,
            encAlgorithm = Algorithm.A128GCM,
            nonce = noJwksDpReq.nonce,
            kid = "k-cross",
            alg = Algorithm.ECDH_ES,
        )
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDirectPostParams(
                params = ecdhDpParams,
                authorizationRequest = noJwksDpReq,
                responseEncryptionKey = ecAsym,
                expectedAlg = Algorithm.HPKE_0,
            )
        }

        // SoftwareSecureArea locked key throws KeyLockedException during HPKE decryption
        val storage = EphemeralStorage()
        val secureArea = SoftwareSecureArea.create(storage)
        val keyInfo = secureArea.createKey(
            alias = "hpke-locked-key",
            createKeySettings = SoftwareCreateKeySettings.Builder()
                .setAlgorithm(Algorithm.ECDH_P256)
                .setPassphraseRequired(true, "1234", PassphraseConstraints.PIN_FOUR_DIGITS)
                .build(),
        )
        val lockedReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
            nonce = "locked-nonce",
            dcqlQuery = DcqlQuery.fromJson(mdlDcql()),
        ) {
            responseEncryptionKey = keyInfo.publicKey
            responseEncryptionAlg = Algorithm.HPKE_0
            responseEncryptionKeyId = "locked-kid"
        }
        val lockedData = AuthorizationResponse.Success(vpToken).toEncryptedDcApiData(lockedReq, origin = ORIGIN)
        val lockedAsym = AsymmetricKey.anonymous(secureArea, "hpke-locked-key")
        assertFailsWith<KeyLockedException> {
            AuthorizationResponse.fromDcApiData(lockedData, lockedReq, lockedAsym, origin = ORIGIN)
        }
    }

    @Test
    fun endToEndPresentmentAndVerificationSessionWithHpkeAndPq() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val verifierId = createVerifierIdentity(harness)
        val supported = JsonWebEncryption.supportedHpkeAlgorithms()
        val testAlgs = listOf(
            Algorithm.HPKE_0,
            Algorithm.HPKE_0_KE,
            Algorithm.HPKE_8,
            Algorithm.HPKE_12,
            Algorithm.HPKE_12_KE,
        ).filter { it in supported }
        assertTrue(Algorithm.HPKE_0 in testAlgs && Algorithm.HPKE_0_KE in testAlgs)

        for (alg in testAlgs) {
            for (dcql in listOf(mdlDcql(), sdJwtDcql())) {
                val nonce = ByteString(Random.nextBytes(18))
                val state = "state-${alg.name}"
                val session = VerificationUtil.generateVerificationSessionForDcql(
                    requestTypes = listOf(
                        VerificationSession.RequestType.DC_OPENID4VP,
                        VerificationSession.RequestType.OPENID4VP_URI_SCHEME,
                    ),
                    dcql = dcql.toString(),
                    verifierIdentities = listOf(verifierId),
                    origin = ORIGIN,
                    nonce = nonce,
                    state = state,
                    encryptResponse = true,
                    responseUri = RESPONSE_URI,
                    documentTypeRepository = harness.documentTypeRepository,
                    responseEncryptionAlg = alg,
                    responseEncryptionKeyId = "session-${alg.joseAlgorithmIdentifier}",
                )

                // Verify CBOR round-trip of VerificationSession preserves Ec/MlKem/HybridKem private keys
                val restored = VerificationSession.fromCbor(session.toCbor())
                val dcReq = restored.find<VerificationSession.DcOpenID4VPRequest>()
                val uriReq = restored.find<VerificationSession.OpenID4VPUriSchemeRequest>()
                when {
                    alg.hpkeCipherSuite!!.kem.curve != null -> assertIs<EcPrivateKey>(dcReq.responseEncryptionKey)
                    alg.hpkeCipherSuite!!.kem.kemAlgorithm?.isMlKem == true ->
                        assertIs<MlKemPrivateKey>(dcReq.responseEncryptionKey)
                    alg.hpkeCipherSuite!!.kem.kemAlgorithm?.isHybridKem == true ->
                        assertIs<HybridKemPrivateKey>(dcReq.responseEncryptionKey)
                }

                // 1. W3C Digital Credentials API presentment -> VerificationSession.processDcResponse
                val dcRequestJson = restored.getDcRequest()
                val dcEnvelope = digitalCredentialsPresentment(
                    protocol = "openid4vp-v1-signed",
                    data = dcRequestJson["requests"]!!.jsonArray.single().jsonObject["data"]!!.jsonObject,
                    appId = null,
                    origin = ORIGIN,
                    preselectedDocuments = emptyList(),
                    source = harness.presentmentSource,
                )
                val dcRecord = restored.processDcResponse(dcEnvelope, requireApv = true)
                dcRecord.verifyNonce(nonce)
                val dcPresentations = dcRecord.verify(
                    atTime = Clock.System.now(),
                    documentTypeRepository = harness.documentTypeRepository,
                    zkSystemRepository = null,
                )
                assertEquals(1, dcPresentations.size)

                // 2. URI Scheme presentment (direct_post.jwt) -> VerificationSession.processOpenID4VPUriSchemeResponse
                val requestJwt = Json.parseToJsonElement(uriReq.openID4VPRequest)
                    .jsonObject["request"]!!.jsonPrimitive.content
                var postedBody = ""
                val mockFactory = object : HttpClientEngineFactory<MockEngineConfig> {
                    override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = MockEngine { req ->
                        when (req.url.toString()) {
                            "https://$DNS_NAME/oid4vp/req" -> respond(
                                content = requestJwt,
                                status = HttpStatusCode.OK,
                                headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                            )
                            RESPONSE_URI -> {
                                postedBody = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
                                respond(
                                    content = """{"redirect_uri":"https://$DNS_NAME/done"}""",
                                    status = HttpStatusCode.OK,
                                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                                )
                            }
                            else -> error("Unexpected URL ${req.url}")
                        }
                    }
                }
                val redirectUrl = uriSchemePresentment(
                    source = harness.presentmentSource,
                    uri = "openid4vp://?request_uri=https%3A%2F%2F$DNS_NAME%2Foid4vp%2Freq",
                    appId = null,
                    origin = ORIGIN,
                    httpClientEngineFactory = mockFactory,
                )
                assertEquals("https://$DNS_NAME/done", redirectUrl)
                val postedParams = postedBody.parseUrlEncodedParameters()
                val uriRecord = restored.processOpenID4VPUriSchemeResponse(
                    postedData = mapOf("response" to postedParams["response"]!!),
                    requireApv = true,
                )
                uriRecord.verifyNonce(nonce)
                val uriPresentations = uriRecord.verify(
                    atTime = Clock.System.now(),
                    documentTypeRepository = harness.documentTypeRepository,
                    zkSystemRepository = null,
                )
                assertEquals(1, uriPresentations.size)

                // 3. request_uri_method=post negotiation preserves HPKE jwks & omitted enc list
                val negotiatedJwt = restored.buildOpenID4VPUriSchemeRequestObject(
                    verifierIdentity = verifierId,
                    postedData = mapOf("wallet_nonce" to "wn-${alg.name}"),
                )
                val negotiatedReq = AuthorizationRequest.fromJwt(negotiatedJwt)
                assertEquals("wn-${alg.name}", negotiatedReq.walletNonce)
                assertEquals(alg, negotiatedReq.resolveResponseEncryptionParameters()?.alg)
                if (alg.isJoseHpkeIntegrated) {
                    assertNull(negotiatedReq.clientMetadata?.encryptedResponseEncValuesSupported)
                }
            }
        }

        // VerificationUtil.generateDcRequestDcql + decryptDcResponse with PQ/T HPKE (or HPKE-0)
        val utilAlg = if (Algorithm.HPKE_8 in supported) Algorithm.HPKE_8 else Algorithm.HPKE_0
        val utilPriv = createHpkePrivateKey(utilAlg)
        val utilNonce = ByteString(Random.nextBytes(18))
        val dcRequest = VerificationUtil.generateDcRequestDcql(
            exchangeProtocols = listOf("openid4vp-v1-signed"),
            dcql = mdlDcql(),
            nonce = utilNonce,
            origin = ORIGIN,
            responseEncryptionKey = utilPriv.publicKey,
            verifierIdentities = listOf(verifierId),
            responseEncryptionKeyId = "util-hpke",
            responseEncryptionAlg = utilAlg,
        )
        val reqEntry = (dcRequest["requests"] as JsonArray).single().jsonObject
        val dcRespEnvelope = digitalCredentialsPresentment(
            protocol = "openid4vp-v1-signed",
            data = reqEntry["data"]!!.jsonObject,
            appId = null,
            origin = ORIGIN,
            preselectedDocuments = emptyList(),
            source = harness.presentmentSource,
        )
        val decrypted = assertIs<OpenID4VPDcResponse>(
            VerificationUtil.decryptDcResponse(
                response = dcRespEnvelope,
                nonce = utilNonce,
                origin = ORIGIN,
                responseEncryptionKey = toAsymmetricKey(utilPriv),
                expectedAlg = utilAlg,
            )
        )
        val verified = VerificationUtil.verifyOpenID4VPResponse(
            now = Clock.System.now(),
            vpToken = decrypted.vpToken,
            sessionTranscript = decrypted.sessionTranscript,
            nonce = utilNonce.toByteArray().toBase64Url(),
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = null,
            queryData = QueryData.fromDcql(mdlDcql()).associateBy { it.id!! },
            expectedAudience = "origin:$ORIGIN",
            dcqlQuery = DcqlQuery.fromJson(mdlDcql()),
        )
        assertEquals(1, verified.size)

        // Multi-protocol session (DC_ISO_18013 + DC_OPENID4VP) with HPKE generates distinct P-256 key
        // for DC_ISO_18013 while using HPKE key for OpenID4VP
        val multiSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = listOf(
                VerificationSession.RequestType.DC_ISO_18013,
                VerificationSession.RequestType.DC_OPENID4VP,
            ),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            encryptResponse = true,
            documentTypeRepository = harness.documentTypeRepository,
            responseEncryptionAlg = utilAlg,
        )
        val isoReq = multiSession.find<VerificationSession.DcIso18013Request>()
        val oidReq = multiSession.find<VerificationSession.DcOpenID4VPRequest>()
        assertEquals(EcCurve.P256, isoReq.responseEncryptionKey.curve)
        assertFalse(isoReq.responseEncryptionKey.publicKey == oidReq.responseEncryptionKey?.publicKey)

        // Rejects JOSE-HPKE responseEncryptionAlg when only DC_ISO_18013 is requested
        assertFailsWith<IllegalArgumentException> {
            VerificationUtil.generateVerificationSessionForDcql(
                requestTypes = listOf(VerificationSession.RequestType.DC_ISO_18013),
                dcql = mdlDcql().toString(),
                verifierIdentities = listOf(verifierId),
                origin = ORIGIN,
                encryptResponse = true,
                documentTypeRepository = harness.documentTypeRepository,
                responseEncryptionAlg = Algorithm.HPKE_0,
            )
        }
    }
}
