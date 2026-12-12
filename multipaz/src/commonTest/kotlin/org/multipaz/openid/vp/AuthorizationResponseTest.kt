package org.multipaz.openid.vp

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.OpenID4VPErrorCode
import org.multipaz.openid.OpenID4VPErrorResponseException
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.DocumentStoreTestHarness
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.DEFAULT_MAX_JSON_DEPTH
import org.multipaz.verification.VerifierIdentity
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AuthorizationResponseTest {
    companion object {
        private const val DNS_NAME = "verifier.example"
        private const val ORIGIN = "https://$DNS_NAME"
        private const val RESPONSE_URI = "https://$DNS_NAME/response"
        private const val CLIENT_ID = "x509_san_dns:$DNS_NAME"
    }

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private fun sampleDcql(): DcqlQuery = DcqlQuery.fromJson(
        buildJsonObject {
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
    )

    private fun sampleVpToken(): VpToken = buildVpToken {
        addPresentation("mdl", "cGxhY2Vob2xkZXI")
    }

    private suspend fun createVerifierIdentity(harness: DocumentStoreTestHarness): VerifierIdentity {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCerts = harness.readerRootKey.certChain.certificates
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = key.publicKey,
            subject = X500Name.fromName("CN=Response Test Verifier"),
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

    @Test
    fun successAndErrorConstructionAndPlaintextRoundTrips() = runTest {
        val vpToken = sampleVpToken()

        // Construction invariants
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.Success(vpToken, state = "")
        }
        for (badError in listOf("", "bad code", "bad\"code", "bad\\code")) {
            assertFailsWith<IllegalArgumentException> {
                AuthorizationResponse.Error(error = badError)
            }
        }
        for (badDesc in listOf("line\nbreak", "cr\rbreak", "null\u0000byte", "del\u007fchar")) {
            assertFailsWith<IllegalArgumentException> {
                AuthorizationResponse.Error(
                    error = OpenID4VPErrorCode.ACCESS_DENIED,
                    errorDescription = badDesc,
                )
            }
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.Error(error = OpenID4VPErrorCode.ACCESS_DENIED, state = "")
        }

        val success = AuthorizationResponse.Success(vpToken = vpToken, state = "st-1")
        assertEquals(success, AuthorizationResponse.fromJson(success.toJson()))
        assertEquals(success, AuthorizationResponse.fromJsonString(success.toJsonString()))
        assertEquals(
            success,
            AuthorizationResponse.fromDcApiData(success.toDcApiData(), expectedState = "st-1"),
        )
        assertEquals(
            success,
            AuthorizationResponse.fromDirectPostParams(success.toDirectPostParams(), expectedState = "st-1"),
        )

        val err = AuthorizationResponse.Error(
            error = OpenID4VPErrorCode.ACCESS_DENIED,
            errorDescription = "User canceled",
            state = "st-err",
        )
        assertEquals(err, AuthorizationResponse.fromJson(err.toJson()))
        assertEquals(err, AuthorizationResponse.fromJsonString(err.toJsonString()))
        assertEquals(
            err,
            AuthorizationResponse.fromDcApiData(err.toDcApiData(), expectedState = "st-err"),
        )
        assertEquals(
            err,
            AuthorizationResponse.fromDirectPostParams(err.toDirectPostParams(), expectedState = "st-err"),
        )
        val thrown = err.toException()
        assertEquals(OpenID4VPErrorCode.ACCESS_DENIED, thrown.error)
        assertEquals("User canceled", thrown.errorDescription)
        assertEquals("st-err", thrown.state)

        // fromJson / fromJsonString negative cases
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromJson(buildJsonObject { put("response", "jwe") })
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromJson(
                buildJsonObject {
                    put("error", OpenID4VPErrorCode.ACCESS_DENIED)
                    put("vp_token", vpToken.toJson())
                }
            )
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromJson(buildJsonObject {})
        }
        val deep = "{".repeat(DEFAULT_MAX_JSON_DEPTH + 10) + "}".repeat(DEFAULT_MAX_JSON_DEPTH + 10)
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromJsonString(deep)
        }
    }

    @Test
    fun encryptedDirectPostAndDcApiWithCompression() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        val verifierId = createVerifierIdentity(harness)
        val encPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encKey = AsymmetricKey.AnonymousExplicit(encPrivKey)
        val clientMeta = OpenID4VPClientMetadata(
            jwks = listOf(OpenID4VPClientMetadata.createEncryptionJwk(encPrivKey.publicKey, kid = "k-enc")),
            encryptedResponseEncValuesSupported = listOf("A256GCM"),
        )

        val dpReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST_JWT,
            nonce = "nonce-dp-enc",
            dcqlQuery = sampleDcql(),
        ) {
            responseUri = RESPONSE_URI
            state = "state-dp"
            responseEncryptionKey = encPrivKey.publicKey
            responseEncryptionKeyId = "k-enc"
            clientMetadata = clientMeta
            addVerifierIdentity(verifierId)
        }
        val dcReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
            nonce = "nonce-dc-enc",
            dcqlQuery = sampleDcql(),
        ) {
            origin = ORIGIN
            state = "state-dc"
            responseEncryptionKey = encPrivKey.publicKey
            responseEncryptionKeyId = "k-enc"
            clientMetadata = clientMeta
            addVerifierIdentity(verifierId)
        }

        val dpSuccess = AuthorizationResponse.Success(sampleVpToken(), state = "state-dp")
        val dpParams = dpSuccess.toEncryptedDirectPostParams(dpReq, compressionLevel = 6)
        assertNull(dpParams["state"], "state must not leak outside JWE on direct_post.jwt")
        assertTrue(dpParams.containsKey("response"))
        assertEquals(
            dpSuccess,
            AuthorizationResponse.fromDirectPostParams(
                params = dpParams,
                authorizationRequest = dpReq,
                responseEncryptionKey = encKey,
                requireApv = true,
            ),
        )

        val dcSuccess = AuthorizationResponse.Success(sampleVpToken(), state = "state-dc")
        val dcData = dcSuccess.toEncryptedDcApiData(dcReq, compressionLevel = 6)
        assertNull(dcData["state"])
        assertEquals(
            dcSuccess,
            AuthorizationResponse.fromDcApiData(
                data = dcData,
                authorizationRequest = dcReq,
                responseEncryptionKey = encKey,
                requireApv = true,
            ),
        )

        // Encrypted error response round-trip (Section 8.3 + 8.5)
        val dcErr = AuthorizationResponse.Error(
            error = OpenID4VPErrorCode.INVALID_TRANSACTION_DATA,
            errorDescription = "Bad hash",
            state = "state-dc",
        )
        val parsedDcErr = AuthorizationResponse.fromDcApiData(
            data = dcErr.toEncryptedDcApiData(dcReq),
            authorizationRequest = dcReq,
            responseEncryptionKey = encKey,
            requireApv = true,
        )
        assertEquals(dcErr, parsedDcErr)

        // Encrypted session unencrypted error fallback (Section 8.5)
        val fallbackErrParams = mapOf(
            "error" to OpenID4VPErrorCode.WALLET_UNAVAILABLE,
            "state" to "state-dp",
        )
        val parsedFallback = AuthorizationResponse.fromDirectPostParams(
            params = fallbackErrParams,
            authorizationRequest = dpReq,
            responseEncryptionKey = encKey,
        )
        val errObj = assertIs<AuthorizationResponse.Error>(parsedFallback)
        assertEquals(OpenID4VPErrorCode.WALLET_UNAVAILABLE, errObj.error)

        // Zip-bomb / decompression limit rejection
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(
                data = dcData,
                authorizationRequest = dcReq,
                responseEncryptionKey = encKey,
                maxDecompressedSize = 5,
            )
        }
    }

    @Test
    fun responseParsingRejectionsAndStatePriority() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        val verifierId = createVerifierIdentity(harness)
        val encPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encKey = AsymmetricKey.AnonymousExplicit(encPrivKey)
        val clientMeta = OpenID4VPClientMetadata(
            jwks = listOf(OpenID4VPClientMetadata.createEncryptionJwk(encPrivKey.publicKey, kid = "k1")),
            encryptedResponseEncValuesSupported = listOf("A128GCM"),
        )
        val encDpReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST_JWT,
            nonce = "n-check",
            dcqlQuery = sampleDcql(),
        ) {
            responseUri = RESPONSE_URI
            state = "expected-s"
            responseEncryptionKey = encPrivKey.publicKey
            responseEncryptionKeyId = "k1"
            clientMetadata = clientMeta
            addVerifierIdentity(verifierId)
        }
        val plainDcReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API,
            nonce = "n-plain",
            dcqlQuery = sampleDcql(),
        )

        // Request-bound mode & key consistency guards
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("vp_token" to sampleVpToken().toJsonString()),
                authorizationRequest = plainDcReq,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to "x"),
                authorizationRequest = encDpReq,
                responseEncryptionKey = null,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(
                data = buildJsonObject {},
                authorizationRequest = plainDcReq,
                responseEncryptionKey = encKey,
            )
        }

        // apv / kid / enc rejections
        val wrongApvJwe = JsonWebEncryption.encrypt(
            claimsSet = AuthorizationResponse.Success(sampleVpToken(), state = "expected-s").toJson(),
            recipientPublicKey = encPrivKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = "wrong-nonce".encodeToByteString(),
            kid = "k1",
        )
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to wrongApvJwe),
                authorizationRequest = encDpReq,
                responseEncryptionKey = encKey,
                requireApv = true,
            )
        }
        val missingApvJwe = JsonWebEncryption.encrypt(
            claimsSet = AuthorizationResponse.Success(sampleVpToken(), state = "expected-s").toJson(),
            recipientPublicKey = encPrivKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = null,
            kid = "k1",
        )
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to missingApvJwe),
                authorizationRequest = encDpReq,
                responseEncryptionKey = encKey,
                requireApv = true,
            )
        }
        val wrongKidJwe = JsonWebEncryption.encrypt(
            claimsSet = AuthorizationResponse.Success(sampleVpToken(), state = "expected-s").toJson(),
            recipientPublicKey = encPrivKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = "n-check".encodeToByteString(),
            kid = "wrong-kid",
        )
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to wrongKidJwe),
                authorizationRequest = encDpReq,
                responseEncryptionKey = encKey,
            )
        }
        val wrongEncJwe = JsonWebEncryption.encrypt(
            claimsSet = AuthorizationResponse.Success(sampleVpToken(), state = "expected-s").toJson(),
            recipientPublicKey = encPrivKey.publicKey,
            encAlg = Algorithm.A256GCM,
            apu = null,
            apv = "n-check".encodeToByteString(),
            kid = "k1",
        )
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to wrongEncJwe),
                authorizationRequest = encDpReq,
                responseEncryptionKey = encKey,
            )
        }

        // JOSE-HPKE JWEs must be rejected by OpenID4VP (which pins ECDH-ES) even when requireApv=false
        val hpkeIntegratedJwe = JsonWebEncryption.encryptHpke(
            claimsSet = AuthorizationResponse.Success(sampleVpToken(), state = "expected-s").toJson(),
            recipientPublicKey = encPrivKey.publicKey,
            alg = Algorithm.HPKE_0,
            kid = "k1",
        )
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to hpkeIntegratedJwe),
                authorizationRequest = encDpReq,
                responseEncryptionKey = encKey,
                requireApv = false,
            )
        }
        val hpkeKeyEncJwe = JsonWebEncryption.encryptHpke(
            claimsSet = AuthorizationResponse.Success(sampleVpToken(), state = "expected-s").toJson(),
            recipientPublicKey = encPrivKey.publicKey,
            alg = Algorithm.HPKE_0_KE,
            encAlg = Algorithm.A128GCM,
            kid = "k1",
        )
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to hpkeKeyEncJwe),
                authorizationRequest = encDpReq,
                responseEncryptionKey = encKey,
                requireApv = false,
            )
        }

        // Encrypted payload containing nested 'response' is rejected for both DC API and direct_post
        val nestedResponseJwe = JsonWebEncryption.encrypt(
            claimsSet = buildJsonObject {
                put("response", "nested-jwe")
                put("vp_token", sampleVpToken().toJson())
                put("state", "expected-s")
            },
            recipientPublicKey = encPrivKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = "n-check".encodeToByteString(),
            kid = "k1",
        )
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to nestedResponseJwe),
                authorizationRequest = encDpReq,
                responseEncryptionKey = encKey,
            )
        }
        val encDcReq = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
            nonce = "n-check",
            dcqlQuery = sampleDcql(),
        ) {
            origin = ORIGIN
            state = "expected-s"
            responseEncryptionKey = encPrivKey.publicKey
            responseEncryptionKeyId = "k1"
            clientMetadata = clientMeta
            addVerifierIdentity(verifierId)
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(
                data = buildJsonObject { put("response", nestedResponseJwe) },
                authorizationRequest = encDcReq,
                responseEncryptionKey = encKey,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(
                data = buildJsonObject { put("response", hpkeIntegratedJwe) },
                authorizationRequest = encDcReq,
                responseEncryptionKey = encKey,
                requireApv = false,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDcApiData(
                data = buildJsonObject { put("response", hpkeKeyEncJwe) },
                authorizationRequest = encDcReq,
                responseEncryptionKey = encKey,
                requireApv = false,
            )
        }

        // Encrypted payload containing both error and vp_token is rejected
        val bothInJwe = JsonWebEncryption.encrypt(
            claimsSet = buildJsonObject {
                put("error", OpenID4VPErrorCode.ACCESS_DENIED)
                put("vp_token", sampleVpToken().toJson())
                put("state", "expected-s")
            },
            recipientPublicKey = encPrivKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = "n-check".encodeToByteString(),
            kid = "k1",
        )
        assertFailsWith<IllegalArgumentException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to bothInJwe),
                authorizationRequest = encDpReq,
                responseEncryptionKey = encKey,
            )
        }

        // State mismatch / unexpected state rejected BEFORE returning Error (no OpenID4VPErrorResponseException leak)
        val mismatchErrJwe = JsonWebEncryption.encrypt(
            claimsSet = buildJsonObject {
                put("error", OpenID4VPErrorCode.ACCESS_DENIED)
                put("state", "wrong-s")
            },
            recipientPublicKey = encPrivKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = "n-check".encodeToByteString(),
            kid = "k1",
        )
        assertFailsWith<InvalidRequestException> {
            val res = AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to mismatchErrJwe),
                authorizationRequest = encDpReq,
                responseEncryptionKey = encKey,
            )
            if (res is AuthorizationResponse.Error) throw res.toException()
        }
        assertFailsWith<InvalidRequestException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("error" to OpenID4VPErrorCode.ACCESS_DENIED, "state" to "wrong-s"),
                authorizationRequest = encDpReq,
                responseEncryptionKey = encKey,
            )
        }
        assertFailsWith<InvalidRequestException> {
            AuthorizationResponse.fromDcApiData(
                data = buildJsonObject {
                    put("error", OpenID4VPErrorCode.ACCESS_DENIED)
                    put("state", "unexpected-s")
                },
                authorizationRequest = plainDcReq,
            )
        }

        // Mismatched outer state alongside valid encrypted JWE fails
        val validErrJwe = JsonWebEncryption.encrypt(
            claimsSet = buildJsonObject {
                put("error", OpenID4VPErrorCode.ACCESS_DENIED)
                put("state", "expected-s")
            },
            recipientPublicKey = encPrivKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = "n-check".encodeToByteString(),
            kid = "k1",
        )
        assertFailsWith<InvalidRequestException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to validErrJwe, "state" to "spoofed-outer"),
                authorizationRequest = encDpReq,
                responseEncryptionKey = encKey,
            )
        }

        // Invalid DC API field JSON types fail with IllegalArgumentException
        for (badData in listOf(
            buildJsonObject { put("state", 123); put("vp_token", sampleVpToken().toJson()) },
            buildJsonObject { put("vp_token", "bare-string") },
            buildJsonObject { put("error", 42) },
            buildJsonObject { put("error", OpenID4VPErrorCode.ACCESS_DENIED); put("error_description", 99) },
            buildJsonObject { put("response", "unexpected-in-plain") },
        )) {
            assertFailsWith<IllegalArgumentException> {
                AuthorizationResponse.fromDcApiData(
                    data = badData,
                    authorizationRequest = plainDcReq,
                )
            }
        }

        // Unencrypted mode rejects empty error on OpenID4VPErrorResponseException
        assertFailsWith<IllegalArgumentException> {
            OpenID4VPErrorResponseException(error = "", errorDescription = null)
        }

        // Public explicit-parameter overloads fail closed by default on unsolicited state & missing nonce
        val unexpectedStateSuccess = AuthorizationResponse.Success(sampleVpToken(), state = "unsolicited")
        val unexpectedStateErr = AuthorizationResponse.Error(
            error = OpenID4VPErrorCode.ACCESS_DENIED,
            state = "unsolicited",
        )
        assertFailsWith<InvalidRequestException> {
            AuthorizationResponse.fromDirectPostParams(params = unexpectedStateSuccess.toDirectPostParams())
        }
        assertFailsWith<InvalidRequestException> {
            AuthorizationResponse.fromDirectPostParams(params = unexpectedStateErr.toDirectPostParams())
        }
        assertFailsWith<InvalidRequestException> {
            AuthorizationResponse.fromDcApiData(data = unexpectedStateSuccess.toDcApiData())
        }
        assertFailsWith<InvalidRequestException> {
            AuthorizationResponse.fromDcApiData(data = unexpectedStateErr.toDcApiData())
        }
        val unsolicitedEncJwe = JsonWebEncryption.encrypt(
            claimsSet = unexpectedStateSuccess.toJson(),
            recipientPublicKey = encPrivKey.publicKey,
            encAlg = Algorithm.A128GCM,
            apu = null,
            apv = "n-check".encodeToByteString(),
            kid = "k1",
        )
        assertFailsWith<InvalidRequestException> {
            AuthorizationResponse.fromDirectPostParams(
                params = mapOf("response" to unsolicitedEncJwe),
                responseEncryptionKey = encKey,
                expectedNonce = "n-check",
                clientMetadata = clientMeta,
            )
        }
        assertFailsWith<InvalidRequestException> {
            AuthorizationResponse.fromDcApiData(
                data = buildJsonObject { put("response", unsolicitedEncJwe) },
                responseEncryptionKey = encKey,
                expectedNonce = "n-check",
                clientMetadata = clientMeta,
            )
        }
        // Positive opt-in control when caller explicitly sets rejectUnexpectedState = false
        assertEquals(
            unexpectedStateSuccess,
            AuthorizationResponse.fromDirectPostParams(
                params = unexpectedStateSuccess.toDirectPostParams(),
                rejectUnexpectedState = false,
            ),
        )
        assertEquals(
            unexpectedStateSuccess,
            AuthorizationResponse.fromDcApiData(
                data = unexpectedStateSuccess.toDcApiData(),
                rejectUnexpectedState = false,
            ),
        )
        // Requires non-empty expectedNonce when responseEncryptionKey is supplied
        for (missingNonce in listOf(null, "")) {
            assertFailsWith<IllegalArgumentException> {
                AuthorizationResponse.fromDirectPostParams(
                    params = mapOf("response" to unsolicitedEncJwe),
                    responseEncryptionKey = encKey,
                    expectedNonce = missingNonce,
                    clientMetadata = clientMeta,
                    rejectUnexpectedState = false,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                AuthorizationResponse.fromDcApiData(
                    data = buildJsonObject { put("response", unsolicitedEncJwe) },
                    responseEncryptionKey = encKey,
                    expectedNonce = missingNonce,
                    clientMetadata = clientMeta,
                    rejectUnexpectedState = false,
                )
            }
        }
    }
}
