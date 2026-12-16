package org.multipaz.openid.vp

import io.ktor.http.parseUrlEncodedParameters
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.SignatureVerificationException
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509CertChainValidationException
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.openid.OpenID4VPWalletMetadata
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.DocumentStoreTestHarness
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.DEFAULT_MAX_JSON_DEPTH
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.verification.VerifierIdentity
import org.multipaz.webtoken.buildJwt
import org.multipaz.webtoken.buildMultisignedJwt
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class AuthorizationRequestTest {
    companion object {
        private const val DNS_NAME = "verifier.example"
        private const val ORIGIN = "https://$DNS_NAME"
        private const val OTHER_ORIGIN = "https://other.example"
        private const val RESPONSE_URI = "https://$DNS_NAME/response"
        private const val REQUEST_URI = "https://$DNS_NAME/oid4vp/request"
        private const val CLIENT_ID = "x509_san_dns:$DNS_NAME"
        private const val PARTNER_DNS = "partner.example"
        private const val PARTNER_CLIENT_ID = "x509_san_dns:$PARTNER_DNS"
    }

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private suspend fun setupHarness(): DocumentStoreTestHarness {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harness.provisionMdoc(
            displayName = "Test mDL",
            docType = DrivingLicense.MDL_DOCTYPE,
            data = mapOf(
                DrivingLicense.MDL_NAMESPACE to listOf(
                    "given_name" to Tstr("Erika"),
                    "family_name" to Tstr("Mustermann"),
                    "age_over_21" to Simple.TRUE,
                )
            ),
        )
        harness.documentTypeRepository.addTransactionType(PaymentTransaction)
        return harness
    }

    private suspend fun createVerifierIdentity(
        harness: DocumentStoreTestHarness,
        dnsName: String = DNS_NAME,
        curve: EcCurve = EcCurve.P256,
        validFrom: Instant = harness.validFrom,
        validUntil: Instant = harness.validUntil,
        useHashClientId: Boolean = false,
    ): VerifierIdentity {
        val key = Crypto.createEcPrivateKey(curve)
        val rootCerts = harness.readerRootKey.certChain.certificates
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = key.publicKey,
            subject = X500Name.fromName("CN=Test Verifier $dnsName"),
            dnsName = dnsName,
            serial = ASN1Integer.fromRandom(128),
            validFrom = validFrom,
            validUntil = validUntil,
        )
        val certChain = X509CertChain(listOf(readerCert) + rootCerts)
        val clientId = if (useHashClientId) {
            "x509_hash:" + Crypto.digest(Algorithm.SHA256, readerCert.encoded).toBase64Url()
        } else {
            "x509_san_dns:$dnsName"
        }
        return VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(
                privateKey = key,
                certChain = certChain,
            ),
            clientId = clientId,
        )
    }

    private fun mdlDcql(): DcqlQuery = DcqlQuery.fromJson(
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

    @Test
    fun buildModesSignaturesRoundTripAndUri() = runTest {
        val harness = setupHarness()
        val v1 = createVerifierIdentity(harness, DNS_NAME)
        val v2 = createVerifierIdentity(harness, PARTNER_DNS)
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val txJson = PaymentTransaction.serializeOpenId4VpRequest(
            payload = PaymentTransaction.sampleData.payload,
            credentialIds = listOf("mdl"),
            hashAlgorithms = listOf(Algorithm.SHA256),
        )
        val dcql = mdlDcql()

        // 1. Unsigned DC_API
        val unsignedDc = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API,
            nonce = "nonce-unsigned",
            dcqlQuery = dcql,
        ) {
            state = "s-1"
            addTransactionData(txJson)
            putAdditionalClaim("custom_param", JsonPrimitive("custom_val"))
        }
        assertFalse(unsignedDc.isSigned)
        assertFalse(unsignedDc.isMultisigned)
        assertNull(unsignedDc.requestJwt)
        assertEquals(AuthorizationRequest.PROTOCOL_DC_API_UNSIGNED, unsignedDc.dcApiProtocol)
        assertTrue(unsignedDc.requesterIdentities.isEmpty())
        assertEquals(listOf(txJson), unsignedDc.decodeTransactionData())
        assertEquals(unsignedDc, AuthorizationRequest.fromJsonString(unsignedDc.toJsonString()))
        assertEquals(
            unsignedDc,
            AuthorizationRequest.fromDcApiData(unsignedDc.dcApiProtocol, unsignedDc.toDcApiData()),
        )
        assertEquals(
            JsonPrimitive("custom_val"),
            unsignedDc.toDcApiRequest()["data"]!!.jsonObject["custom_param"],
        )

        // 2. Single-signed DC_API_JWT with custom expectedOrigins
        val signedDcJwt = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
            nonce = "nonce-signed-dc",
            dcqlQuery = dcql,
        ) {
            origin = ORIGIN
            expectedOrigins = listOf(ORIGIN, OTHER_ORIGIN)
            responseEncryptionKey = encKey
            responseEncryptionKeyId = "kid-1"
            addVerifierIdentity(v1)
        }
        assertTrue(signedDcJwt.isSigned)
        assertFalse(signedDcJwt.isMultisigned)
        val compactJwt = assertNotNull(signedDcJwt.requestJwt)
        assertEquals(AuthorizationRequest.PROTOCOL_DC_API_SIGNED, signedDcJwt.dcApiProtocol)
        assertEquals("kid-1", signedDcJwt.resolveResponseEncryptionParameters()?.kid)
        assertFailsWith<IllegalStateException> {
            signedDcJwt.requesterIdentities
        }
        val parsedSigned = AuthorizationRequest.fromDcApiData(signedDcJwt.dcApiProtocol, signedDcJwt.toDcApiData())
        assertEquals(signedDcJwt, parsedSigned)
        assertEquals(compactJwt, parsedSigned.requestJwt)
        assertFailsWith<IllegalStateException> {
            parsedSigned.requesterIdentities
        }
        val signedIds = parsedSigned.verifySignatures()
        assertEquals(
            listOf(OpenID4VPRequesterIdentity(X509CertChain(listOf(v1.key.certChain!!.certificates.first())), v1.clientId!!)),
            signedIds,
        )
        assertEquals(signedIds, parsedSigned.requesterIdentities)

        // 3. Multisigned DC_API_JWT
        val multiDc = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DC_API_JWT,
            nonce = "nonce-multi",
            dcqlQuery = dcql,
        ) {
            origin = ORIGIN
            responseEncryptionKey = encKey
            addVerifierIdentities(listOf(v1, v2))
            walletNonce = "wn-ignored-or-allowed"
        }
        assertTrue(multiDc.isSigned)
        assertTrue(multiDc.isMultisigned)
        assertEquals(AuthorizationRequest.PROTOCOL_DC_API_MULTISIGNED, multiDc.dcApiProtocol)
        assertNull(multiDc.clientId)
        val multiRaw = assertNotNull(multiDc.requestJwt)
        val parsedMulti = AuthorizationRequest.fromMultisignedJwsString(multiRaw)
        assertEquals(multiDc, parsedMulti)
        assertFailsWith<IllegalStateException> { parsedMulti.requesterIdentities }
        val multiIds = parsedMulti.verifySignatures()
        assertEquals(2, multiIds.size)
        assertEquals(setOf(CLIENT_ID, PARTNER_CLIENT_ID), multiIds.map { it.clientId }.toSet())

        // Wrapped under { "request": ... } per Appendix A.3.2.2 also parses identically
        val wrappedMulti = AuthorizationRequest.fromDcApiData(
            AuthorizationRequest.PROTOCOL_DC_API_MULTISIGNED,
            buildJsonObject { put("request", multiDc.toDcApiData()) },
        )
        assertEquals(multiDc, wrappedMulti)
        assertEquals(2, wrappedMulti.verifySignatures().size)

        // 4. Single-signed DIRECT_POST and DIRECT_POST_JWT + authorization URI
        val directPostPlain = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST,
            nonce = "nonce-dp",
            dcqlQuery = dcql,
        ) {
            responseUri = RESPONSE_URI
            state = "dp-state"
            addVerifierIdentity(v1)
        }
        assertFailsWith<IllegalStateException> { directPostPlain.dcApiProtocol }
        val authUri = directPostPlain.buildAuthorizationRequestUri(
            requestUri = REQUEST_URI,
            requestUriMethod = "post",
            scheme = "mdoc-openid4vp",
        )
        assertTrue(authUri.startsWith("mdoc-openid4vp://?"))
        val parsedParams = authUri.substringAfter('?').parseUrlEncodedParameters()
        assertEquals(CLIENT_ID, parsedParams["client_id"])
        assertEquals(REQUEST_URI, parsedParams["request_uri"])
        assertEquals("post", parsedParams["request_uri_method"])

        val directPostEnc = buildAuthorizationRequest(
            responseMode = AuthorizationRequest.ResponseMode.DIRECT_POST_JWT,
            nonce = "nonce-dp-jwt",
            dcqlQuery = dcql,
        ) {
            responseUri = RESPONSE_URI
            responseEncryptionKey = encKey
            addVerifierIdentity(v1)
        }
        assertEquals(
            AuthorizationRequest.ResponseMode.DIRECT_POST_JWT,
            AuthorizationRequest.fromJwt(directPostEnc.requestJwt!!).responseMode,
        )
        assertEquals(
            OpenID4VPClientMetadata.DEFAULT_ENCRYPTED_RESPONSE_ENC_VALUES,
            directPostEnc.clientMetadata?.encryptedResponseEncValuesSupported,
        )
    }

    @Test
    fun builderRejectsInvalidConfigurations() = runTest {
        val harness = setupHarness()
        val v1 = createVerifierIdentity(harness, DNS_NAME)
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val dcql = mdlDcql()

        // DC_API with responseUri
        assertFailsWith<IllegalArgumentException> {
            buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DC_API, "n", dcql) {
                responseUri = RESPONSE_URI
            }
        }
        // DIRECT_POST without responseUri
        assertFailsWith<IllegalArgumentException> {
            buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DIRECT_POST, "n", dcql) {
                addVerifierIdentity(v1)
            }
        }
        // expectedOrigins on unsigned or DIRECT_POST
        assertFailsWith<IllegalArgumentException> {
            buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DC_API, "n", dcql) {
                expectedOrigins = listOf(ORIGIN)
            }
        }
        assertFailsWith<IllegalArgumentException> {
            buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DIRECT_POST, "n", dcql) {
                responseUri = RESPONSE_URI
                expectedOrigins = listOf(ORIGIN)
                addVerifierIdentity(v1)
            }
        }
        // Missing origin for signed DC_API when expectedOrigins is null
        assertFailsWith<IllegalArgumentException> {
            buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DC_API, "n", dcql) {
                addVerifierIdentity(v1)
            }
        }
        // walletNonce on unsigned request
        assertFailsWith<IllegalArgumentException> {
            buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DC_API, "n", dcql) {
                walletNonce = "wn"
            }
        }
        // Non-positive expiresIn or blank audience
        assertFailsWith<IllegalArgumentException> {
            buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DIRECT_POST, "n", dcql) {
                responseUri = RESPONSE_URI
                expiresIn = 0.seconds
                addVerifierIdentity(v1)
            }
        }
        assertFailsWith<IllegalArgumentException> {
            buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DIRECT_POST, "n", dcql) {
                responseUri = RESPONSE_URI
                audience = "   "
                addVerifierIdentity(v1)
            }
        }
        // Reserved origin:/web-origin: or blank clientId on verifierIdentity
        for (badCid in listOf(null, "  ", "origin:$ORIGIN", "web-origin:$ORIGIN")) {
            assertFailsWith<IllegalArgumentException> {
                buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DIRECT_POST, "n", dcql) {
                    responseUri = RESPONSE_URI
                    addVerifierIdentity(VerifierIdentity(v1.key, badCid))
                }
            }
        }
        // putAdditionalClaim rejects redirect_uri and standard claims
        for (forbidden in listOf("redirect_uri", "nonce", "client_id", "dcql_query", "response_mode")) {
            assertFailsWith<IllegalArgumentException> {
                buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DC_API, "n", dcql) {
                    putAdditionalClaim(forbidden, JsonPrimitive("x"))
                }
            }
        }
        // Encryption key / ResponseMode mismatches
        assertFailsWith<IllegalArgumentException> {
            buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DC_API_JWT, "n", dcql) {}
        }
        assertFailsWith<IllegalArgumentException> {
            buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DC_API, "n", dcql) {
                responseEncryptionKey = encKey
            }
        }
        val otherKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val customJwk = OpenID4VPClientMetadata.createEncryptionJwk(encKey, kid = "k1")
        assertFailsWith<IllegalArgumentException> {
            buildAuthorizationRequest(AuthorizationRequest.ResponseMode.DC_API_JWT, "n", dcql) {
                responseEncryptionKey = otherKey
                clientMetadata = OpenID4VPClientMetadata(jwks = listOf(customJwk))
            }
        }
    }

    @Test
    fun wireParsingRejectsMalformedInputs() = runTest {
        val harness = setupHarness()
        val v1 = createVerifierIdentity(harness, DNS_NAME)
        val dcql = mdlDcql()
        val validJson = buildAuthorizationRequest(
            AuthorizationRequest.ResponseMode.DC_API,
            "n-parse",
            dcql,
        ).toJson()

        fun withField(key: String, value: JsonElement): JsonObject = buildJsonObject {
            for ((k, v) in validJson) {
                if (k != key) put(k, v)
            }
            put(key, value)
        }

        val badJsonRequests = listOf(
            withField("response_type", JsonPrimitive("id_token")),
            withField("response_mode", JsonPrimitive("query")),
            withField("nonce", JsonPrimitive("")),
            withField("redirect_uri", JsonPrimitive("$ORIGIN/cb")),
            withField("response_uri", JsonPrimitive(RESPONSE_URI)),
            withField("state", JsonPrimitive("")),
            withField("wallet_nonce", JsonPrimitive("")),
            withField("transaction_data", buildJsonArray {}),
            withField("transaction_data", buildJsonArray { add(123) }),
            withField("transaction_data", buildJsonArray { add("") }),
            withField("expected_origins", buildJsonArray {}),
            withField("expected_origins", buildJsonArray { add("  ") }),
            withField("exp", JsonPrimitive("not-a-timestamp")),
            withField("iat", JsonPrimitive(true)),
            withField("aud", buildJsonArray {}),
            withField("aud", JsonPrimitive("   ")),
        )
        for (bad in badJsonRequests) {
            assertFailsWith<IllegalArgumentException> {
                AuthorizationRequest.fromJson(bad)
            }
        }

        // Excessive nesting depth and invalid JSON
        val deepJson = "{".repeat(DEFAULT_MAX_JSON_DEPTH + 10) + "}".repeat(DEFAULT_MAX_JSON_DEPTH + 10)
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromJsonString(deepJson)
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromJsonString("not-json")
        }

        // Multisigned payload containing client_id is rejected
        val badMultiWithClientId = buildMultisignedJwt(
            keys = listOf(v1.key),
            type = AuthorizationRequest.REQUEST_OBJECT_JWT_TYPE,
            header = { put("client_id", v1.clientId!!) },
        ) {
            for ((k, v) in validJson) put(k, v)
            put("client_id", v1.clientId!!)
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromMultisignedJws(badMultiWithClientId)
        }

        // fromDcApiData rejects mismatched envelopes and direct_post response modes
        val signedDc = buildAuthorizationRequest(
            AuthorizationRequest.ResponseMode.DC_API,
            "n-signed",
            dcql,
        ) {
            origin = ORIGIN
            addVerifierIdentity(v1)
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromDcApiData(
                AuthorizationRequest.PROTOCOL_DC_API_UNSIGNED,
                signedDc.toDcApiData(),
            )
        }
        val directPost = buildAuthorizationRequest(
            AuthorizationRequest.ResponseMode.DIRECT_POST,
            "n-dp",
            dcql,
        ) {
            responseUri = RESPONSE_URI
            addVerifierIdentity(v1)
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromDcApiData(
                AuthorizationRequest.PROTOCOL_DC_API_SIGNED,
                buildJsonObject { put("request", directPost.requestJwt!!) },
            )
        }
    }

    @Test
    fun signatureVerificationGatingAndAdversarialChecks() = runTest {
        val harness = setupHarness()
        val now = Clock.System.now()
        val v1 = createVerifierIdentity(harness, DNS_NAME, useHashClientId = true)
        val v2 = createVerifierIdentity(harness, PARTNER_DNS)
        val dcql = mdlDcql()

        val validSigned = buildAuthorizationRequest(
            AuthorizationRequest.ResponseMode.DIRECT_POST,
            "nonce-sig",
            dcql,
        ) {
            responseUri = RESPONSE_URI
            walletNonce = "expected-wn"
            addVerifierIdentity(v1)
        }
        val validCompact = validSigned.requestJwt!!

        // Accessing requesterIdentities prior to verifySignatures() fails closed
        val parsed = AuthorizationRequest.fromJwt(validCompact)
        assertFailsWith<IllegalStateException> {
            parsed.requesterIdentities
        }
        val verifiedIds = parsed.verifySignatures(
            atTime = now,
            expectedClientId = v1.clientId,
            expectedWalletNonce = "expected-wn",
        )
        assertEquals(1, verifiedIds.size)
        assertEquals(v1.clientId, parsed.requesterIdentities.single().clientId)

        // expectedClientId and expectedWalletNonce mismatches fail
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromJwt(validCompact).verifySignatures(
                atTime = now,
                expectedClientId = "x509_san_dns:wrong.example",
            )
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromJwt(validCompact).verifySignatures(
                atTime = now,
                expectedWalletNonce = "wrong-wn",
            )
        }

        // Tampered payload fails with SignatureVerificationException and keeps identities locked
        val parts = validCompact.split('.').toMutableList()
        val tamperedPayload = parsed.toJson().let { orig ->
            buildJsonObject {
                for ((k, v) in orig) {
                    if (k == "nonce") put(k, "tampered-nonce") else put(k, v)
                }
            }.toString().encodeToByteString().toBase64Url()
        }
        parts[1] = tamperedPayload
        val tamperedReq = AuthorizationRequest.fromJwt(parts.joinToString("."))
        assertFailsWith<SignatureVerificationException> {
            tamperedReq.verifySignatures(atTime = now)
        }
        assertFailsWith<IllegalStateException> {
            tamperedReq.requesterIdentities
        }

        // Floating-point expired exp fails fail-closed
        val basePayload = parsed.toJson()
        val expiredFloatJwt = buildJwt(
            key = v1.key,
            type = AuthorizationRequest.REQUEST_OBJECT_JWT_TYPE,
            creationTime = Instant.DISTANT_PAST,
        ) {
            for ((k, v) in basePayload) {
                if (k != "exp") put(k, v)
            }
            put("exp", (now - 10.seconds).epochSeconds.toDouble() + 0.5)
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromJwt(expiredFloatJwt).verifySignatures(atTime = now)
        }

        // Future nbf, future iat, wrong aud, wrong typ, unsupported crit all fail
        val futureNbfJwt = buildJwt(key = v1.key, type = AuthorizationRequest.REQUEST_OBJECT_JWT_TYPE) {
            for ((k, v) in basePayload) {
                if (k != "nbf" && k != "exp") put(k, v)
            }
            put("nbf", (now + 10.minutes).epochSeconds)
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromJwt(futureNbfJwt).verifySignatures(atTime = now)
        }

        val futureIatJwt = buildJwt(key = v1.key, type = AuthorizationRequest.REQUEST_OBJECT_JWT_TYPE) {
            for ((k, v) in basePayload) {
                if (k != "iat" && k != "exp") put(k, v)
            }
            put("iat", (now + 10.minutes).epochSeconds)
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromJwt(futureIatJwt).verifySignatures(atTime = now)
        }

        val wrongAudJwt = buildJwt(key = v1.key, type = AuthorizationRequest.REQUEST_OBJECT_JWT_TYPE) {
            for ((k, v) in basePayload) {
                if (k != "aud") put(k, v)
            }
            put("aud", "https://wrong.audience.example")
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromJwt(wrongAudJwt).verifySignatures(atTime = now)
        }

        val wrongTypJwt = buildJwt(key = v1.key, type = "JWT") {
            for ((k, v) in basePayload) put(k, v)
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromJwt(wrongTypJwt).verifySignatures(atTime = now)
        }

        val critJwt = buildJwt(
            key = v1.key,
            type = AuthorizationRequest.REQUEST_OBJECT_JWT_TYPE,
            header = {
                putJsonArray("crit") { add("unsupported_ext") }
                put("unsupported_ext", true)
            },
        ) {
            for ((k, v) in basePayload) put(k, v)
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromJwt(critJwt).verifySignatures(atTime = now)
        }

        // Expired certificate chain fails with X509CertChainValidationException
        val expiredCertVerifier = createVerifierIdentity(
            harness = harness,
            dnsName = "expired.example",
            validFrom = harness.validFrom,
            validUntil = now - 1.days,
        )
        val expiredCertReq = buildAuthorizationRequest(
            AuthorizationRequest.ResponseMode.DIRECT_POST,
            "nonce-exp-cert",
            dcql,
        ) {
            responseUri = RESPONSE_URI
            addVerifierIdentity(expiredCertVerifier)
        }
        assertFailsWith<X509CertChainValidationException> {
            expiredCertReq.verifySignatures(atTime = now)
        }

        // Multisigned with 1 skipped non-x5c entry + 1 valid x5c entry succeeds; non-x5c with reserved origin fails
        val anonKey = AsymmetricKey.anonymous(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ESP256)
        val dcBaseClaims = buildAuthorizationRequest(
            AuthorizationRequest.ResponseMode.DC_API,
            "nonce-mixed",
            dcql,
        ) {
            origin = ORIGIN
            addVerifierIdentity(v2)
        }.toJson()
        val multiMixedOk = buildMultisignedJwt(
            type = AuthorizationRequest.REQUEST_OBJECT_JWT_TYPE,
            keys = listOf(v2.key, anonKey),
            header = { idx ->
                if (idx == 0) {
                    put("client_id", v2.clientId!!)
                } else {
                    put("kid", "other-key-id")
                }
            },
        ) {
            for ((k, v) in dcBaseClaims) {
                if (k != "client_id") put(k, v)
            }
        }
        val parsedMixedOk = AuthorizationRequest.fromMultisignedJws(multiMixedOk)
        assertEquals(listOf(v2.clientId), parsedMixedOk.verifySignatures().map { it.clientId })

        val multiReservedOrigin = buildMultisignedJwt(
            type = AuthorizationRequest.REQUEST_OBJECT_JWT_TYPE,
            keys = listOf(v2.key, anonKey),
            header = { idx ->
                put("client_id", if (idx == 0) v2.clientId!! else "origin:$ORIGIN")
            },
        ) {
            for ((k, v) in dcBaseClaims) {
                if (k != "client_id") put(k, v)
            }
        }
        assertFailsWith<IllegalArgumentException> {
            AuthorizationRequest.fromMultisignedJws(multiReservedOrigin).verifySignatures()
        }
    }

    @Test
    fun originBindingRequestUriPostAndGenerateResponseInterop() = runTest {
        val harness = setupHarness()
        val now = Clock.System.now()
        val v1 = createVerifierIdentity(harness, DNS_NAME)
        val dcql = mdlDcql()

        harness.readerTrustManager.addX509Cert(
            harness.readerRootKey.certChain.certificates.first(),
            metadata = TrustMetadata(displayName = "Trusted Test Verifier"),
        )
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            resolveTrustFn = harness.presentmentSource::resolveTrust,
            showConsentPromptFn = ::promptModelSilentConsent,
            domainsMdocSignature = listOf("mdoc"),
        )

        // validateOrigin: unsigned ignores expectedOrigins while signed enforces it
        val unsignedDc = AuthorizationRequest.fromJson(
            buildJsonObject {
                put("response_type", "vp_token")
                put("response_mode", "dc_api")
                put("nonce", "n-orig")
                put("dcql_query", dcql.toJson())
                putJsonArray("expected_origins") { add(OTHER_ORIGIN) }
            }
        )
        unsignedDc.validateOrigin(ORIGIN)
        assertFailsWith<IllegalArgumentException> { unsignedDc.validateOrigin("  ") }

        val signedDc = buildAuthorizationRequest(
            AuthorizationRequest.ResponseMode.DC_API,
            "n-signed-orig",
            dcql,
        ) {
            origin = ORIGIN
            addVerifierIdentity(v1)
        }
        // Unverified signed request fails inside OpenID4VP.generateResponse(authorizationRequest)
        assertFailsWith<IllegalStateException> {
            OpenID4VP.generateResponse(
                preselectedDocuments = emptyList(),
                source = source,
                appId = null,
                origin = ORIGIN,
                authorizationRequest = signedDc,
                expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
            )
        }
        signedDc.verifySignatures(atTime = now)
        signedDc.validateOrigin(ORIGIN)
        assertFailsWith<IllegalArgumentException> { signedDc.validateOrigin(OTHER_ORIGIN) }

        val dcResp = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = source,
            appId = null,
            origin = ORIGIN,
            authorizationRequest = signedDc,
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
        )
        assertNotNull(dcResp.toAuthorizationResponse().vpToken["mdl"])
        // Mismatched expectedResponseMode fails closed (DC_API request over DIRECT_POST transport)
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateResponse(
                preselectedDocuments = emptyList(),
                source = source,
                appId = null,
                origin = ORIGIN,
                authorizationRequest = signedDc,
                expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            )
        }

        // forRequestUriPost: intersects formats, embeds wallet_nonce, signs fresh JWT
        val baseDirectPost = buildAuthorizationRequest(
            AuthorizationRequest.ResponseMode.DIRECT_POST,
            "n-uri-post",
            dcql,
        ) {
            responseUri = RESPONSE_URI
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(-7, -35),
                        deviceAuthAlgValues = listOf(-7, -35),
                    ),
                    sdJwtVc = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat(),
                ),
            )
            addVerifierIdentity(v1)
        }
        val walletMeta = OpenID4VPWalletMetadata(
            vpFormatsSupported = OpenID4VPVpFormatsSupported(
                msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                    issuerAuthAlgValues = listOf(-7),
                    deviceAuthAlgValues = listOf(-7),
                ),
            ),
            clientIdPrefixesSupported = listOf("x509_san_dns"),
            requestObjectSigningAlgValuesSupported = listOf("ES256"),
            responseTypesSupported = listOf("vp_token"),
            responseModesSupported = listOf("direct_post"),
        )
        val postReq = baseDirectPost.forRequestUriPost(
            verifierIdentity = v1,
            postedData = mapOf(
                "wallet_metadata" to Json.encodeToString(JsonObject.serializer(), walletMeta.toJson()),
                "wallet_nonce" to "wn-fresh-1",
            ),
        )
        // Mismatched expectedResponseMode fails closed (DIRECT_POST request over DC_API transport)
        baseDirectPost.verifySignatures(atTime = now)
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateResponse(
                preselectedDocuments = emptyList(),
                source = source,
                appId = null,
                origin = ORIGIN,
                authorizationRequest = baseDirectPost,
                expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
            )
        }
        assertEquals("wn-fresh-1", postReq.walletNonce)
        assertEquals(
            listOf(-7),
            postReq.clientMetadata?.vpFormatsSupported?.msoMdoc?.issuerAuthAlgValues,
        )
        assertNull(postReq.clientMetadata?.vpFormatsSupported?.sdJwtVc)
        postReq.verifySignatures(expectedWalletNonce = "wn-fresh-1")

        // forRequestUriPost rejects incompatible wallet formats & multisigned bases
        val incompatibleWalletMeta = OpenID4VPWalletMetadata(
            vpFormatsSupported = OpenID4VPVpFormatsSupported(
                sdJwtVc = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat(),
            ),
        )
        assertFailsWith<IllegalArgumentException> {
            baseDirectPost.forRequestUriPost(
                verifierIdentity = v1,
                postedData = mapOf(
                    "wallet_metadata" to Json.encodeToString(
                        JsonObject.serializer(),
                        incompatibleWalletMeta.toJson(),
                    ),
                ),
            )
        }
        val v2 = createVerifierIdentity(harness, PARTNER_DNS)
        val multisignedReq = buildAuthorizationRequest(
            AuthorizationRequest.ResponseMode.DC_API,
            "n-ms",
            dcql,
        ) {
            origin = ORIGIN
            addVerifierIdentities(listOf(v1, v2))
        }
        assertFailsWith<IllegalArgumentException> {
            multisignedReq.forRequestUriPost(v1, emptyMap())
        }

        // OpenID4VP.generateResponse rejects multisigned direct_post requests
        val multisignedDirectPost = buildAuthorizationRequest(
            AuthorizationRequest.ResponseMode.DIRECT_POST,
            "n-ms-dp",
            dcql,
        ) {
            responseUri = RESPONSE_URI
            addVerifierIdentities(listOf(v1, v2))
        }
        multisignedDirectPost.verifySignatures(atTime = now)
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateResponse(
                preselectedDocuments = emptyList(),
                source = source,
                appId = null,
                origin = null,
                authorizationRequest = multisignedDirectPost,
                expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            )
        }

        // computeSessionTranscript enforces encryption key consistency with responseMode.isEncrypted
        val encDcReq = buildAuthorizationRequest(
            AuthorizationRequest.ResponseMode.DC_API_JWT,
            "n-enc-st",
            dcql,
        ) {
            origin = ORIGIN
            responseEncryptionKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        }
        assertFailsWith<IllegalArgumentException> {
            encDcReq.computeSessionTranscript(origin = ORIGIN, responseEncryptionKey = null)
        }
        assertFailsWith<IllegalArgumentException> {
            unsignedDc.computeSessionTranscript(
                origin = ORIGIN,
                responseEncryptionKey = Crypto.createEcPrivateKey(EcCurve.P256).publicKey,
            )
        }
    }
}
