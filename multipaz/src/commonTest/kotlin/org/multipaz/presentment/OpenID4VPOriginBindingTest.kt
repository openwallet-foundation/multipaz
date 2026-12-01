package org.multipaz.presentment

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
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
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.addCborArray
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.JsonWebEncryption
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VP
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.verification.VerifierIdentity
import org.multipaz.webtoken.buildJwt
import org.multipaz.webtoken.buildMultisignedJwt
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Regression tests for GHSA-2hww-p9jp-26mr: enforcing DC API `response_mode` restrictions,
 * `expected_origins` binding on signed requests, and strict protocol-to-shape validation
 * before trust resolution and user consent.
 */
class OpenID4VPOriginBindingTest {

    companion object {
        private const val BANK_ORIGIN = "https://bank.example"
        private const val EVIL_ORIGIN = "https://evil.example"
        private const val OTHER_ORIGIN = "https://other.example"
        private const val BANK_DNS = "bank.example"
        private const val PARTNER_DNS = "partner.example"
        private const val BANK_CLIENT_ID = "x509_san_dns:$BANK_DNS"
        private const val PARTNER_CLIENT_ID = "x509_san_dns:$PARTNER_DNS"
        private const val BANK_RESPONSE_URI = "https://bank.example/oid4vp/response"
        private const val NATIVE_APP_ORIGIN = "android:apk-key-hash:n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg"
        private const val OTHER_NATIVE_ORIGIN = "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        private const val NONCE = "origin-binding-test-nonce"
    }

    private class Fixture {
        val harness = DocumentStoreTestHarness()
        lateinit var bankKey: AsymmetricKey.X509Certified
        lateinit var partnerKey: AsymmetricKey.X509Certified
        var consentCallCount = 0
        lateinit var source: SimplePresentmentSource

        suspend fun initialize() {
            harness.provisionStandardDocuments()
            bankKey = createReaderKey(BANK_DNS, "Example Bank Reader")
            partnerKey = createReaderKey(PARTNER_DNS, "Partner Reader")
            source = SimplePresentmentSource(
                documentStore = harness.documentStore,
                documentTypeRepository = harness.documentTypeRepository,
                resolveTrustFn = { requester ->
                    requester.requesterIdentities.firstOrNull()?.let { identity ->
                        TrustedRequesterIdentity(
                            identity = identity,
                            trustMetadata = TrustMetadata(displayName = "Example Bank"),
                        )
                    }
                },
                showConsentPromptFn = { requester, trustedRequesterIdentity, presentmentData, preselected, onFocus ->
                    consentCallCount++
                    promptModelSilentConsent(requester, trustedRequesterIdentity, presentmentData, preselected, onFocus)
                },
                preferSignatureToKeyAgreement = true,
                domainsMdocSignature = listOf("mdoc"),
                domainsKeyBoundSdJwt = listOf("sdjwt"),
            )
        }

        private suspend fun createReaderKey(dnsName: String, cn: String): AsymmetricKey.X509Certified {
            val privKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val rootCerts = harness.readerRootKey.certChain.certificates
            val leafCert = MdocUtil.generateReaderCertificate(
                readerRootKey = harness.readerRootKey,
                readerKey = privKey.publicKey,
                subject = X500Name.fromName("CN=$cn"),
                dnsName = dnsName,
                serial = ASN1Integer.fromRandom(128),
                validFrom = harness.validFrom,
                validUntil = harness.validUntil,
            )
            return AsymmetricKey.X509CertifiedExplicit(
                privateKey = privKey,
                certChain = X509CertChain(listOf(leafCert) + rootCerts),
            )
        }
    }

    private suspend fun setupFixture(): Fixture = Fixture().apply { initialize() }

    private fun dcqlQuery(): JsonObject = buildJsonObject {
        putJsonArray("credentials") {
            addJsonObject {
                put("id", "mdl")
                put("format", "mso_mdoc")
                putJsonObject("meta") {
                    put("doctype_value", DrivingLicense.MDL_DOCTYPE)
                }
                putJsonArray("claims") {
                    addJsonObject {
                        putJsonArray("path") {
                            add(DrivingLicense.MDL_NAMESPACE)
                            add("age_over_21")
                        }
                    }
                }
            }
            addJsonObject {
                put("id", "pid")
                put("format", "dc+sd-jwt")
                putJsonObject("meta") {
                    putJsonArray("vct_values") {
                        add(EUPersonalID.EUPID_VCT)
                    }
                }
                putJsonArray("claims") {
                    addJsonObject {
                        putJsonArray("path") {
                            add("given_name")
                        }
                    }
                }
            }
        }
    }

    private suspend fun buildRequestClaims(
        responseMode: String,
        clientId: String? = BANK_CLIENT_ID,
        responseUri: String? = null,
        expectedOriginsElement: JsonElement? = null,
        includeExpectedOriginsKey: Boolean = expectedOriginsElement != null,
        encryptionPublicKey: EcPublicKey? = null,
        draft24: Boolean = false,
    ): JsonObject {
        val encJwk = encryptionPublicKey?.toJwk(
            additionalClaims = buildJsonObject {
                put("kid", "response-encryption-key")
                put("alg", "ECDH-ES")
                put("use", "enc")
            }
        )
        return buildJsonObject {
            put("response_type", "vp_token")
            put("response_mode", responseMode)
            if (responseUri != null) {
                put("response_uri", responseUri)
            }
            if (clientId != null) {
                put("client_id", clientId)
            }
            if (includeExpectedOriginsKey) {
                put("expected_origins", expectedOriginsElement ?: JsonNull)
            }
            put("dcql_query", dcqlQuery())
            put("nonce", NONCE)
            putJsonObject("client_metadata") {
                if (draft24) {
                    putJsonObject("vp_formats") {
                        putJsonObject("mso_mdoc") {
                            putJsonArray("alg") { add("ES256") }
                        }
                        putJsonObject("dc+sd-jwt") {
                            putJsonArray("sd-jwt_alg_values") { add("ES256") }
                            putJsonArray("kb-jwt_alg_values") { add("ES256") }
                        }
                    }
                } else {
                    putJsonObject("vp_formats_supported") {
                        putJsonObject("mso_mdoc") {
                            putJsonArray("issuerauth_alg_values") { add(Algorithm.ES256.coseAlgorithmIdentifier) }
                            putJsonArray("deviceauth_alg_values") { add(Algorithm.ES256.coseAlgorithmIdentifier) }
                        }
                        putJsonObject("dc+sd-jwt") {
                            putJsonArray("sd-jwt_alg_values") { add(Algorithm.ES256.joseAlgorithmIdentifier) }
                            putJsonArray("kb-jwt_alg_values") { add(Algorithm.ES256.joseAlgorithmIdentifier) }
                        }
                    }
                }
                if (encJwk != null) {
                    if (draft24) {
                        put("authorization_encrypted_response_alg", "ECDH-ES")
                        put("authorization_encrypted_response_enc", "A128GCM")
                    }
                    putJsonObject("jwks") {
                        putJsonArray("keys") {
                            add(encJwk)
                        }
                    }
                }
            }
        }
    }

    private suspend fun signCompactRequest(
        key: AsymmetricKey.X509Certified,
        claims: JsonObject,
        type: String = "oauth-authz-req+jwt",
    ): JsonObject = buildJsonObject {
        put(
            "request",
            buildJwt(key = key, type = type) {
                for ((k, v) in claims) {
                    put(k, v)
                }
            }
        )
    }

    private suspend fun buildMultisignedRequest(
        keysAndClientIds: List<Pair<AsymmetricKey.X509Certified, String>>,
        claims: JsonObject,
        wrapInRequest: Boolean = false,
        type: String = "oauth-authz-req+jwt",
    ): JsonObject {
        val jwsObj = buildMultisignedJwt(
            keys = keysAndClientIds.map { it.first },
            type = type,
            header = { index -> put("client_id", keysAndClientIds[index].second) },
        ) {
            for ((k, v) in claims) {
                put(k, v)
            }
        }
        return if (wrapInRequest) {
            buildJsonObject { put("request", jwsObj) }
        } else {
            jwsObj
        }
    }

    private suspend fun assertRejectedBeforeConsent(
        fixture: Fixture,
        protocol: String,
        data: JsonObject,
        origin: String,
    ) {
        fixture.consentCallCount = 0
        assertFailsWith<IllegalArgumentException> {
            digitalCredentialsPresentment(
                protocol = protocol,
                data = data,
                appId = null,
                origin = origin,
                preselectedDocuments = emptyList(),
                source = fixture.source,
            )
        }
        assertEquals(0, fixture.consentCallCount, "Consent must not be prompted on rejected request ($protocol)")
    }

    private suspend fun assertVerifiedDcApiResponse(
        fixture: Fixture,
        responseEnvelope: JsonObject,
        expectedProtocol: String,
        origin: String,
        encKey: EcPrivateKey? = null,
        draft24: Boolean = false,
        expectedSdJwtAudience: String = "origin:$origin",
    ) {
        assertEquals(expectedProtocol, responseEnvelope["protocol"]?.jsonPrimitive?.content)
        val rawData = responseEnvelope["data"]!!.jsonObject
        val payload = if (encKey != null) {
            JsonWebEncryption.decrypt(
                encryptedJwt = rawData["response"]!!.jsonPrimitive.content,
                recipientKey = AsymmetricKey.anonymous(encKey, encKey.curve.defaultKeyAgreementAlgorithm),
            )
        } else {
            rawData
        }
        val vpToken = payload["vp_token"]!!.jsonObject
        val mdlToken = if (draft24) {
            vpToken["mdl"]!!.jsonPrimitive.content
        } else {
            vpToken["mdl"]!!.jsonArray.single().jsonPrimitive.content
        }
        val pidToken = if (draft24) {
            vpToken["pid"]!!.jsonPrimitive.content
        } else {
            vpToken["pid"]!!.jsonArray.single().jsonPrimitive.content
        }

        val sessionTranscript = if (draft24) {
            val handoverInfo = Cbor.encode(
                buildCborArray {
                    add(origin)
                    add(BANK_CLIENT_ID)
                    add(NONCE)
                }
            )
            buildCborArray {
                add(Simple.NULL)
                add(Simple.NULL)
                addCborArray {
                    add("OpenID4VPDCAPIHandover")
                    add(Crypto.digest(Algorithm.SHA256, handoverInfo))
                }
            }
        } else {
            val thumbprint = encKey?.publicKey?.toJwkThumbprint(Algorithm.SHA256)?.toByteArray()
            val handoverInfo = Cbor.encode(
                buildCborArray {
                    add(origin)
                    add(NONCE)
                    add(if (thumbprint == null) Simple.NULL else Bstr(thumbprint))
                }
            )
            buildCborArray {
                add(Simple.NULL)
                add(Simple.NULL)
                addCborArray {
                    add("OpenID4VPDCAPIHandover")
                    add(Crypto.digest(Algorithm.SHA256, handoverInfo))
                }
            }
        }
        val deviceResponse = DeviceResponse.fromDataItem(Cbor.decode(mdlToken.fromBase64Url()))
        deviceResponse.verify(sessionTranscript = sessionTranscript)

        val sdJwtKb = SdJwtKb.fromCompactSerialization(pidToken)
        sdJwtKb.verify(
            issuerKey = fixture.harness.dsKey.publicKey,
            checkNonce = { it == NONCE },
            checkAudience = { it == expectedSdJwtAudience },
            checkCreationTime = { true },
        )
    }

    @Test
    fun dcApi_rejectsDirectPostAndResponseUriBeforeConsent() = runTest {
        val fixture = setupFixture()
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val expectedOrigins = buildJsonArray { add(BANK_ORIGIN) }

        // 1. Advisory PoC cases: signed direct_post / direct_post.jwt (with and without expected_origins)
        for (originToCall in listOf(EVIL_ORIGIN, BANK_ORIGIN)) {
            for (mode in listOf("direct_post", "direct_post.jwt")) {
                val encPub = if (mode.endsWith(".jwt")) encKey.publicKey else null
                val withoutExpectedOrigins = signCompactRequest(
                    fixture.bankKey,
                    buildRequestClaims(
                        responseMode = mode,
                        responseUri = BANK_RESPONSE_URI,
                        encryptionPublicKey = encPub,
                    )
                )
                assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", withoutExpectedOrigins, originToCall)

                val withExpectedOrigins = signCompactRequest(
                    fixture.bankKey,
                    buildRequestClaims(
                        responseMode = mode,
                        responseUri = BANK_RESPONSE_URI,
                        expectedOriginsElement = expectedOrigins,
                        encryptionPublicKey = encPub,
                    )
                )
                assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", withExpectedOrigins, originToCall)
            }
        }

        // 2. String overload (used by Swift) rejects relayed direct_post before consent
        val relayedStringRequest = Json.encodeToString(
            signCompactRequest(
                fixture.bankKey,
                buildRequestClaims(
                    responseMode = "direct_post",
                    responseUri = BANK_RESPONSE_URI,
                )
            )
        )
        fixture.consentCallCount = 0
        assertFailsWith<IllegalArgumentException> {
            digitalCredentialsPresentment(
                protocol = "openid4vp-v1-signed",
                data = relayedStringRequest,
                appId = null,
                origin = EVIL_ORIGIN,
                preselectedDocuments = emptyList(),
                source = fixture.source,
            )
        }
        assertEquals(0, fixture.consentCallCount)

        // 3. Unsigned, multisigned (both shapes), and legacy Draft 24 direct_post / direct_post.jwt
        for (mode in listOf("direct_post", "direct_post.jwt")) {
            val encPub = if (mode.endsWith(".jwt")) encKey.publicKey else null
            assertRejectedBeforeConsent(
                fixture,
                "openid4vp-v1-unsigned",
                buildRequestClaims(
                    responseMode = mode,
                    clientId = null,
                    responseUri = BANK_RESPONSE_URI,
                    encryptionPublicKey = encPub,
                ),
                BANK_ORIGIN,
            )

            val multiClaims = buildRequestClaims(
                responseMode = mode,
                clientId = null,
                responseUri = BANK_RESPONSE_URI,
                expectedOriginsElement = expectedOrigins,
                encryptionPublicKey = encPub,
            )
            for (wrap in listOf(false, true)) {
                assertRejectedBeforeConsent(
                    fixture,
                    "openid4vp-v1-multisigned",
                    buildMultisignedRequest(
                        keysAndClientIds = listOf(
                            fixture.bankKey to BANK_CLIENT_ID,
                            fixture.partnerKey to PARTNER_CLIENT_ID,
                        ),
                        claims = multiClaims,
                        wrapInRequest = wrap,
                    ),
                    BANK_ORIGIN,
                )
            }

            // Draft 24 signed & unsigned
            val draft24Signed = signCompactRequest(
                fixture.bankKey,
                buildRequestClaims(
                    responseMode = mode,
                    responseUri = BANK_RESPONSE_URI,
                    expectedOriginsElement = expectedOrigins,
                    encryptionPublicKey = encPub,
                    draft24 = true,
                )
            )
            assertRejectedBeforeConsent(fixture, "openid4vp", draft24Signed, BANK_ORIGIN)

            val draft24Unsigned = buildRequestClaims(
                responseMode = mode,
                clientId = null,
                responseUri = BANK_RESPONSE_URI,
                encryptionPublicKey = encPub,
                draft24 = true,
            )
            assertRejectedBeforeConsent(fixture, "openid4vp", draft24Unsigned, BANK_ORIGIN)
        }

        // 4. dc_api / dc_api.jwt with forbidden response_uri must also be rejected before consent
        for (mode in listOf("dc_api", "dc_api.jwt")) {
            val encPub = if (mode.endsWith(".jwt")) encKey.publicKey else null
            val signedWithUri = signCompactRequest(
                fixture.bankKey,
                buildRequestClaims(
                    responseMode = mode,
                    responseUri = BANK_RESPONSE_URI,
                    expectedOriginsElement = expectedOrigins,
                    encryptionPublicKey = encPub,
                )
            )
            assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", signedWithUri, BANK_ORIGIN)

            val unsignedWithUri = buildRequestClaims(
                responseMode = mode,
                clientId = null,
                responseUri = BANK_RESPONSE_URI,
                encryptionPublicKey = encPub,
            )
            assertRejectedBeforeConsent(fixture, "openid4vp-v1-unsigned", unsignedWithUri, BANK_ORIGIN)
        }
    }

    @Test
    fun dcApi_enforcesExpectedOriginsForSingleSignedRequests() = runTest {
        val fixture = setupFixture()
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)

        // Mismatched origins (including subtle prefix/suffix/scheme/case/port variants)
        val mismatchOrigins = listOf(
            EVIL_ORIGIN,
            "https://bank.example.evil.com",
            "https://sub.bank.example",
            "https://bank.example/",
            "http://bank.example",
            "https://BANK.EXAMPLE",
            "https://bank.example:8443",
        )
        for (mode in listOf("dc_api", "dc_api.jwt")) {
            val encPub = if (mode.endsWith(".jwt")) encKey.publicKey else null
            val request = signCompactRequest(
                fixture.bankKey,
                buildRequestClaims(
                    responseMode = mode,
                    expectedOriginsElement = buildJsonArray { add(BANK_ORIGIN) },
                    encryptionPublicKey = encPub,
                )
            )
            for (badOrigin in mismatchOrigins) {
                assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", request, badOrigin)
            }
        }

        // String overload rejects mismatched origin before consent
        val stringRequest = Json.encodeToString(
            signCompactRequest(
                fixture.bankKey,
                buildRequestClaims(
                    responseMode = "dc_api",
                    expectedOriginsElement = buildJsonArray { add(BANK_ORIGIN) },
                )
            )
        )
        fixture.consentCallCount = 0
        assertFailsWith<IllegalArgumentException> {
            digitalCredentialsPresentment(
                protocol = "openid4vp-v1-signed",
                data = stringRequest,
                appId = null,
                origin = EVIL_ORIGIN,
                preselectedDocuments = emptyList(),
                source = fixture.source,
            )
        }
        assertEquals(0, fixture.consentCallCount)

        // Malformed / missing expected_origins values
        val invalidExpectedOrigins: List<Pair<Boolean, JsonElement?>> = listOf(
            false to null, // missing key
            true to JsonNull,
            true to buildJsonArray {}, // empty array
            true to JsonPrimitive(BANK_ORIGIN), // string instead of array
            true to buildJsonObject { put("origin", BANK_ORIGIN) }, // object instead of array
            true to buildJsonArray { add(123) },
            true to buildJsonArray { add(true) },
            true to buildJsonArray { add(JsonNull) },
            true to buildJsonArray { add("") },
            true to buildJsonArray { add("   ") },
            true to buildJsonArray {
                add(BANK_ORIGIN)
                add(123)
            },
            true to buildJsonArray {
                add(BANK_ORIGIN)
                add("")
            },
        )
        for ((includeKey, element) in invalidExpectedOrigins) {
            val req = signCompactRequest(
                fixture.bankKey,
                buildRequestClaims(
                    responseMode = "dc_api",
                    expectedOriginsElement = element,
                    includeExpectedOriginsKey = includeKey,
                )
            )
            assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", req, BANK_ORIGIN)
        }

        // Blank caller origin must be rejected even if expected_origins contains ""
        val blankExpectedReq = signCompactRequest(
            fixture.bankKey,
            buildRequestClaims(
                responseMode = "dc_api",
                expectedOriginsElement = buildJsonArray { add("") },
            )
        )
        for (blankOrigin in listOf("", "   ")) {
            assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", blankExpectedReq, blankOrigin)
        }

        // org-iso-mdoc also rejects blank origin before consent
        val mdocEncryptionInfo = Cbor.encode(
            buildCborArray {
                add("dcapi")
                add(
                    buildCborMap {
                        put("nonce", ByteArray(16))
                        put("recipientPublicKey", encKey.publicKey.toCoseKey().toDataItem())
                    }
                )
            }
        ).toBase64Url()
        val dcapiInfoDigest = Crypto.digest(
            Algorithm.SHA256,
            Cbor.encode(buildCborArray { add(mdocEncryptionInfo); add(BANK_ORIGIN) })
        )
        val sessionTranscript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            addCborArray { add("dcapi"); add(dcapiInfoDigest) }
        }
        val mdocReq = buildJsonObject {
            put(
                "deviceRequest",
                Cbor.encode(
                    buildDeviceRequest(sessionTranscript = sessionTranscript) {
                        addDocRequest(
                            docType = DrivingLicense.MDL_DOCTYPE,
                            nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("age_over_21" to false))
                        )
                    }.toDataItem()
                ).toBase64Url()
            )
            put("encryptionInfo", mdocEncryptionInfo)
        }
        assertRejectedBeforeConsent(fixture, "org-iso-mdoc", mdocReq, "")
    }

    @Test
    fun dcApi_enforcesExpectedOriginsForMultisignedAndDraft24Requests() = runTest {
        val fixture = setupFixture()

        for (wrap in listOf(false, true)) {
            val missingExpected = buildMultisignedRequest(
                keysAndClientIds = listOf(
                    fixture.bankKey to BANK_CLIENT_ID,
                    fixture.partnerKey to PARTNER_CLIENT_ID,
                ),
                claims = buildRequestClaims(responseMode = "dc_api", clientId = null),
                wrapInRequest = wrap,
            )
            assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", missingExpected, BANK_ORIGIN)

            val emptyExpected = buildMultisignedRequest(
                keysAndClientIds = listOf(
                    fixture.bankKey to BANK_CLIENT_ID,
                    fixture.partnerKey to PARTNER_CLIENT_ID,
                ),
                claims = buildRequestClaims(
                    responseMode = "dc_api",
                    clientId = null,
                    expectedOriginsElement = buildJsonArray {},
                ),
                wrapInRequest = wrap,
            )
            assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", emptyExpected, BANK_ORIGIN)

            val mismatchedExpected = buildMultisignedRequest(
                keysAndClientIds = listOf(
                    fixture.bankKey to BANK_CLIENT_ID,
                    fixture.partnerKey to PARTNER_CLIENT_ID,
                ),
                claims = buildRequestClaims(
                    responseMode = "dc_api",
                    clientId = null,
                    expectedOriginsElement = buildJsonArray { add(BANK_ORIGIN) },
                ),
                wrapInRequest = wrap,
            )
            assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", mismatchedExpected, EVIL_ORIGIN)
        }

        // Legacy Draft 24 ("openid4vp") signed requests must enforce expected_origins too
        val draft24Missing = signCompactRequest(
            fixture.bankKey,
            buildRequestClaims(
                responseMode = "dc_api",
                draft24 = true,
            )
        )
        assertRejectedBeforeConsent(fixture, "openid4vp", draft24Missing, BANK_ORIGIN)

        val draft24Mismatch = signCompactRequest(
            fixture.bankKey,
            buildRequestClaims(
                responseMode = "dc_api",
                expectedOriginsElement = buildJsonArray { add(BANK_ORIGIN) },
                draft24 = true,
            )
        )
        assertRejectedBeforeConsent(fixture, "openid4vp", draft24Mismatch, EVIL_ORIGIN)
    }

    @Test
    fun dcApi_enforcesExactMatchForNativeAppOrigin() = runTest {
        val fixture = setupFixture()

        val webOnlyReq = signCompactRequest(
            fixture.bankKey,
            buildRequestClaims(
                responseMode = "dc_api",
                expectedOriginsElement = buildJsonArray { add(BANK_ORIGIN) },
            )
        )
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", webOnlyReq, NATIVE_APP_ORIGIN)

        val otherNativeReq = signCompactRequest(
            fixture.bankKey,
            buildRequestClaims(
                responseMode = "dc_api",
                expectedOriginsElement = buildJsonArray { add(OTHER_NATIVE_ORIGIN) },
            )
        )
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", otherNativeReq, NATIVE_APP_ORIGIN)

        val missingReq = signCompactRequest(
            fixture.bankKey,
            buildRequestClaims(responseMode = "dc_api")
        )
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", missingReq, NATIVE_APP_ORIGIN)

        val matchingNativeReq = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = NATIVE_APP_ORIGIN,
            nonce = NONCE,
            responseEncryptionKey = null,
            verifierIdentities = listOf(VerifierIdentity(fixture.bankKey, BANK_CLIENT_ID)),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcqlQuery(),
        )
        fixture.consentCallCount = 0
        val response = digitalCredentialsPresentment(
            protocol = "openid4vp-v1-signed",
            data = matchingNativeReq,
            appId = "com.example.bank",
            origin = NATIVE_APP_ORIGIN,
            preselectedDocuments = emptyList(),
            source = fixture.source,
        )
        assertEquals(1, fixture.consentCallCount)
        assertVerifiedDcApiResponse(
            fixture = fixture,
            responseEnvelope = response,
            expectedProtocol = "openid4vp-v1-signed",
            origin = NATIVE_APP_ORIGIN,
        )
    }

    @Test
    fun dcApi_rejectsProtocolAndWireShapeMismatches() = runTest {
        val fixture = setupFixture()
        val expectedOrigins = buildJsonArray { add(BANK_ORIGIN) }
        val signedCompact = signCompactRequest(
            fixture.bankKey,
            buildRequestClaims(responseMode = "dc_api", expectedOriginsElement = expectedOrigins)
        )
        val multisignedBare = buildMultisignedRequest(
            keysAndClientIds = listOf(
                fixture.bankKey to BANK_CLIENT_ID,
                fixture.partnerKey to PARTNER_CLIENT_ID,
            ),
            claims = buildRequestClaims(
                responseMode = "dc_api",
                clientId = null,
                expectedOriginsElement = expectedOrigins,
            ),
            wrapInRequest = false,
        )
        val multisignedWrapped = buildJsonObject { put("request", multisignedBare) }
        val unsignedPlain = buildRequestClaims(responseMode = "dc_api", clientId = null)

        // Signed / multisigned shapes passed under openid4vp-v1-unsigned
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-unsigned", signedCompact, BANK_ORIGIN)
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-unsigned", multisignedBare, BANK_ORIGIN)
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-unsigned", multisignedWrapped, BANK_ORIGIN)

        // Unsigned / multisigned shapes passed under openid4vp-v1-signed
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", unsignedPlain, BANK_ORIGIN)
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", multisignedBare, BANK_ORIGIN)
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", multisignedWrapped, BANK_ORIGIN)

        // Unsigned / compact JWS passed under openid4vp-v1-multisigned
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", unsignedPlain, BANK_ORIGIN)
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", signedCompact, BANK_ORIGIN)

        // Multisigned with empty signatures array or only non-x5c signatures must not downgrade to unsigned
        val encodedPayload = buildRequestClaims(
            responseMode = "dc_api",
            clientId = null,
            expectedOriginsElement = expectedOrigins,
        ).toString().encodeToByteArray().toBase64Url()
        val emptySignatures = buildJsonObject {
            put("payload", encodedPayload)
            putJsonArray("signatures") {}
        }
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", emptySignatures, BANK_ORIGIN)

        val nonX5cHeader = buildJsonObject {
            put("typ", "oauth-authz-req+jwt")
            put("alg", "ES256")
            put("kid", "unsupported-kid")
        }.toString().encodeToByteArray().toBase64Url()
        val nonX5cMultisigned = buildJsonObject {
            put("payload", encodedPayload)
            putJsonArray("signatures") {
                addJsonObject {
                    put("protected", nonX5cHeader)
                    put("signature", ByteArray(64).toBase64Url())
                }
            }
        }
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", nonX5cMultisigned, BANK_ORIGIN)

        // Multisigned rejected under Draft 24 openid4vp
        assertRejectedBeforeConsent(fixture, "openid4vp", multisignedBare, BANK_ORIGIN)
        assertRejectedBeforeConsent(fixture, "openid4vp", multisignedWrapped, BANK_ORIGIN)

        // Wrong JWT typ on single-signed and multisigned
        val wrongTypSigned = signCompactRequest(
            fixture.bankKey,
            buildRequestClaims(responseMode = "dc_api", expectedOriginsElement = expectedOrigins),
            type = "JWT",
        )
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", wrongTypSigned, BANK_ORIGIN)

        val wrongTypMultisigned = buildMultisignedRequest(
            keysAndClientIds = listOf(fixture.bankKey to BANK_CLIENT_ID),
            claims = buildRequestClaims(
                responseMode = "dc_api",
                clientId = null,
                expectedOriginsElement = expectedOrigins,
            ),
            type = "JWT",
        )
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", wrongTypMultisigned, BANK_ORIGIN)

        // Missing typ header on single-signed and multisigned
        val noTypHeader = buildJsonObject {
            put("alg", "ES256")
            put("x5c", fixture.bankKey.certChain.toX5c())
        }.toString().encodeToByteArray().toBase64Url()
        val claimsB64 = buildRequestClaims(responseMode = "dc_api", expectedOriginsElement = expectedOrigins)
            .toString().encodeToByteArray().toBase64Url()
        val sig = fixture.bankKey.sign("$noTypHeader.$claimsB64".encodeToByteArray()).toCoseEncoded().toBase64Url()
        val noTypSigned = buildJsonObject { put("request", "$noTypHeader.$claimsB64.$sig") }
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", noTypSigned, BANK_ORIGIN)

        val noTypMultiHeader = buildJsonObject {
            put("alg", "ES256")
            put("client_id", BANK_CLIENT_ID)
            put("x5c", fixture.bankKey.certChain.toX5c())
        }.toString().encodeToByteArray().toBase64Url()
        val multiPayloadB64 = buildRequestClaims(
            responseMode = "dc_api",
            clientId = null,
            expectedOriginsElement = expectedOrigins,
        ).toString().encodeToByteArray().toBase64Url()
        val multiSig = fixture.bankKey.sign("$noTypMultiHeader.$multiPayloadB64".encodeToByteArray())
            .toCoseEncoded().toBase64Url()
        val noTypMultisigned = buildJsonObject {
            put("payload", multiPayloadB64)
            putJsonArray("signatures") {
                addJsonObject {
                    put("protected", noTypMultiHeader)
                    put("signature", multiSig)
                }
            }
        }
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", noTypMultisigned, BANK_ORIGIN)
    }

    @Test
    fun directGenerateResponseAndGenerateRequestValidation() = runTest {
        val fixture = setupFixture()
        val requesterIdentity = OpenID4VPRequesterIdentity.fromSignedRequest(fixture.bankKey.certChain, BANK_CLIENT_ID)
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)

        // 1. OpenID4VP.generateResponse(DIRECT_POST) rejects dc_api and dc_api.jwt before consent
        for (mode in listOf("dc_api", "dc_api.jwt")) {
            fixture.consentCallCount = 0
            val req = buildRequestClaims(
                responseMode = mode,
                expectedOriginsElement = buildJsonArray { add(BANK_ORIGIN) },
                encryptionPublicKey = if (mode.endsWith(".jwt")) encKey.publicKey else null,
            )
            assertFailsWith<IllegalArgumentException> {
                OpenID4VP.generateResponse(
                    version = OpenID4VP.Version.DRAFT_29,
                    preselectedDocuments = emptyList(),
                    source = fixture.source,
                    appId = null,
                    origin = BANK_ORIGIN,
                    request = req,
                    requesterIdentities = listOf(requesterIdentity),
                    expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
                )
            }
            assertEquals(0, fixture.consentCallCount)
        }

        // 2. OpenID4VP.generateResponse(DIRECT_POST) accepts signed direct_post without expected_origins and null/empty origin
        for (callerOrigin in listOf<String?>(null, "")) {
            val directPostReq = buildRequestClaims(
                responseMode = "direct_post",
                responseUri = BANK_RESPONSE_URI,
            )
            val response = OpenID4VP.generateResponse(
                version = OpenID4VP.Version.DRAFT_29,
                preselectedDocuments = emptyList(),
                source = fixture.source,
                appId = null,
                origin = callerOrigin,
                request = directPostReq,
                requesterIdentities = listOf(requesterIdentity),
                expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            )
            assertNotNull(response.vpToken["vp_token"])
        }

        // 3. OpenID4VP.generateRequest() emits expected_origins for single-signed, multisigned, and Draft 24 DC_API,
        //    and omits it for unsigned DC_API and signed DIRECT_POST.
        val singleDcReq = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = BANK_ORIGIN,
            nonce = NONCE,
            responseEncryptionKey = null,
            verifierIdentities = listOf(VerifierIdentity(fixture.bankKey, BANK_CLIENT_ID)),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcqlQuery(),
        )
        val singleClaims = JsonWebSignature.getInfo(singleDcReq["request"]!!.jsonPrimitive.content).claimsSet
        assertEquals(listOf(BANK_ORIGIN), singleClaims["expected_origins"]!!.jsonArray.map { it.jsonPrimitive.content })

        val multiDcReq = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = BANK_ORIGIN,
            nonce = NONCE,
            responseEncryptionKey = null,
            verifierIdentities = listOf(
                VerifierIdentity(fixture.bankKey, BANK_CLIENT_ID),
                VerifierIdentity(fixture.partnerKey, PARTNER_CLIENT_ID),
            ),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcqlQuery(),
        )
        val multiClaims = Json.parseToJsonElement(
            multiDcReq["payload"]!!.jsonPrimitive.content.fromBase64Url().decodeToString()
        ).jsonObject
        assertEquals(listOf(BANK_ORIGIN), multiClaims["expected_origins"]!!.jsonArray.map { it.jsonPrimitive.content })

        val draft24DcReq = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_24,
            origin = BANK_ORIGIN,
            nonce = NONCE,
            responseEncryptionKey = null,
            verifierIdentities = listOf(VerifierIdentity(fixture.bankKey, BANK_CLIENT_ID)),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcqlQuery(),
        )
        val draft24Claims = JsonWebSignature.getInfo(draft24DcReq["request"]!!.jsonPrimitive.content).claimsSet
        assertEquals(listOf(BANK_ORIGIN), draft24Claims["expected_origins"]!!.jsonArray.map { it.jsonPrimitive.content })

        val unsignedDcReq = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = BANK_ORIGIN,
            nonce = NONCE,
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcqlQuery(),
        )
        assertFalse(unsignedDcReq.containsKey("expected_origins"))

        val directPostGenerated = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = BANK_ORIGIN,
            nonce = NONCE,
            responseEncryptionKey = null,
            verifierIdentities = listOf(VerifierIdentity(fixture.bankKey, BANK_CLIENT_ID)),
            responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            responseUri = BANK_RESPONSE_URI,
            dcqlQuery = dcqlQuery(),
        )
        val directPostClaims = JsonWebSignature.getInfo(directPostGenerated["request"]!!.jsonPrimitive.content).claimsSet
        assertFalse(directPostClaims.containsKey("expected_origins"))

        // Invalid generateRequest() parameter combinations fail fast
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                version = OpenID4VP.Version.DRAFT_29,
                origin = BANK_ORIGIN,
                nonce = NONCE,
                responseEncryptionKey = null,
                verifierIdentities = emptyList(),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = BANK_RESPONSE_URI,
                dcqlQuery = dcqlQuery(),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                version = OpenID4VP.Version.DRAFT_29,
                origin = "",
                nonce = NONCE,
                responseEncryptionKey = null,
                verifierIdentities = listOf(VerifierIdentity(fixture.bankKey, BANK_CLIENT_ID)),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = dcqlQuery(),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                version = OpenID4VP.Version.DRAFT_29,
                origin = BANK_ORIGIN,
                nonce = NONCE,
                responseEncryptionKey = null,
                verifierIdentities = listOf(VerifierIdentity(fixture.bankKey, BANK_CLIENT_ID)),
                responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
                responseUri = null,
                dcqlQuery = dcqlQuery(),
            )
        }
    }

    @Test
    fun dcApi_positiveControls() = runTest {
        val fixture = setupFixture()
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)

        // 1. Single-signed unencrypted (dc_api) and encrypted (dc_api.jwt)
        for (useEncryption in listOf(false, true)) {
            val req = OpenID4VP.generateRequest(
                version = OpenID4VP.Version.DRAFT_29,
                origin = BANK_ORIGIN,
                nonce = NONCE,
                responseEncryptionKey = if (useEncryption) encKey.publicKey else null,
                verifierIdentities = listOf(VerifierIdentity(fixture.bankKey, BANK_CLIENT_ID)),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = dcqlQuery(),
            )
            fixture.consentCallCount = 0
            val resp = digitalCredentialsPresentment(
                protocol = "openid4vp-v1-signed",
                data = req,
                appId = null,
                origin = BANK_ORIGIN,
                preselectedDocuments = emptyList(),
                source = fixture.source,
            )
            assertEquals(1, fixture.consentCallCount)
            assertVerifiedDcApiResponse(
                fixture = fixture,
                responseEnvelope = resp,
                expectedProtocol = "openid4vp-v1-signed",
                origin = BANK_ORIGIN,
                encKey = if (useEncryption) encKey else null,
            )
        }

        // 2. Multi-entry expected_origins (matching entry at non-zero index)
        val multiEntryReq = signCompactRequest(
            fixture.bankKey,
            buildRequestClaims(
                responseMode = "dc_api",
                expectedOriginsElement = buildJsonArray {
                    add(OTHER_ORIGIN)
                    add(BANK_ORIGIN)
                },
            )
        )
        val multiEntryResp = digitalCredentialsPresentment(
            protocol = "openid4vp-v1-signed",
            data = multiEntryReq,
            appId = null,
            origin = BANK_ORIGIN,
            preselectedDocuments = emptyList(),
            source = fixture.source,
        )
        assertVerifiedDcApiResponse(
            fixture = fixture,
            responseEnvelope = multiEntryResp,
            expectedProtocol = "openid4vp-v1-signed",
            origin = BANK_ORIGIN,
        )

        // 3. Multisigned (both bare data and wrapped in request) built with OpenID4VP.generateRequest()
        val generatedMultisigned = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_29,
            origin = BANK_ORIGIN,
            nonce = NONCE,
            responseEncryptionKey = encKey.publicKey,
            verifierIdentities = listOf(
                VerifierIdentity(fixture.bankKey, BANK_CLIENT_ID),
                VerifierIdentity(fixture.partnerKey, PARTNER_CLIENT_ID),
            ),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcqlQuery(),
        )
        for (wrap in listOf(false, true)) {
            val data = if (wrap) buildJsonObject { put("request", generatedMultisigned) } else generatedMultisigned
            val resp = digitalCredentialsPresentment(
                protocol = "openid4vp-v1-multisigned",
                data = data,
                appId = null,
                origin = BANK_ORIGIN,
                preselectedDocuments = emptyList(),
                source = fixture.source,
            )
            assertVerifiedDcApiResponse(
                fixture = fixture,
                responseEnvelope = resp,
                expectedProtocol = "openid4vp-v1-multisigned",
                origin = BANK_ORIGIN,
                encKey = encKey,
            )
        }

        // 4. Draft 24 signed ("openid4vp")
        val draft24SignedReq = OpenID4VP.generateRequest(
            version = OpenID4VP.Version.DRAFT_24,
            origin = BANK_ORIGIN,
            nonce = NONCE,
            responseEncryptionKey = encKey.publicKey,
            verifierIdentities = listOf(VerifierIdentity(fixture.bankKey, BANK_CLIENT_ID)),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcqlQuery(),
        )
        val draft24Resp = digitalCredentialsPresentment(
            protocol = "openid4vp",
            data = draft24SignedReq,
            appId = null,
            origin = BANK_ORIGIN,
            preselectedDocuments = emptyList(),
            source = fixture.source,
        )
        assertVerifiedDcApiResponse(
            fixture = fixture,
            responseEnvelope = draft24Resp,
            expectedProtocol = "openid4vp",
            origin = BANK_ORIGIN,
            encKey = encKey,
            draft24 = true,
            expectedSdJwtAudience = BANK_CLIENT_ID,
        )

        // 5. Unsigned request (ignores unrelated expected_origins per Appendix A.2)
        val unsignedWithUnrelatedOrigins = buildRequestClaims(
            responseMode = "dc_api",
            clientId = null,
            expectedOriginsElement = buildJsonArray { add(OTHER_ORIGIN) },
        )
        val unsignedResp = digitalCredentialsPresentment(
            protocol = "openid4vp-v1-unsigned",
            data = unsignedWithUnrelatedOrigins,
            appId = null,
            origin = BANK_ORIGIN,
            preselectedDocuments = emptyList(),
            source = fixture.source,
        )
        assertVerifiedDcApiResponse(
            fixture = fixture,
            responseEnvelope = unsignedResp,
            expectedProtocol = "openid4vp-v1-unsigned",
            origin = BANK_ORIGIN,
        )
    }
}
