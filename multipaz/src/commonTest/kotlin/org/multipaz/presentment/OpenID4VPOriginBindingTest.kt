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
import org.multipaz.request.Iso18013RequesterIdentity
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
                putJsonObject("vp_formats_supported") {
                    putJsonObject("mso_mdoc") {
                        putJsonArray("issuerauth_alg_values") { add(Algorithm.ES256.coseAlgorithmIdentifier) }
                        putJsonArray("deviceauth_alg_values") { add(Algorithm.ES256.coseAlgorithmIdentifier) }
                    }
                    putJsonObject("dc+sd-jwt") {
                        putJsonArray("sd-jwt_alg_values") { add(Algorithm.ESP256.joseAlgorithmIdentifier) }
                        putJsonArray("kb-jwt_alg_values") { add(Algorithm.ESP256.joseAlgorithmIdentifier) }
                    }
                }
                if (encJwk != null) {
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
        expectedSdJwtAudience: String = "origin:$origin",
    ) {
        assertEquals(expectedProtocol, responseEnvelope["protocol"]?.jsonPrimitive?.content)
        val rawData = responseEnvelope["data"]!!.jsonObject
        val payload = if (encKey != null) {
            val encryptedJwt = rawData["response"]!!.jsonPrimitive.content
            val headerObj = Json.parseToJsonElement(encryptedJwt.split('.')[0].fromBase64Url().decodeToString()).jsonObject
            val apvBytes = JsonWebEncryption.extractProtectedHeaderApvBytes(encryptedJwt)
            assertEquals(NONCE.encodeToByteArray().toList(), apvBytes?.toByteArray()?.toList())
            val apuStr = headerObj["apu"]!!.jsonPrimitive.content.fromBase64Url().decodeToString()
            assertTrue(apuStr.isNotEmpty() && apuStr != NONCE)
            JsonWebEncryption.decrypt(
                encryptedJwt = encryptedJwt,
                recipientKey = AsymmetricKey.anonymous(encKey, encKey.curve.defaultKeyAgreementAlgorithm),
            )
        } else {
            rawData
        }
        val vpToken = payload["vp_token"]!!.jsonObject
        val mdlToken = vpToken["mdl"]!!.jsonArray.single().jsonPrimitive.content
        val pidToken = vpToken["pid"]!!.jsonArray.single().jsonPrimitive.content

        val thumbprint = encKey?.publicKey?.toJwkThumbprint(Algorithm.SHA256)
        val handoverInfo = Cbor.encode(
            buildCborArray {
                add(origin)
                add(NONCE)
                add(if (thumbprint == null) Simple.NULL else Bstr(thumbprint))
            }
        )
        val sessionTranscript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            addCborArray {
                add("OpenID4VPDCAPIHandover")
                add(ByteString(Crypto.digest(Algorithm.SHA256, handoverInfo.toByteArray())))
            }
        }
        val deviceResponse = DeviceResponse.fromDataItem(Cbor.decode(ByteString(mdlToken.fromBase64Url())))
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

        // 3. Unsigned and multisigned (both shapes) direct_post / direct_post.jwt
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
                        put("nonce", ByteString(ByteArray(16)))
                        put("recipientPublicKey", encKey.publicKey.toCoseKey().toDataItem())
                    }
                )
            }
        ).toByteArray().toBase64Url()
        val dcapiInfoDigest = Crypto.digest(
            Algorithm.SHA256,
            Cbor.encode(buildCborArray { add(mdocEncryptionInfo); add(BANK_ORIGIN) }).toByteArray()
        )
        val sessionTranscript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            addCborArray { add("dcapi"); add(ByteString(dcapiInfoDigest)) }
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
                ).toByteArray().toBase64Url()
            )
            put("encryptionInfo", mdocEncryptionInfo)
        }
        assertRejectedBeforeConsent(fixture, "org-iso-mdoc", mdocReq, "")
    }

    @Test
    fun dcApi_enforcesExpectedOriginsForMultisignedRequests() = runTest {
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
        val unsignedWithPayload = buildJsonObject {
            put("payload", buildRequestClaims(responseMode = "dc_api", clientId = null).toString().encodeToByteArray().toBase64Url())
            put("dcql_query", unsignedPlain["dcql_query"]!!)
        }

        // Signed / multisigned shapes passed under openid4vp-v1-unsigned
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-unsigned", signedCompact, BANK_ORIGIN)
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-unsigned", multisignedBare, BANK_ORIGIN)
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-unsigned", multisignedWrapped, BANK_ORIGIN)
        assertRejectedBeforeConsent(fixture, "openid4vp-v1-unsigned", unsignedWithPayload, BANK_ORIGIN)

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

        // Legacy Draft 24 ("openid4vp") protocol is rejected before consent (both signed and unsigned)
        val draft24Unsigned = buildRequestClaims(responseMode = "dc_api", clientId = null)
        for (req in listOf(signedCompact, draft24Unsigned)) {
            fixture.consentCallCount = 0
            assertFailsWith<IllegalStateException> {
                digitalCredentialsPresentment(
                    protocol = "openid4vp",
                    data = req,
                    appId = null,
                    origin = BANK_ORIGIN,
                    preselectedDocuments = emptyList(),
                    source = fixture.source,
                )
            }
            assertEquals(0, fixture.consentCallCount)
        }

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
        val sig = fixture.bankKey.sign("$noTypHeader.$claimsB64".encodeToByteArray())
            .toCoseEncoded().toByteArray().toBase64Url()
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
            .toCoseEncoded().toByteArray().toBase64Url()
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

        // 3. OpenID4VP.generateRequest() emits expected_origins for single-signed and multisigned DC_API,
        //    and omits it for unsigned DC_API and signed DIRECT_POST.
        val singleDcReq = OpenID4VP.generateRequest(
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

        val unsignedDcReq = OpenID4VP.generateRequest(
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

        // 4. Unsigned request (ignores unrelated expected_origins per Appendix A.2)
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

    @Test
    fun dcApi_enforcesAllowlistedClientIdsAcrossProtocols() = runTest {
        val fixture = setupFixture()
        val expectedOrigins = buildJsonArray { add(BANK_ORIGIN) }
        val disallowedClientIds = listOf(
            "origin:$BANK_ORIGIN",
            "web-origin:$BANK_ORIGIN",
            "redirect_uri:$BANK_RESPONSE_URI",
            "decentralized_identifier:did:web:$BANK_DNS",
            "verifier_attestation:$BANK_DNS",
            "openid_federation:$BANK_ORIGIN",
            "x509_san_uri:$BANK_ORIGIN",
            BANK_DNS,
        )

        // 1. Single-signed and multisigned reject all non-allowlisted / unbound client_id prefixes before consent
        for (badClientId in disallowedClientIds) {
            val singleSigned = signCompactRequest(
                fixture.bankKey,
                buildRequestClaims(
                    responseMode = "dc_api",
                    clientId = badClientId,
                    expectedOriginsElement = expectedOrigins,
                )
            )
            assertRejectedBeforeConsent(fixture, "openid4vp-v1-signed", singleSigned, BANK_ORIGIN)

            for (wrap in listOf(false, true)) {
                val multisigned = buildMultisignedRequest(
                    keysAndClientIds = listOf(
                        fixture.bankKey to badClientId,
                        fixture.partnerKey to badClientId,
                    ),
                    claims = buildRequestClaims(
                        responseMode = "dc_api",
                        clientId = null,
                        expectedOriginsElement = expectedOrigins,
                    ),
                    wrapInRequest = wrap,
                )
                assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", multisigned, BANK_ORIGIN)
            }
        }

        // 2. Multisigned rejects mixed valid + invalid x5c signature headers
        val invalidSecondSignatures = listOf(
            fixture.partnerKey to "origin:$EVIL_ORIGIN",
            fixture.partnerKey to "redirect_uri:$BANK_RESPONSE_URI",
            fixture.partnerKey to BANK_CLIENT_ID,
        )
        for ((secondKey, secondClientId) in invalidSecondSignatures) {
            for (wrap in listOf(false, true)) {
                val mixedMultisig = buildMultisignedRequest(
                    keysAndClientIds = listOf(
                        fixture.bankKey to BANK_CLIENT_ID,
                        secondKey to secondClientId,
                    ),
                    claims = buildRequestClaims(
                        responseMode = "dc_api",
                        clientId = null,
                        expectedOriginsElement = expectedOrigins,
                    ),
                    wrapInRequest = wrap,
                )
                assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", mixedMultisig, BANK_ORIGIN)
            }
        }

        // 3. Multisigned rejects non-x5c signature headers carrying reserved origin:/web-origin: prefixes
        val anonPrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val anonKey = AsymmetricKey.anonymous(anonPrivKey, anonPrivKey.curve.defaultSigningAlgorithm)
        for (reservedPrefix in listOf("origin:$BANK_ORIGIN", "web-origin:$BANK_ORIGIN")) {
            val rawMultisig = buildMultisignedJwt(
                type = "oauth-authz-req+jwt",
                keys = listOf(fixture.bankKey, anonKey),
                header = { index ->
                    put("client_id", if (index == 0) BANK_CLIENT_ID else reservedPrefix)
                },
            ) {
                val claims = buildRequestClaims(
                    responseMode = "dc_api",
                    clientId = null,
                    expectedOriginsElement = expectedOrigins,
                )
                for ((k, v) in claims) {
                    put(k, v)
                }
            }
            assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", rawMultisig, BANK_ORIGIN)
            val wrappedMultisig = buildJsonObject { put("request", rawMultisig) }
            assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", wrappedMultisig, BANK_ORIGIN)
        }

        // 4. Multisigned rejects payload containing client_id even when all signature headers are valid
        for (wrap in listOf(false, true)) {
            val payloadWithClientId = buildMultisignedRequest(
                keysAndClientIds = listOf(
                    fixture.bankKey to BANK_CLIENT_ID,
                    fixture.partnerKey to PARTNER_CLIENT_ID,
                ),
                claims = buildRequestClaims(
                    responseMode = "dc_api",
                    clientId = BANK_CLIENT_ID,
                    expectedOriginsElement = expectedOrigins,
                ),
                wrapInRequest = wrap,
            )
            assertRejectedBeforeConsent(fixture, "openid4vp-v1-multisigned", payloadWithClientId, BANK_ORIGIN)
        }

        // 5. Unsigned DC API ignores spoofed origin: client_id and binds audience to caller origin
        val unsignedSpoofed = buildRequestClaims(
            responseMode = "dc_api",
            clientId = "origin:$BANK_ORIGIN",
            expectedOriginsElement = buildJsonArray { add(BANK_ORIGIN) },
        )
        fixture.consentCallCount = 0
        val unsignedResp = digitalCredentialsPresentment(
            protocol = "openid4vp-v1-unsigned",
            data = unsignedSpoofed,
            appId = null,
            origin = EVIL_ORIGIN,
            preselectedDocuments = emptyList(),
            source = fixture.source,
        )
        assertEquals(1, fixture.consentCallCount)
        assertVerifiedDcApiResponse(
            fixture = fixture,
            responseEnvelope = unsignedResp,
            expectedProtocol = "openid4vp-v1-unsigned",
            origin = EVIL_ORIGIN,
            expectedSdJwtAudience = "origin:$EVIL_ORIGIN",
        )

        // 6. Positive controls: x509_hash: works for both signed and multisigned DC API
        val bankHashClientId = "x509_hash:" + Crypto.digest(
            Algorithm.SHA256,
            fixture.bankKey.certChain.certificates.first().encoded.toByteArray()
        ).toBase64Url()
        val partnerHashClientId = "x509_hash:" + Crypto.digest(
            Algorithm.SHA256,
            fixture.partnerKey.certChain.certificates.first().encoded.toByteArray()
        ).toBase64Url()

        val signedHashReq = signCompactRequest(
            fixture.bankKey,
            buildRequestClaims(
                responseMode = "dc_api",
                clientId = bankHashClientId,
                expectedOriginsElement = expectedOrigins,
            )
        )
        fixture.consentCallCount = 0
        val signedHashResp = digitalCredentialsPresentment(
            protocol = "openid4vp-v1-signed",
            data = signedHashReq,
            appId = null,
            origin = BANK_ORIGIN,
            preselectedDocuments = emptyList(),
            source = fixture.source,
        )
        assertEquals(1, fixture.consentCallCount)
        assertVerifiedDcApiResponse(
            fixture = fixture,
            responseEnvelope = signedHashResp,
            expectedProtocol = "openid4vp-v1-signed",
            origin = BANK_ORIGIN,
            expectedSdJwtAudience = "origin:$BANK_ORIGIN",
        )

        for (wrap in listOf(false, true)) {
            val multiHashReq = buildMultisignedRequest(
                keysAndClientIds = listOf(
                    fixture.bankKey to bankHashClientId,
                    fixture.partnerKey to partnerHashClientId,
                ),
                claims = buildRequestClaims(
                    responseMode = "dc_api",
                    clientId = null,
                    expectedOriginsElement = expectedOrigins,
                ),
                wrapInRequest = wrap,
            )
            fixture.consentCallCount = 0
            val multiHashResp = digitalCredentialsPresentment(
                protocol = "openid4vp-v1-multisigned",
                data = multiHashReq,
                appId = null,
                origin = BANK_ORIGIN,
                preselectedDocuments = emptyList(),
                source = fixture.source,
            )
            assertEquals(1, fixture.consentCallCount)
            assertVerifiedDcApiResponse(
                fixture = fixture,
                responseEnvelope = multiHashResp,
                expectedProtocol = "openid4vp-v1-multisigned",
                origin = BANK_ORIGIN,
                expectedSdJwtAudience = "origin:$BANK_ORIGIN",
            )
        }
    }

    @Test
    fun openId4VpDirectApis_enforceClientIdAllowlistAndBinding() = runTest {
        val fixture = setupFixture()
        val dcApiClaims = buildRequestClaims(
            responseMode = "dc_api",
            clientId = BANK_CLIENT_ID,
            expectedOriginsElement = buildJsonArray { add(BANK_ORIGIN) },
        )

        // 1. OpenID4VP.generateResponse() rejects unvalidated/disallowed/mismatched identities before consent
        val invalidGenerateResponseCalls = listOf<suspend () -> Unit>(
            {
                OpenID4VP.generateResponse(
                    preselectedDocuments = emptyList(),
                    source = fixture.source,
                    appId = null,
                    origin = BANK_ORIGIN,
                    request = buildRequestClaims(
                        responseMode = "dc_api",
                        clientId = "origin:$BANK_ORIGIN",
                        expectedOriginsElement = buildJsonArray { add(BANK_ORIGIN) },
                    ),
                    requesterIdentities = listOf(
                        OpenID4VPRequesterIdentity(fixture.bankKey.certChain, "origin:$BANK_ORIGIN")
                    ),
                    expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
                )
            },
            {
                OpenID4VP.generateResponse(
                    preselectedDocuments = emptyList(),
                    source = fixture.source,
                    appId = null,
                    origin = BANK_ORIGIN,
                    request = dcApiClaims,
                    requesterIdentities = listOf(
                        OpenID4VPRequesterIdentity(fixture.partnerKey.certChain, BANK_CLIENT_ID)
                    ),
                    expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
                )
            },
            {
                OpenID4VP.generateResponse(
                    preselectedDocuments = emptyList(),
                    source = fixture.source,
                    appId = null,
                    origin = BANK_ORIGIN,
                    request = dcApiClaims,
                    requesterIdentities = listOf(
                        Iso18013RequesterIdentity(fixture.bankKey.certChain)
                    ),
                    expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
                )
            },
            {
                OpenID4VP.generateResponse(
                    preselectedDocuments = emptyList(),
                    source = fixture.source,
                    appId = null,
                    origin = BANK_ORIGIN,
                    request = buildRequestClaims(
                        responseMode = "dc_api",
                        clientId = PARTNER_CLIENT_ID,
                        expectedOriginsElement = buildJsonArray { add(BANK_ORIGIN) },
                    ),
                    requesterIdentities = listOf(
                        OpenID4VPRequesterIdentity.fromSignedRequest(fixture.bankKey.certChain, BANK_CLIENT_ID)
                    ),
                    expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
                )
            },
            {
                OpenID4VP.generateResponse(
                    preselectedDocuments = emptyList(),
                    source = fixture.source,
                    appId = null,
                    origin = null,
                    request = buildRequestClaims(
                        responseMode = "direct_post",
                        clientId = null,
                        responseUri = BANK_RESPONSE_URI,
                    ),
                    requesterIdentities = emptyList(),
                    expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
                )
            },
        )
        for (invalidCall in invalidGenerateResponseCalls) {
            fixture.consentCallCount = 0
            assertFailsWith<IllegalArgumentException> {
                invalidCall()
            }
            assertEquals(0, fixture.consentCallCount)
        }

        // 2. OpenID4VP.generateRequest() rejects null, blank, origin:, and web-origin: clientIds
        for (badClientId in listOf(null, "", "   ", "origin:$BANK_ORIGIN", "web-origin:$BANK_ORIGIN")) {
            assertFailsWith<IllegalArgumentException>("Single-signed generateRequest must reject '$badClientId'") {
                OpenID4VP.generateRequest(
                    origin = BANK_ORIGIN,
                    nonce = NONCE,
                    responseEncryptionKey = null,
                    verifierIdentities = listOf(VerifierIdentity(fixture.bankKey, badClientId)),
                    responseMode = OpenID4VP.ResponseMode.DC_API,
                    responseUri = null,
                    dcqlQuery = dcqlQuery(),
                )
            }
            assertFailsWith<IllegalArgumentException>("Multisigned generateRequest must reject '$badClientId'") {
                OpenID4VP.generateRequest(
                    origin = BANK_ORIGIN,
                    nonce = NONCE,
                    responseEncryptionKey = null,
                    verifierIdentities = listOf(
                        VerifierIdentity(fixture.bankKey, BANK_CLIENT_ID),
                        VerifierIdentity(fixture.partnerKey, badClientId),
                    ),
                    responseMode = OpenID4VP.ResponseMode.DC_API,
                    responseUri = null,
                    dcqlQuery = dcqlQuery(),
                )
            }
        }
    }
}
