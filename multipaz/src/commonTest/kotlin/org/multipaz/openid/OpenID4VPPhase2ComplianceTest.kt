package org.multipaz.openid

import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockEngineConfig
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.HttpRequestData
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
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.toDataItem
import org.multipaz.claim.findMatchingClaim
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
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.buildX509Cert
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocuments
import org.multipaz.mdoc.response.OtherDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.dcql.DcqlCredentialQueryException
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.DocumentStoreTestHarness
import org.multipaz.presentment.uriSchemePresentment
import org.multipaz.presentment.digitalCredentialsPresentment
import org.multipaz.request.JsonRequestedClaim
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.SdJwtVcCredential
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.util.toBase64Url
import org.multipaz.util.zlibDeflate
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.OpenID4VPDcResponse
import org.multipaz.verification.OpenID4VPPresentmentRecord
import org.multipaz.verification.QueryData
import org.multipaz.verification.VerificationSession
import org.multipaz.verification.VerificationUtil
import org.multipaz.verification.VerifierIdentity
import org.multipaz.webtoken.buildJwt
import org.multipaz.webtoken.buildMultisignedJwt
import kotlin.random.Random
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
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class OpenID4VPPhase2ComplianceTest {
    companion object {
        private const val DNS_NAME = "verifier.invalid"
        private const val ORIGIN = "https://$DNS_NAME"
        private const val RESPONSE_URI = "https://$DNS_NAME/response"
        private const val CLIENT_ID = "x509_san_dns:$DNS_NAME"
        private const val REQUEST_URI = "https://$DNS_NAME/oid4vp/req"
        private const val OPENID4VP_LINK = "openid4vp://?request_uri=https%3A%2F%2F$DNS_NAME%2Foid4vp%2Freq"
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
                    "resident_address" to Tstr("Sample Street 123"),
                    "age_over_21" to Simple.TRUE,
                    "age_in_years" to 30.toDataItem(),
                    "height" to 1.0.toDataItem(),
                )
            )
        )
        harness.provisionSdJwtVc(
            displayName = "Test PID",
            vct = EUPersonalID.EUPID_VCT,
            data = listOf(
                "given_name" to JsonPrimitive("Erika"),
                "family_name" to JsonPrimitive("Mustermann"),
                "lucky_int" to JsonPrimitive(1),
                "lucky_zero" to JsonPrimitive(0),
            )
        )
        harness.documentTypeRepository.addTransactionType(PaymentTransaction)
        return harness
    }

    private suspend fun createVerifierIdentity(
        harness: DocumentStoreTestHarness,
        dnsName: String = DNS_NAME,
        cn: String = "OpenID4VP Phase 2 Reader",
    ): VerifierIdentity {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCerts = harness.readerRootKey.certChain.certificates
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = key.publicKey,
            subject = X500Name.fromName("CN=$cn"),
            dnsName = dnsName,
            serial = ASN1Integer.fromRandom(128),
            validFrom = rootCerts.first().validityNotBefore,
            validUntil = rootCerts.first().validityNotAfter,
        )
        return VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(
                privateKey = key,
                certChain = X509CertChain(listOf(readerCert) + rootCerts),
            ),
            clientId = "x509_san_dns:$dnsName",
        )
    }

    private fun VerifierIdentity.toRequesterIdentity(): OpenID4VPRequesterIdentity =
        OpenID4VPRequesterIdentity(
            certChain = (key as AsymmetricKey.X509Certified).certChain,
            clientId = clientId!!,
        )

    private fun mdlDcql(id: String = "mdl"): JsonObject =
        Json.parseToJsonElement(
            """
                {
                  "credentials": [{
                    "id": "$id",
                    "format": "mso_mdoc",
                    "meta": { "doctype_value": "${DrivingLicense.MDL_DOCTYPE}" },
                    "claims": [
                      { "path": ["${DrivingLicense.MDL_NAMESPACE}", "family_name"] }
                    ]
                  }]
                }
            """.trimIndent()
        ).jsonObject

    private fun pidDcql(id: String = "pid"): JsonObject =
        Json.parseToJsonElement(
            """
                {
                  "credentials": [{
                    "id": "$id",
                    "format": "dc+sd-jwt",
                    "meta": { "vct_values": ["${EUPersonalID.EUPID_VCT}"] },
                    "claims": [
                      { "path": ["family_name"] }
                    ]
                  }]
                }
            """.trimIndent()
        ).jsonObject

    private suspend fun buildCustomHeaderJws(
        header: JsonObject,
        payload: JsonObject,
        key: AsymmetricKey,
    ): String {
        val headB64 = Json.encodeToString(JsonObject.serializer(), header).encodeToByteArray().toBase64Url()
        val payloadB64 = Json.encodeToString(JsonObject.serializer(), payload).encodeToByteArray().toBase64Url()
        val signingInput = "$headB64.$payloadB64"
        val sigB64 = key.sign(signingInput.encodeToByteArray()).toCoseEncoded().toByteArray().toBase64Url()
        return "$signingInput.$sigB64"
    }

    private suspend fun createSdJwtVcLeafKey(
        harness: DocumentStoreTestHarness,
        validFrom: Instant = harness.validFrom,
        validUntil: Instant = harness.validUntil,
        keyUsage: Set<X509KeyUsage> = setOf(X509KeyUsage.DIGITAL_SIGNATURE),
        includeIacaSigner: Boolean = true,
    ): AsymmetricKey.X509CertifiedExplicit {
        val dsKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = buildX509Cert(
            publicKey = dsKey.publicKey,
            signingKey = harness.iacaKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("C=US,CN=Test SD-JWT DS"),
            issuer = harness.iacaKey.certChain.certificates.first().subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(harness.iacaKey.certChain.certificates.first())
            if (keyUsage.isNotEmpty()) {
                setKeyUsage(keyUsage)
            }
        }
        val chain = if (includeIacaSigner) {
            listOf(dsCert) + harness.iacaKey.certChain.certificates
        } else {
            listOf(dsCert)
        }
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(chain),
            privateKey = dsKey,
        )
    }

    private fun mockUriEngine(
        reqJwt: String,
        responseBody: String,
        responseContentType: ContentType = ContentType.Application.Json,
        capturedGetHeaders: MutableList<String?> = mutableListOf(),
        capturedPosts: MutableList<Pair<ContentType?, String>> = mutableListOf(),
    ): HttpClientEngineFactory<MockEngineConfig> = object : HttpClientEngineFactory<MockEngineConfig> {
        override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = MockEngine { req: HttpRequestData ->
            when (req.url.toString()) {
                REQUEST_URI -> {
                    capturedGetHeaders.add(req.headers[HttpHeaders.Accept])
                    respond(
                        content = reqJwt,
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                    )
                }
                RESPONSE_URI -> {
                    val content = req.body as OutgoingContent.ByteArrayContent
                    val rawBody = content.bytes().decodeToString()
                    capturedPosts.add(content.contentType to rawBody)
                    respond(
                        content = responseBody,
                        status = HttpStatusCode.OK,
                        headers = if (responseBody.isEmpty()) {
                            headersOf()
                        } else {
                            headersOf(HttpHeaders.ContentType, responseContentType.toString())
                        },
                    )
                }
                else -> error("Unexpected URL ${req.url}")
            }
        }
    }

    @Test
    fun uriSchemeAcceptHeaderDirectPostFormAndEmpty200() = runTest {
        val harness = setupHarness()
        val verifierId = createVerifierIdentity(harness)
        val nonceBytes = ByteString(Random.nextBytes(16))
        val session = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = null,
            nonce = nonceBytes,
            state = "uri-state-123",
            encryptResponse = false,
            responseUri = RESPONSE_URI,
            documentTypeRepository = harness.documentTypeRepository,
        )
        val uriReq = session.find<VerificationSession.OpenID4VPUriSchemeRequest>()
        val reqJwt = Json.parseToJsonElement(uriReq.openID4VPRequest)
            .jsonObject["request"]!!.jsonPrimitive.content

        val getHeaders = mutableListOf<String?>()
        val posts = mutableListOf<Pair<ContentType?, String>>()
        val factory = mockUriEngine(
            reqJwt = reqJwt,
            responseBody = "",
            capturedGetHeaders = getHeaders,
            capturedPosts = posts,
        )
        val redirectUri = uriSchemePresentment(
            source = harness.presentmentSource,
            uri = OPENID4VP_LINK,
            appId = null,
            origin = ORIGIN,
            httpClientEngineFactory = factory,
        )
        assertNull(redirectUri)
        assertEquals(listOf<String?>("application/oauth-authz-req+jwt"), getHeaders)
        assertEquals(1, posts.size)
        val (postType, rawBody) = posts.single()
        assertEquals(ContentType.Application.FormUrlEncoded, postType?.withoutParameters())
        val params = rawBody.parseUrlEncodedParameters()
        assertNull(params["response"], "Unencrypted direct_post must not send alg:none response param")
        assertEquals("uri-state-123", params["state"])
        val vpTokenStr = params["vp_token"]
        assertNotNull(vpTokenStr)
        assertFalse(vpTokenStr.startsWith("eyJ"), "vp_token must be JSON object, not JWT")
        val vpTokenObj = Json.decodeFromString<JsonObject>(vpTokenStr)
        assertTrue(vpTokenObj.containsKey("mdl"))

        val record = session.processOpenID4VPUriSchemeResponse(
            postedData = mapOf("vp_token" to vpTokenStr, "state" to params["state"]!!),
        )
        record.verifyNonce(nonceBytes)
        val verified = record.verify(
            atTime = Clock.System.now(),
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = null,
        )
        assertEquals(1, verified.size)
    }

    @Test
    fun uriSchemeDirectPostJwtOmitsPlaintextStateAndReturnsRedirect() = runTest {
        val harness = setupHarness()
        val verifierId = createVerifierIdentity(harness)
        val nonceBytes = ByteString(Random.nextBytes(16))
        val session = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = pidDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = null,
            nonce = nonceBytes,
            state = "enc-state-456",
            encryptResponse = true,
            responseUri = RESPONSE_URI,
            documentTypeRepository = harness.documentTypeRepository,
        )
        val uriReq = session.find<VerificationSession.OpenID4VPUriSchemeRequest>()
        val reqJwt = Json.parseToJsonElement(uriReq.openID4VPRequest)
            .jsonObject["request"]!!.jsonPrimitive.content

        val posts = mutableListOf<Pair<ContentType?, String>>()
        val factory = mockUriEngine(
            reqJwt = reqJwt,
            responseBody = """{"redirect_uri":"$ORIGIN/callback"}""",
            capturedPosts = posts,
        )
        val redirectUri = uriSchemePresentment(
            source = harness.presentmentSource,
            uri = OPENID4VP_LINK,
            appId = null,
            origin = ORIGIN,
            httpClientEngineFactory = factory,
        )
        assertEquals("$ORIGIN/callback", redirectUri)
        assertEquals(1, posts.size)
        val params = posts.single().second.parseUrlEncodedParameters()
        assertNull(params["state"], "direct_post.jwt must not send plaintext state form field")
        val jwe = params["response"]
        assertNotNull(jwe)

        val decrypted = JsonWebEncryption.decrypt(
            encryptedJwt = jwe,
            recipientKey = AsymmetricKey.AnonymousExplicit(uriReq.responseEncryptionKey!!),
        )
        assertEquals("enc-state-456", decrypted["state"]?.jsonPrimitive?.content)
        assertTrue(decrypted["vp_token"] is JsonObject)

        val record = session.processOpenID4VPUriSchemeResponse(
            postedData = mapOf("response" to jwe),
            requireApv = true,
        )
        record.verifyNonce(nonceBytes)
        val verified = record.verify(
            atTime = Clock.System.now(),
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = null,
        )
        assertEquals(1, verified.size)
    }

    @Test
    fun sessionAndDecryptDcResponseEnforceStateAndRejectAlgNone() = runTest {
        val harness = setupHarness()
        val verifierId = createVerifierIdentity(harness)
        val encMeta = OpenID4VPClientMetadata(encryptedResponseEncValuesSupported = listOf("A256GCM"))

        val unencSessionWithState = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.DC_OPENID4VP),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            nonce = ByteString(Random.nextBytes(16)),
            state = "expected-state",
            encryptResponse = false,
            documentTypeRepository = harness.documentTypeRepository,
        )
        val unencReqWithState = unencSessionWithState.find<VerificationSession.DcOpenID4VPRequest>()
        val unencReqJson = Json.decodeFromString<JsonObject>(unencReqWithState.openID4VPRequest)
        val dcUnencResp = digitalCredentialsPresentment(
            protocol = "openid4vp-v1-signed",
            data = unencReqJson,
            appId = null,
            origin = ORIGIN,
            preselectedDocuments = emptyList(),
            source = harness.presentmentSource,
        )
        val reqNonce = JsonWebSignature.getInfo(unencReqJson["request"]!!.jsonPrimitive.content)
            .claimsSet["nonce"]!!.jsonPrimitive.content
        val decryptedDcUnenc = VerificationUtil.decryptDcResponse(
            response = dcUnencResp,
            nonce = ByteString(reqNonce.encodeToByteArray()),
            origin = ORIGIN,
            responseEncryptionKey = null,
            expectedState = "expected-state",
        ) as OpenID4VPDcResponse
        assertEquals("expected-state", decryptedDcUnenc.state)

        val dcDataObj = dcUnencResp["data"]!!.jsonObject
        val vpTokenObj = dcDataObj["vp_token"]!!.jsonObject
        // Matching state succeeds on VerificationSession
        unencSessionWithState.processDcResponse(dcUnencResp)

        // Missing or wrong state fails on VerificationSession (unencrypted)
        assertFailsWith<InvalidRequestException> {
            unencSessionWithState.processDcResponse(
                buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") { put("vp_token", vpTokenObj) }
                }
            )
        }
        assertFailsWith<InvalidRequestException> {
            unencSessionWithState.processDcResponse(
                buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") {
                        put("vp_token", vpTokenObj)
                        put("state", "wrong-state")
                    }
                }
            )
        }
        // Reject alg:none JWT in 'response' when unencrypted
        val algNoneHeader = """{"alg":"none"}""".encodeToByteArray().toBase64Url()
        val algNonePayload = buildJsonObject {
            put("vp_token", vpTokenObj)
            put("state", "expected-state")
        }.toString().encodeToByteArray().toBase64Url()
        val algNoneJwt = "$algNoneHeader.$algNonePayload."
        assertFailsWith<IllegalArgumentException> {
            unencSessionWithState.processDcResponse(
                buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") { put("response", algNoneJwt) }
                }
            )
        }
        val uriUnencSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = null,
            nonce = ByteString(Random.nextBytes(16)),
            state = "expected-state",
            encryptResponse = false,
            responseUri = RESPONSE_URI,
            documentTypeRepository = harness.documentTypeRepository,
        )
        assertFailsWith<IllegalArgumentException> {
            uriUnencSession.processOpenID4VPUriSchemeResponse(
                postedData = mapOf("response" to algNoneJwt)
            )
        }
        assertFailsWith<InvalidRequestException> {
            uriUnencSession.processOpenID4VPUriSchemeResponse(
                postedData = mapOf("vp_token" to vpTokenObj.toString())
            )
        }
        assertFailsWith<InvalidRequestException> {
            uriUnencSession.processOpenID4VPUriSchemeResponse(
                postedData = mapOf("vp_token" to vpTokenObj.toString(), "state" to "wrong-state")
            )
        }
        assertFailsWith<IllegalStateException> {
            VerificationUtil.decryptDcResponse(
                response = buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") { put("response", algNoneJwt) }
                },
                nonce = ByteString(byteArrayOf(1, 2, 3)),
                origin = ORIGIN,
                responseEncryptionKey = null,
            )
        }

        // Bad JSON types in processDcOpenID4VPResponse
        for (badData in listOf(
            buildJsonObject { put("response", 123) },
            buildJsonObject { put("vp_token", vpTokenObj); put("state", 123) },
            buildJsonObject { put("vp_token", "not-an-object"); put("state", "expected-state") },
            buildJsonObject { putJsonArray("vp_token") { add("arr") } },
        )) {
            assertFailsWith<IllegalArgumentException> {
                unencSessionWithState.processDcResponse(
                    buildJsonObject {
                        put("protocol", "openid4vp-v1-signed")
                        put("data", badData)
                    }
                )
            }
        }

        // decryptDcResponse expectedState mismatch on unencrypted response
        assertFailsWith<IllegalStateException> {
            VerificationUtil.decryptDcResponse(
                response = buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") {
                        put("vp_token", vpTokenObj)
                        put("state", "wrong-state")
                    }
                },
                nonce = ByteString(byteArrayOf(1)),
                origin = ORIGIN,
                responseEncryptionKey = null,
                expectedState = "expected-state",
            )
        }

        // Request without state must reject unexpected state in both unencrypted and encrypted responses
        val sessionNoState = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.DC_OPENID4VP),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            nonce = ByteString(Random.nextBytes(16)),
            state = null,
            encryptResponse = false,
            documentTypeRepository = harness.documentTypeRepository,
        )
        assertFailsWith<InvalidRequestException> {
            sessionNoState.processDcResponse(
                buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") {
                        put("vp_token", vpTokenObj)
                        put("state", "unexpected-state")
                    }
                }
            )
        }

        // Encrypted DC session state enforcement
        val encNonce = ByteString(Random.nextBytes(16))
        val encSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.DC_OPENID4VP),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            nonce = encNonce,
            state = "enc-dc-state",
            encryptResponse = true,
            clientMetadata = encMeta,
            responseEncryptionKeyId = "k1",
            documentTypeRepository = harness.documentTypeRepository,
        )
        val encReq = encSession.find<VerificationSession.DcOpenID4VPRequest>()
        val encPrivKey = encReq.responseEncryptionKey!! as EcPrivateKey
        val apv = encNonce.toByteArray().toBase64Url().encodeToByteString()

        suspend fun makeEncJwe(includeState: String?): String = JsonWebEncryption.encrypt(
            claimsSet = buildJsonObject {
                put("vp_token", vpTokenObj)
                includeState?.let { put("state", it) }
            },
            recipientPublicKey = encPrivKey.publicKey,
            encAlg = Algorithm.A256GCM,
            apu = null,
            apv = apv,
            kid = "k1",
        )

        val validJwe = makeEncJwe("enc-dc-state")
        encSession.processDcResponse(
            buildJsonObject {
                put("protocol", "openid4vp-v1-signed")
                putJsonObject("data") { put("response", validJwe) }
            }
        )
        val decryptedEnc = VerificationUtil.decryptDcResponse(
            response = buildJsonObject {
                put("protocol", "openid4vp-v1-signed")
                putJsonObject("data") { put("response", validJwe) }
            },
            nonce = encNonce,
            origin = ORIGIN,
            responseEncryptionKey = AsymmetricKey.AnonymousExplicit(encPrivKey),
            expectedState = "enc-dc-state",
        ) as OpenID4VPDcResponse
        assertEquals("enc-dc-state", decryptedEnc.state)

        // Missing/wrong inner state fails
        for (badInner in listOf(null, "wrong-state")) {
            val jwe = makeEncJwe(badInner)
            assertFailsWith<InvalidRequestException> {
                encSession.processDcResponse(
                    buildJsonObject {
                        put("protocol", "openid4vp-v1-signed")
                        putJsonObject("data") { put("response", jwe) }
                    }
                )
            }
            assertFailsWith<IllegalStateException> {
                VerificationUtil.decryptDcResponse(
                    response = buildJsonObject {
                        put("protocol", "openid4vp-v1-signed")
                        putJsonObject("data") { put("response", jwe) }
                    },
                    nonce = encNonce,
                    origin = ORIGIN,
                    responseEncryptionKey = AsymmetricKey.AnonymousExplicit(encPrivKey),
                    expectedState = "enc-dc-state",
                )
            }
        }

        // Spoofed outer state with matching inner state fails both VerificationSession and decryptDcResponse
        assertFailsWith<InvalidRequestException> {
            encSession.processDcResponse(
                buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") {
                        put("response", validJwe)
                        put("state", "spoofed-outer-state")
                    }
                }
            )
        }
        assertFailsWith<IllegalStateException> {
            VerificationUtil.decryptDcResponse(
                response = buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") {
                        put("response", validJwe)
                        put("state", "spoofed-outer-state")
                    }
                },
                nonce = encNonce,
                origin = ORIGIN,
                responseEncryptionKey = AsymmetricKey.AnonymousExplicit(encPrivKey),
                expectedState = "enc-dc-state",
            )
        }

        // Encrypted session without state rejects unexpected state inside JWE
        val encSessionNoState = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.DC_OPENID4VP),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            nonce = encNonce,
            state = null,
            encryptResponse = true,
            clientMetadata = encMeta,
            responseEncryptionKeyId = "k1",
            documentTypeRepository = harness.documentTypeRepository,
        )
        val encNoStatePubKey = encSessionNoState.find<VerificationSession.DcOpenID4VPRequest>()
            .responseEncryptionKey!!.publicKey as EcPublicKey
        val unexpectedStateJwe = JsonWebEncryption.encrypt(
            claimsSet = buildJsonObject {
                put("vp_token", vpTokenObj)
                put("state", "unexpected")
            },
            recipientPublicKey = encNoStatePubKey,
            encAlg = Algorithm.A256GCM,
            apu = null,
            apv = apv,
            kid = "k1",
        )
        assertFailsWith<InvalidRequestException> {
            encSessionNoState.processDcResponse(
                buildJsonObject {
                    put("protocol", "openid4vp-v1-signed")
                    putJsonObject("data") { put("response", unexpectedStateJwe) }
                }
            )
        }
    }

    @Test
    fun jwsGetInfoOptionalTypAndGenerateRequestClaimsDefaults() = runTest {
        val harness = setupHarness()
        val verifierId = createVerifierIdentity(harness)
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val alg = key.curve.defaultSigningAlgorithmFullySpecified.joseAlgorithmIdentifier!!

        // Omitted 'typ' returns type == null
        val noTypJws = buildCustomHeaderJws(
            header = buildJsonObject { put("alg", alg) },
            payload = buildJsonObject { put("sub", "alice") },
            key = AsymmetricKey.anonymous(key),
        )
        val noTypInfo = JsonWebSignature.getInfo(noTypJws)
        assertNull(noTypInfo.type)
        assertEquals("alice", noTypInfo.claimsSet["sub"]?.jsonPrimitive?.content)

        // Non-string 'typ' throws IllegalArgumentException
        val nonStringTypJws = buildCustomHeaderJws(
            header = buildJsonObject { put("alg", alg); put("typ", 123) },
            payload = buildJsonObject { put("sub", "alice") },
            key = AsymmetricKey.anonymous(key),
        )
        assertFailsWith<IllegalArgumentException> {
            JsonWebSignature.getInfo(nonStringTypJws)
        }

        // OpenID4VP.generateRequest emits iat, exp, and default aud
        val encPub = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val defaultReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "n-default",
            responseEncryptionKey = encPub,
            verifierIdentities = listOf(verifierId),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = mdlDcql(),
        )
        val defaultClaims = JsonWebSignature.getInfo(defaultReq["request"]!!.jsonPrimitive.content).claimsSet
        assertEquals(OpenID4VP.DEFAULT_REQUEST_OBJECT_AUDIENCE, defaultClaims["aud"]?.jsonPrimitive?.content)
        val iat = defaultClaims["iat"]!!.jsonPrimitive.content.toLong()
        val exp = defaultClaims["exp"]!!.jsonPrimitive.content.toLong()
        assertEquals(OpenID4VP.DEFAULT_REQUEST_OBJECT_EXPIRES_IN.inWholeSeconds, exp - iat)

        // Custom / null expiresIn & audience
        val customReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "n-custom",
            responseEncryptionKey = encPub,
            verifierIdentities = listOf(verifierId),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = mdlDcql(),
            expiresIn = null,
            audience = null,
        )
        val customClaims = JsonWebSignature.getInfo(customReq["request"]!!.jsonPrimitive.content).claimsSet
        assertNull(customClaims["exp"])
        assertNull(customClaims["aud"])

        // Invalid expiresIn or audience throws IllegalArgumentException
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "n-bad",
                responseEncryptionKey = encPub,
                verifierIdentities = listOf(verifierId),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql(),
                expiresIn = 0.seconds,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "n-bad",
                responseEncryptionKey = encPub,
                verifierIdentities = listOf(verifierId),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = mdlDcql(),
                audience = "   ",
            )
        }
    }

    @Test
    fun requestObjectClaimsValidatedAcrossAllSignedEntryPoints() = runTest {
        val harness = setupHarness()
        val verifier1 = createVerifierIdentity(harness, cn = "Reader 1")
        val verifier2 = createVerifierIdentity(harness, cn = "Reader 2")
        val now = Clock.System.now()

        val baseDcReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "nonce-claims",
            responseEncryptionKey = null,
            verifierIdentities = listOf(verifier1),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = mdlDcql(),
        )
        val baseDcClaims = JsonWebSignature.getInfo(baseDcReq["request"]!!.jsonPrimitive.content).claimsSet

        val baseUriReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "nonce-uri-claims",
            responseEncryptionKey = null,
            verifierIdentities = listOf(verifier1),
            responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            responseUri = RESPONSE_URI,
            dcqlQuery = mdlDcql(),
        )
        val baseUriClaims = JsonWebSignature.getInfo(baseUriReq["request"]!!.jsonPrimitive.content).claimsSet

        fun mutateClaims(base: JsonObject, mutations: Map<String, JsonElement?>): JsonObject =
            buildJsonObject {
                for ((k, v) in base) {
                    if (!mutations.containsKey(k)) put(k, v)
                }
                for ((k, v) in mutations) {
                    if (v != null) put(k, v)
                }
            }

        val badClaimMutations: List<Map<String, kotlinx.serialization.json.JsonElement?>> = listOf(
            mapOf("exp" to JsonPrimitive((now - 60.seconds).epochSeconds)),
            mapOf("nbf" to JsonPrimitive((now + 10.minutes).epochSeconds)),
            mapOf("iat" to JsonPrimitive((now + 10.minutes).epochSeconds)),
            mapOf("exp" to JsonPrimitive("not-a-number")),
            mapOf("aud" to JsonPrimitive("https://wrong.example")),
            mapOf("aud" to buildJsonArray { add("https://other.example") }),
        )

        for (mutations in badClaimMutations) {
            // 1. Direct OpenID4VP.generateResponse with signed requesterIdentities
            val mutatedDcClaims = mutateClaims(baseDcClaims, mutations)
            assertFailsWith<IllegalArgumentException> {
                OpenID4VP.generateResponse(
                    preselectedDocuments = emptyList(),
                    source = harness.presentmentSource,
                    appId = null,
                    origin = ORIGIN,
                    request = mutatedDcClaims,
                    requesterIdentities = listOf(verifier1.toRequesterIdentity()),
                    expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
                )
            }

            // 2. DC API single-signed via digitalCredentialsPresentment
            val singleSignedJws = buildJwt(key = verifier1.key, type = "oauth-authz-req+jwt") {
                for ((k, v) in mutatedDcClaims) put(k, v)
            }
            assertFailsWith<IllegalArgumentException> {
                digitalCredentialsPresentment(
                    protocol = "openid4vp-v1-signed",
                    data = buildJsonObject { put("request", singleSignedJws) },
                    appId = null,
                    origin = ORIGIN,
                    preselectedDocuments = emptyList(),
                    source = harness.presentmentSource,
                )
            }

            // 3. DC API multisigned via digitalCredentialsPresentment
            val multiClaims = mutateClaims(
                mutatedDcClaims,
                mapOf("client_id" to null),
            )
            val ids = listOf(verifier1, verifier2)
            val multisignedData = buildMultisignedJwt(
                type = "oauth-authz-req+jwt",
                keys = ids.map { it.key },
                header = { idx -> put("client_id", ids[idx].clientId!!) },
            ) {
                for ((k, v) in multiClaims) put(k, v)
            }
            assertFailsWith<IllegalArgumentException> {
                digitalCredentialsPresentment(
                    protocol = "openid4vp-v1-multisigned",
                    data = multisignedData,
                    appId = null,
                    origin = ORIGIN,
                    preselectedDocuments = emptyList(),
                    source = harness.presentmentSource,
                )
            }

            // 4. URI scheme via uriSchemePresentment
            val uriClaims = mutateClaims(baseUriClaims, mutations)
            val uriJws = buildJwt(key = verifier1.key, type = "oauth-authz-req+jwt") {
                for ((k, v) in uriClaims) put(k, v)
            }
            val posts = mutableListOf<Pair<ContentType?, String>>()
            assertFailsWith<IllegalArgumentException> {
                uriSchemePresentment(
                    source = harness.presentmentSource,
                    uri = OPENID4VP_LINK,
                    appId = null,
                    origin = ORIGIN,
                    httpClientEngineFactory = mockUriEngine(reqJwt = uriJws, responseBody = "", capturedPosts = posts),
                )
            }
            assertEquals(0, posts.size)
        }

        // Positive control: aud array containing self-issued.me/v2 succeeds across DC API single & multisigned
        val audArray = buildJsonArray {
            add("https://other.example")
            add(OpenID4VP.DEFAULT_REQUEST_OBJECT_AUDIENCE)
        }
        val goodSingleClaims = mutateClaims(
            baseDcClaims,
            mapOf(
                "aud" to audArray,
                "exp" to JsonPrimitive((now + 5.minutes).epochSeconds),
                "nbf" to JsonPrimitive((now - 10.seconds).epochSeconds),
            )
        )
        val goodSingleJws = buildJwt(key = verifier1.key, type = "oauth-authz-req+jwt") {
            for ((k, v) in goodSingleClaims) put(k, v)
        }
        val singleOk = digitalCredentialsPresentment(
            protocol = "openid4vp-v1-signed",
            data = buildJsonObject { put("request", goodSingleJws) },
            appId = null,
            origin = ORIGIN,
            preselectedDocuments = emptyList(),
            source = harness.presentmentSource,
        )
        assertTrue(singleOk["data"]!!.jsonObject.containsKey("vp_token"))

        val ids = listOf(verifier1, verifier2)
        val goodMultiClaims = mutateClaims(goodSingleClaims, mapOf("client_id" to null))
        val goodMultiData = buildMultisignedJwt(
            type = "oauth-authz-req+jwt",
            keys = ids.map { it.key },
            header = { idx -> put("client_id", ids[idx].clientId!!) },
        ) {
            for ((k, v) in goodMultiClaims) put(k, v)
        }
        val multiOk = digitalCredentialsPresentment(
            protocol = "openid4vp-v1-multisigned",
            data = goodMultiData,
            appId = null,
            origin = ORIGIN,
            preselectedDocuments = emptyList(),
            source = harness.presentmentSource,
        )
        assertTrue(multiOk["data"]!!.jsonObject.containsKey("vp_token"))
    }

    @Test
    fun requestParameterAndTransactionDataValidation() = runTest {
        val harness = setupHarness()
        val baseDcReq = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "nonce-params",
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = pidDcql(),
        )
        val verifier1 = createVerifierIdentity(harness)
        val baseUriSigned = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "nonce-uri-params",
            responseEncryptionKey = null,
            verifierIdentities = listOf(verifier1),
            responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            responseUri = RESPONSE_URI,
            dcqlQuery = pidDcql(),
        )
        val baseUriClaims = JsonWebSignature.getInfo(baseUriSigned["request"]!!.jsonPrimitive.content).claimsSet

        fun replaceField(base: JsonObject, key: String, value: kotlinx.serialization.json.JsonElement): JsonObject =
            buildJsonObject {
                for ((k, v) in base) {
                    if (k != key) put(k, v)
                }
                put(key, value)
            }

        val unknownCredTxB64 = PaymentTransaction.serializeOpenId4VpRequest(
            payload = PaymentTransaction.sampleData.payload,
            credentialIds = listOf("nonexistent_cred"),
            hashAlgorithms = listOf(Algorithm.SHA256),
        ).encodeToByteArray().toBase64Url()

        for (badDcReq in listOf(
            replaceField(baseDcReq, "response_type", JsonPrimitive("id_token")),
            replaceField(baseDcReq, "redirect_uri", JsonPrimitive("$ORIGIN/cb")),
            replaceField(baseDcReq, "state", JsonPrimitive("")),
            replaceField(baseDcReq, "state", JsonPrimitive(123)),
            replaceField(baseDcReq, "transaction_data", JsonPrimitive("not-an-array")),
            replaceField(baseDcReq, "transaction_data", buildJsonArray {}),
            replaceField(baseDcReq, "transaction_data", buildJsonArray { add("") }),
            replaceField(baseDcReq, "transaction_data", buildJsonArray { add(123) }),
            replaceField(baseDcReq, "transaction_data", buildJsonArray { add(unknownCredTxB64) }),
        )) {
            assertFailsWith<IllegalArgumentException> {
                OpenID4VP.generateResponse(
                    preselectedDocuments = emptyList(),
                    source = harness.presentmentSource,
                    appId = null,
                    origin = ORIGIN,
                    request = badDcReq,
                    requesterIdentities = emptyList(),
                    expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
                )
            }
        }

        // redirect_uri forbidden on DIRECT_POST too
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.generateResponse(
                preselectedDocuments = emptyList(),
                source = harness.presentmentSource,
                appId = null,
                origin = ORIGIN,
                request = replaceField(baseUriClaims, "redirect_uri", JsonPrimitive("$ORIGIN/cb")),
                requesterIdentities = listOf(verifier1.toRequesterIdentity()),
                expectedResponseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            )
        }

        // DocumentTypeRepository.parseJsonTransactions hardening
        val repo = DocumentTypeRepository()
        repo.addTransactionType(PaymentTransaction)
        val malformedItems = listOf(
            """["not-an-object"]""",
            """{"type":"${PaymentTransaction.identifier}","credential_ids":[]}""",
            """{"type":"${PaymentTransaction.identifier}","credential_ids":["", "pid"]}""",
            """{"type":"${PaymentTransaction.identifier}","credential_ids":[123]}""",
            """{"type":123,"credential_ids":["pid"]}""",
            """{"type":"","credential_ids":["pid"]}""",
            """{"credential_ids":["pid"]}""",
        )
        for (raw in malformedItems) {
            assertFailsWith<IllegalArgumentException> {
                repo.parseJsonTransactions(listOf(raw.encodeToByteArray().toBase64Url()))
            }
        }
    }

    @Test
    fun dcqlParserHardeningTrustedAuthoritiesFailClosedAndQueryData() = runTest {
        val harness = setupHarness()
        val malformedDcqlList = listOf(
            """{"credentials":[]}""",
            """{"credentials":[{"id":"bad.id","format":"dc+sd-jwt","meta":{"vct_values":["v"]}}]}""",
            """{"credentials":[
                {"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]}},
                {"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]}}
            ]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]},
                "claims":[{"id":"c1","path":["x"]},{"id":"c1","path":["y"]}]}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":[]}}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]},
                "claims":[{"path":["x"],"values":[]}]}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]},
                "claims":[{"path":["x"],"values":[null]}]}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]},
                "multiple":"true"}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]},
                "require_cryptographic_holder_binding":"false"}]}""",
            """{"credentials":[{"id":"a","format":"mso_mdoc","meta":{"doctype_value":"d"},
                "claims":[{"path":["ns","el"],"intent_to_retain":"true"}]}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]},
                "trusted_authorities":[]}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]},
                "trusted_authorities":[{"type":"aki","values":[]}]}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]},
                "trusted_authorities":[{"type":"aki","values":["!!!not-b64!!!"]}]}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]}}],
                "credential_sets":[]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]}}],
                "credential_sets":[{"required":"true","options":[["a"]]}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]}}],
                "credential_sets":[{"options":[[]]}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]}}],
                "credential_sets":[{"options":[["missing_id"]]}]}""",
        )
        for (badJson in malformedDcqlList) {
            assertFailsWith<IllegalArgumentException>("Expected failure for: $badJson") {
                DcqlQuery.fromJsonString(badJson)
            }
        }

        // QueryData.fromDcql allows omitted 'claims' and rejects empty credentials / bad types
        val noClaimsDcql = Json.parseToJsonElement(
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["${EUPersonalID.EUPID_VCT}"]}}]}"""
        ).jsonObject
        val queryData = QueryData.fromDcql(noClaimsDcql)
        assertEquals(1, queryData.size)
        for (badQd in listOf(
            """{"credentials":[]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":[123]}}]}""",
            """{"credentials":[{"id":"a","format":"dc+sd-jwt","meta":{"vct_values":["v"]},
                "require_cryptographic_holder_binding":"true"}]}""",
        )) {
            assertFailsWith<IllegalArgumentException> {
                QueryData.fromDcql(Json.decodeFromString(badQd))
            }
        }

        // Unsupported-only trusted_authorities parses & round-trips, but fails closed at execution AND verification
        val unsupportedTaJson = Json.parseToJsonElement(
            """
                {
                  "credentials": [{
                    "id": "pid",
                    "format": "dc+sd-jwt",
                    "meta": { "vct_values": ["${EUPersonalID.EUPID_VCT}"] },
                    "trusted_authorities": [
                      { "type": "etsi_tl", "values": ["https://tl.example"] }
                    ],
                    "claims": [{ "path": ["family_name"] }]
                  }]
                }
            """.trimIndent()
        ).jsonObject
        val unsupportedTaQuery = DcqlQuery.fromJson(unsupportedTaJson)
        val roundTrippedTa = unsupportedTaQuery.toJson()["credentials"]!!
            .jsonArray[0].jsonObject["trusted_authorities"]!!.jsonArray
        assertEquals("etsi_tl", roundTrippedTa[0].jsonObject["type"]!!.jsonPrimitive.content)

        // Wallet execution fails closed
        assertFailsWith<DcqlCredentialQueryException> {
            unsupportedTaQuery.execute(presentmentSource = harness.presentmentSource)
        }

        // Verifier checkPresentationMatches fails closed (vs positive control without trusted_authorities)
        val dsKey = createSdJwtVcLeafKey(harness)
        val kbKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now()
        val sdJwt = SdJwt.create(
            issuerKey = dsKey,
            kbKey = kbKey.publicKey,
            claims = buildJsonObject { put("family_name", "Mustermann") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
                put("nbf", (now - 1.minutes).epochSeconds)
                put("exp", (now + 10.minutes).epochSeconds)
            },
        )
        val presented = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(kbKey),
            nonce = "ta-nonce",
            audience = "https://verifier.example",
            creationTime = now,
        ).compactSerialization
        val verifiedPres = VerificationUtil.verifySdJwtPresentation(
            compactSerialization = presented,
            nonce = "ta-nonce",
            documentTypeRepository = harness.documentTypeRepository,
            transactionData = emptyList(),
            identifier = "pid",
            now = now,
            expectedAudience = "https://verifier.example",
        ) as JsonVerifiedPresentation

        val matchingQuery = DcqlQuery.fromJson(pidDcql()).credentialQueries.single()
        matchingQuery.checkPresentationMatches(verifiedPres, harness.documentTypeRepository)
        assertFailsWith<IllegalStateException> {
            unsupportedTaQuery.credentialQueries.single()
                .checkPresentationMatches(verifiedPres, harness.documentTypeRepository)
        }
    }

    @Test
    fun claimValueMatchingNumericEquivalence() = runTest {
        val harness = setupHarness()
        val creds = harness.documentStore.listDocumentIds().flatMap {
            harness.documentStore.lookupDocument(it)?.getCertifiedCredentials().orEmpty()
        }
        val mdocClaims = creds.single { it is MdocCredential }.getClaims(null)
        val pidClaims = creds.single { it is SdJwtVcCredential }.getClaims(null)

        // JsonClaim numeric canonical equivalence: 1 == 1.0 == 1e0 == 10e-1; 0 == -0.0
        for (equiv in listOf(JsonPrimitive(1), JsonPrimitive(1.0), Json.parseToJsonElement("1e0"),
            Json.parseToJsonElement("10e-1"))) {
            assertNotNull(
                pidClaims.findMatchingClaim(
                    JsonRequestedClaim(
                        vctValues = listOf(EUPersonalID.EUPID_VCT),
                        claimPath = buildJsonArray { add("lucky_int") },
                        values = JsonArray(listOf(equiv)),
                    )
                ),
                "Expected lucky_int=1 to match $equiv"
            )
        }
        assertNotNull(
            pidClaims.findMatchingClaim(
                JsonRequestedClaim(
                    vctValues = listOf(EUPersonalID.EUPID_VCT),
                    claimPath = buildJsonArray { add("lucky_zero") },
                    values = JsonArray(listOf(Json.parseToJsonElement("-0.0"))),
                )
            )
        )
        // Type mismatch must NOT match: "1" != 1, true != 1
        assertNull(
            pidClaims.findMatchingClaim(
                JsonRequestedClaim(
                    vctValues = listOf(EUPersonalID.EUPID_VCT),
                    claimPath = buildJsonArray { add("lucky_int") },
                    values = buildJsonArray { add("1") },
                )
            )
        )
        assertNull(
            pidClaims.findMatchingClaim(
                JsonRequestedClaim(
                    vctValues = listOf(EUPersonalID.EUPID_VCT),
                    claimPath = buildJsonArray { add("lucky_int") },
                    values = buildJsonArray { add(true) },
                )
            )
        )

        // MdocClaim numeric equivalence: CborDouble(1.0) matches 1, Uint(30) matches 3e1, no string/boolean confusion
        assertNotNull(
            mdocClaims.findMatchingClaim(
                MdocRequestedClaim(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaceName = DrivingLicense.MDL_NAMESPACE,
                    dataElementName = "height",
                    intentToRetain = false,
                    values = buildJsonArray { add(1) },
                )
            )
        )
        assertNotNull(
            mdocClaims.findMatchingClaim(
                MdocRequestedClaim(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaceName = DrivingLicense.MDL_NAMESPACE,
                    dataElementName = "age_in_years",
                    intentToRetain = false,
                    values = JsonArray(listOf(Json.parseToJsonElement("3e1"))),
                )
            )
        )
        assertNull(
            mdocClaims.findMatchingClaim(
                MdocRequestedClaim(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaceName = DrivingLicense.MDL_NAMESPACE,
                    dataElementName = "age_over_21",
                    intentToRetain = false,
                    values = buildJsonArray { add(1) },
                )
            )
        )
        assertNull(
            mdocClaims.findMatchingClaim(
                MdocRequestedClaim(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaceName = DrivingLicense.MDL_NAMESPACE,
                    dataElementName = "height",
                    intentToRetain = false,
                    values = buildJsonArray { add("1") },
                )
            )
        )
    }

    @Test
    fun sdJwtVcTypCertChainAndKeyUsageValidatedOnBothPaths() = runTest {
        val harness = setupHarness()
        val now = Clock.System.now()
        val kbKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val nonce = "sdjwt-sec-nonce"
        val audience = "https://verifier.example"

        val validDsKey = createSdJwtVcLeafKey(harness, keyUsage = setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        val emptyKuDsKey = createSdJwtVcLeafKey(harness, keyUsage = emptySet())
        val wrongKuDsKey = createSdJwtVcLeafKey(harness, keyUsage = setOf(X509KeyUsage.KEY_ENCIPHERMENT))
        val expiredDsKey = createSdJwtVcLeafKey(
            harness = harness,
            validFrom = now - 10.days,
            validUntil = now - 1.hours,
        )

        // Broken chain: leaf signed by otherRoot instead of intermediate
        val rogueRoot = Crypto.createEcPrivateKey(EcCurve.P256)
        val wrongCaKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val unrelatedCaCert = buildX509Cert(
            publicKey = wrongCaKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rogueRoot, rogueRoot.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("C=US,CN=Rogue CA"),
            issuer = X500Name.fromName("C=US,CN=Rogue Root"),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, 0)
        }
        val brokenChainKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(validDsKey.certChain.certificates.first(), unrelatedCaCert)),
            privateKey = validDsKey.privateKey,
        )

        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(ByteString(1, 2, 3)) }
        val sessionTranscriptBytes = Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(sessionTranscript)))
        val mdocTranscriptHash = Crypto.digest(Algorithm.SHA256, Cbor.encode(sessionTranscriptBytes).toByteArray()).toBase64Url()

        suspend fun buildPresentedSdJwt(
            typ: String?,
            dsKey: AsymmetricKey.X509CertifiedExplicit,
            aud: String,
            nonceVal: String,
        ): String {
            val nonSd = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
                put("nbf", (now - 1.minutes).epochSeconds)
                put("exp", (now + 1.hours).epochSeconds)
                put("cnf", buildJsonObject { put("jwk", kbKey.publicKey.toJwk()) })
                put("given_name", "Erika")
            }
            val alg = (dsKey.publicKey as EcPublicKey)
                .curve.defaultSigningAlgorithmFullySpecified.joseAlgorithmIdentifier!!
            val issuerJwt = buildCustomHeaderJws(
                header = buildJsonObject {
                    put("alg", alg)
                    typ?.let { put("typ", it) }
                    put("x5c", dsKey.certChain.toX5c(excludeRoot = false))
                },
                payload = nonSd,
                key = dsKey,
            )
            val sdJwt = SdJwt.fromCompactSerialization("$issuerJwt~")
            return sdJwt.present(
                signingKey = AsymmetricKey.anonymous(kbKey),
                nonce = nonceVal,
                audience = aud,
                creationTime = now,
            ).compactSerialization
        }

        suspend fun verifyViaBothPaths(compactForOpenId: String, compactForOtherDoc: String) {
            VerificationUtil.verifySdJwtPresentation(
                compactSerialization = compactForOpenId,
                nonce = nonce,
                documentTypeRepository = harness.documentTypeRepository,
                transactionData = emptyList(),
                identifier = "pid",
                now = now,
                expectedAudience = audience,
            )
            val dr = buildDeviceResponse(sessionTranscript = sessionTranscript, status = DeviceResponse.STATUS_OK) {
                addOtherDocument(
                    OtherDocument(
                        docFormat = "dc+sd-jwt",
                        data = ByteString(compactForOtherDoc.encodeToByteArray().zlibDeflate()),
                    )
                )
            }
            val parsed = DeviceResponse.fromDataItem(Cbor.decode(Cbor.encode(dr.toDataItem())))
            parsed.verify(sessionTranscript = sessionTranscript, atTime = now)
        }

        // Positive: allowed 'typ' variants (including case-insensitive) with DIGITAL_SIGNATURE or empty keyUsage
        for ((typ, key) in listOf(
            "dc+sd-jwt" to validDsKey,
            "vc+sd-jwt" to validDsKey,
            "application/dc+sd-jwt" to validDsKey,
            "application/vc+sd-jwt" to validDsKey,
            "APPLICATION/DC+SD-JWT" to emptyKuDsKey,
        )) {
            verifyViaBothPaths(
                buildPresentedSdJwt(typ, key, audience, nonce),
                buildPresentedSdJwt(typ, key, mdocTranscriptHash, mdocTranscriptHash),
            )
        }

        // Negative cases checked on BOTH VerificationUtil.verifySdJwtPresentation AND OtherDocument (DeviceResponse)
        for ((badTyp, badKey) in listOf(
            null to validDsKey,
            "JWT" to validDsKey,
            "dc+sd-jwt" to expiredDsKey,
            "dc+sd-jwt" to brokenChainKey,
            "dc+sd-jwt" to wrongKuDsKey,
        )) {
            val openIdComp = buildPresentedSdJwt(badTyp, badKey, audience, nonce)
            assertFailsWith<IllegalStateException>("Expected openid reject for typ=$badTyp") {
                VerificationUtil.verifySdJwtPresentation(
                    compactSerialization = openIdComp,
                    nonce = nonce,
                    documentTypeRepository = harness.documentTypeRepository,
                    transactionData = emptyList(),
                    identifier = "pid",
                    now = now,
                    expectedAudience = audience,
                )
            }
            val otherDocComp = buildPresentedSdJwt(badTyp, badKey, mdocTranscriptHash, mdocTranscriptHash)
            val dr = buildDeviceResponse(sessionTranscript = sessionTranscript, status = DeviceResponse.STATUS_OK) {
                addOtherDocument(
                    OtherDocument(
                        docFormat = "dc+sd-jwt",
                        data = ByteString(otherDocComp.encodeToByteArray().zlibDeflate()),
                    )
                )
            }
            val parsed = DeviceResponse.fromDataItem(Cbor.decode(Cbor.encode(dr.toDataItem())))
            assertFailsWith<IllegalStateException>("Expected OtherDocument reject for typ=$badTyp") {
                parsed.verify(sessionTranscript = sessionTranscript, atTime = now)
            }
        }
        // Also verify EncryptedDocuments.decrypt() enforces SD-JWT VC typ & keyUsage
        val encParams = EncryptionParameters.fromValues(recipientPublicKey = encKey.publicKey)
        val encTranscript = EncryptedDocuments.buildSessionTranscript(
            originalSessionTranscript = sessionTranscript,
            encryptionParameters = encParams,
        )
        val encTranscriptBytes = Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(encTranscript)))
        val encTranscriptHash = Crypto.digest(Algorithm.SHA256, Cbor.encode(encTranscriptBytes).toByteArray()).toBase64Url()
        val encValidDr = buildDeviceResponse(sessionTranscript = sessionTranscript, status = DeviceResponse.STATUS_OK) {
            addEncryptedDocuments(encryptionParameters = encParams, docRequestIds = listOf(0)) {
                addOtherDocument(
                    OtherDocument(
                        docFormat = "dc+sd-jwt",
                        data = ByteString(
                            buildPresentedSdJwt("dc+sd-jwt", validDsKey, encTranscriptHash, encTranscriptHash)
                                .encodeToByteArray().zlibDeflate()
                        ),
                    )
                )
            }
        }
        val encValidParsed = DeviceResponse.fromDataItem(Cbor.decode(Cbor.encode(encValidDr.toDataItem())))
        val decValid = encValidParsed.encryptedDocuments.single().decrypt(
            recipientPrivateKey = AsymmetricKey.AnonymousExplicit(encKey),
            encryptionParameters = encParams,
            sessionTranscript = sessionTranscript,
            atTime = now,
        )
        assertEquals(1, decValid.otherDocuments.size)

        val encBadKuDr = buildDeviceResponse(sessionTranscript = sessionTranscript, status = DeviceResponse.STATUS_OK) {
            addEncryptedDocuments(encryptionParameters = encParams, docRequestIds = listOf(0)) {
                addOtherDocument(
                    OtherDocument(
                        docFormat = "dc+sd-jwt",
                        data = ByteString(
                            buildPresentedSdJwt("dc+sd-jwt", wrongKuDsKey, encTranscriptHash, encTranscriptHash)
                                .encodeToByteArray().zlibDeflate()
                        ),
                    )
                )
            }
        }
        val encBadKuParsed = DeviceResponse.fromDataItem(Cbor.decode(Cbor.encode(encBadKuDr.toDataItem())))
        assertFailsWith<IllegalStateException> {
            encBadKuParsed.encryptedDocuments.single().decrypt(
                recipientPrivateKey = AsymmetricKey.AnonymousExplicit(encKey),
                encryptionParameters = encParams,
                sessionTranscript = sessionTranscript,
                atTime = now,
            )
        }
    }

    @Test
    fun sdJwtTransactionDataHashAlgorithmAllowlistEnforced() = runTest {
        val harness = setupHarness()
        val now = Clock.System.now()
        val dsKey = createSdJwtVcLeafKey(harness)
        val kbKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val nonce = "tx-alg-nonce"
        val audience = "https://verifier.example"

        val sdJwt = SdJwt.create(
            issuerKey = dsKey,
            kbKey = kbKey.publicKey,
            claims = buildJsonObject { put("family_name", "Mustermann") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
                put("nbf", (now - 1.minutes).epochSeconds)
                put("exp", (now + 10.minutes).epochSeconds)
            },
        )

        val defaultSha256TxB64 = PaymentTransaction.serializeOpenId4VpRequest(
            payload = PaymentTransaction.sampleData.payload,
            credentialIds = listOf("pid"),
            hashAlgorithms = null,
        ).encodeToByteArray().toBase64Url()
        val sha384OnlyOrComboTxB64 = PaymentTransaction.serializeOpenId4VpRequest(
            payload = PaymentTransaction.sampleData.payload,
            credentialIds = listOf("pid"),
            hashAlgorithms = listOf(Algorithm.SHA256, Algorithm.SHA384),
        ).encodeToByteArray().toBase64Url()

        val defaultTxMap = harness.documentTypeRepository.parseJsonTransactions(listOf(defaultSha256TxB64))
        val comboTxMap = harness.documentTypeRepository.parseJsonTransactions(listOf(sha384OnlyOrComboTxB64))

        // Presentation claiming sha-384 when transaction defaults to SHA-256 only
        val sha384OverDefaultDigest = Crypto.digest(
            Algorithm.SHA384,
            defaultSha256TxB64.encodeToByteArray()
        ).toBase64Url()
        val disallowedKb = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(kbKey),
            nonce = nonce,
            audience = audience,
            creationTime = now,
        ) {
            putJsonArray("transaction_data_hashes") { add(sha384OverDefaultDigest) }
            put("transaction_data_hashes_alg", "sha-384")
        }
        assertFailsWith<IllegalStateException> {
            disallowedKb.verify(
                issuerKey = dsKey.certChain.certificates.first().publicKey,
                checkNonce = { it == nonce },
                checkAudience = { it == audience },
                checkCreationTime = { true },
                transactionData = defaultTxMap["pid"]!!,
            )
        }
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifySdJwtPresentation(
                compactSerialization = disallowedKb.compactSerialization,
                nonce = nonce,
                documentTypeRepository = harness.documentTypeRepository,
                transactionData = defaultTxMap["pid"]!!,
                identifier = "pid",
                now = now,
                expectedAudience = audience,
            )
        }

        // Positive control: sha-384 accepted when transaction explicitly includes SHA-384 in hashAlgorithms
        val sha384AllowedDigest = Crypto.digest(
            Algorithm.SHA384,
            sha384OnlyOrComboTxB64.encodeToByteArray()
        ).toBase64Url()
        val allowedKb = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(kbKey),
            nonce = nonce,
            audience = audience,
            creationTime = now,
        ) {
            putJsonArray("transaction_data_hashes") { add(sha384AllowedDigest) }
            put("transaction_data_hashes_alg", "sha-384")
        }
        allowedKb.verify(
            issuerKey = dsKey.certChain.certificates.first().publicKey,
            checkNonce = { it == nonce },
            checkAudience = { it == audience },
            checkCreationTime = { true },
            transactionData = comboTxMap["pid"]!!,
        )
        val verified = VerificationUtil.verifySdJwtPresentation(
            compactSerialization = allowedKb.compactSerialization,
            nonce = nonce,
            documentTypeRepository = harness.documentTypeRepository,
            transactionData = comboTxMap["pid"]!!,
            identifier = "pid",
            now = now,
            expectedAudience = audience,
        )
        assertTrue(verified is JsonVerifiedPresentation)
    }

    @Test
    fun verifierAudienceMultiOriginVpTokenAndRequestGenerators() = runTest {
        val harness = setupHarness()
        val verifier1 = createVerifierIdentity(harness, cn = "Verifier 1")
        val verifier2 = createVerifierIdentity(harness, cn = "Verifier 2")
        val now = Clock.System.now()
        val dsKey = createSdJwtVcLeafKey(harness)
        val kbKey = Crypto.createEcPrivateKey(EcCurve.P256)

        val sdJwt = SdJwt.create(
            issuerKey = dsKey,
            kbKey = kbKey.publicKey,
            claims = buildJsonObject { put("family_name", "Mustermann") },
            nonSdClaims = buildJsonObject {
                put("iss", "https://issuer.example")
                put("vct", EUPersonalID.EUPID_VCT)
                put("nbf", (now - 1.minutes).epochSeconds)
                put("exp", (now + 10.minutes).epochSeconds)
            },
        )
        val sdJwtPresentation = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(kbKey),
            nonce = "n-aud",
            audience = "origin:https://iframe.example",
            creationTime = now,
        ).compactSerialization

        // verifyOpenID4VPResponse: bare string vp_token value rejected
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = now,
                vpToken = buildJsonObject { put("pid", sdJwtPresentation) },
                sessionTranscript = null,
                nonce = "n-aud",
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                queryData = QueryData.fromDcql(pidDcql()).associateBy { it.id!! },
                expectedAudience = "origin:https://iframe.example",
                dcqlQuery = DcqlQuery.fromJson(pidDcql()),
            )
        }

        // verifyOpenID4VPResponse: missing sessionTranscript rejected for mdoc
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = now,
                vpToken = buildJsonObject { putJsonArray("mdl") { add("placeholder") } },
                sessionTranscript = null,
                nonce = "n-aud",
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                queryData = QueryData.fromDcql(mdlDcql()).associateBy { it.id!! },
                expectedAudience = ORIGIN,
                dcqlQuery = DcqlQuery.fromJson(mdlDcql()),
            )
        }

        // verifyOpenID4VPResponse: expectedAudiences allow/reject
        val audOk = VerificationUtil.verifyOpenID4VPResponse(
            now = now,
            vpToken = buildJsonObject { putJsonArray("pid") { add(sdJwtPresentation) } },
            sessionTranscript = null,
            nonce = "n-aud",
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = null,
            queryData = QueryData.fromDcql(pidDcql()).associateBy { it.id!! },
            expectedAudience = null,
            expectedAudiences = setOf("origin:$DNS_NAME", "origin:https://iframe.example"),
            dcqlQuery = DcqlQuery.fromJson(pidDcql()),
        )
        assertEquals(1, audOk.size)
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyOpenID4VPResponse(
                now = now,
                vpToken = buildJsonObject { putJsonArray("pid") { add(sdJwtPresentation) } },
                sessionTranscript = null,
                nonce = "n-aud",
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                queryData = QueryData.fromDcql(pidDcql()).associateBy { it.id!! },
                expectedAudience = null,
                expectedAudiences = setOf("origin:https://other.example"),
                dcqlQuery = DcqlQuery.fromJson(pidDcql()),
            )
        }

        // Multi-origin expectedOrigins end-to-end via VerificationSession + OpenID4VPPresentmentRecord
        val multiOriginNonce = ByteString(Random.nextBytes(16))
        val multiOriginNonceStr = multiOriginNonce.toByteArray().toBase64Url()
        val multiSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.DC_OPENID4VP),
            dcql = pidDcql().toString(),
            verifierIdentities = listOf(verifier1),
            origin = "https://app.example",
            nonce = multiOriginNonce,
            encryptResponse = false,
            documentTypeRepository = harness.documentTypeRepository,
            expectedOrigins = listOf("https://app.example", "https://iframe.example"),
        )
        val iframePres = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(kbKey),
            nonce = multiOriginNonceStr,
            audience = "origin:https://iframe.example",
            creationTime = now,
        ).compactSerialization
        val multiRecord = multiSession.processDcResponse(
            buildJsonObject {
                put("protocol", "openid4vp-v1-signed")
                putJsonObject("data") {
                    putJsonObject("vp_token") {
                        putJsonArray("pid") { add(iframePres) }
                    }
                }
            }
        )
        assertEquals(
            1,
            multiRecord.verify(
                atTime = now,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
            ).size
        )

        val evilPres = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(kbKey),
            nonce = multiOriginNonceStr,
            audience = "origin:https://evil.example",
            creationTime = now,
        ).compactSerialization
        val evilRecord = multiSession.processDcResponse(
            buildJsonObject {
                put("protocol", "openid4vp-v1-signed")
                putJsonObject("data") {
                    putJsonObject("vp_token") {
                        putJsonArray("pid") { add(evilPres) }
                    }
                }
            }
        )
        assertFailsWith<IllegalStateException> {
            evilRecord.verify(
                atTime = now,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
            )
        }

        // Unsigned dc_api OpenID4VPPresentmentRecord without expectedAudience fails closed (no client_id fallback)
        val spoofedClientIdPres = sdJwt.present(
            signingKey = AsymmetricKey.anonymous(kbKey),
            nonce = "unsigned-nonce",
            audience = "https://spoofed-client-id.example",
            creationTime = now,
        ).compactSerialization
        val unsignedReq = buildJsonObject {
            put("response_type", "vp_token")
            put("response_mode", "dc_api")
            put("nonce", "unsigned-nonce")
            put("client_id", "https://spoofed-client-id.example")
            put("dcql_query", pidDcql())
        }
        val unsignedRecord = OpenID4VPPresentmentRecord(
            vpToken = buildJsonObject { putJsonArray("pid") { add(spoofedClientIdPres) } }.toString(),
            vpRequest = unsignedReq.toString(),
            mdocSessionTranscript = null,
            expectedAudience = null,
        )
        assertFailsWith<IllegalStateException> {
            unsignedRecord.verify(
                atTime = now,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
            )
        }

        // Request generator identity cardinality guards across Dcql, Mdoc, SdJwt & VerificationSession
        val encPub = Crypto.createEcPrivateKey(EcCurve.P256).publicKey
        val nonce = ByteString(byteArrayOf(1, 2, 3, 4))
        val mdocClaims = listOf(
            MdocRequestedClaim(
                docType = DrivingLicense.MDL_DOCTYPE,
                namespaceName = DrivingLicense.MDL_NAMESPACE,
                dataElementName = "given_name",
                intentToRetain = false,
            )
        )
        val sdJwtClaims = listOf(
            JsonRequestedClaim(
                vctValues = listOf(EUPersonalID.EUPID_VCT),
                claimPath = buildJsonArray { add("given_name") },
            )
        )

        val badIdentityCases = listOf(
            "openid4vp-v1-unsigned" to listOf(verifier1),
            "openid4vp-v1-signed" to emptyList(),
            "openid4vp-v1-signed" to listOf(verifier1, verifier2),
            "openid4vp-v1-multisigned" to emptyList(),
            "openid4vp-v1-multisigned" to listOf(verifier1),
        )
        for ((protocol, identities) in badIdentityCases) {
            assertFailsWith<IllegalArgumentException>("Expected failure for dcql $protocol") {
                VerificationUtil.generateDcRequestDcql(
                    exchangeProtocols = listOf(protocol),
                    dcql = mdlDcql(),
                    nonce = nonce,
                    origin = ORIGIN,
                    responseEncryptionKey = encPub,
                    verifierIdentities = identities,
                )
            }
            assertFailsWith<IllegalArgumentException>("Expected failure for mdoc $protocol") {
                VerificationUtil.generateDcRequestMdoc(
                    exchangeProtocols = listOf(protocol),
                    docType = DrivingLicense.MDL_DOCTYPE,
                    claims = mdocClaims,
                    nonce = nonce,
                    origin = ORIGIN,
                    responseEncryptionKey = encPub,
                    verifierIdentities = identities,
                    zkSystemSpecs = emptyList(),
                )
            }
            assertFailsWith<IllegalArgumentException>("Expected failure for sdJwt $protocol") {
                VerificationUtil.generateDcRequestSdJwt(
                    exchangeProtocols = listOf(protocol),
                    vct = listOf(EUPersonalID.EUPID_VCT),
                    claims = sdJwtClaims,
                    nonce = nonce,
                    origin = ORIGIN,
                    responseEncryptionKey = encPub,
                    verifierIdentities = identities,
                )
            }
        }

        // Empty verifierIdentities rejected for OPENID4VP_URI_SCHEME (and origin = null allowed when non-empty)
        assertFailsWith<IllegalArgumentException> {
            VerificationUtil.generateVerificationSessionForDcql(
                requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
                dcql = mdlDcql().toString(),
                verifierIdentities = emptyList(),
                origin = null,
                nonce = nonce,
                encryptResponse = false,
                responseUri = RESPONSE_URI,
            )
        }
    }
}
