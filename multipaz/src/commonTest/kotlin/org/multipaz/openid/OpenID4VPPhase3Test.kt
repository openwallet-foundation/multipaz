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
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonArray
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.toDataItem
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
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.mdoc.request.buildDeviceRequestFromDcql
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.dcql.DcqlCredentialQuery
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.DocumentStoreTestHarness
import org.multipaz.presentment.PresentmentCanceledException
import org.multipaz.presentment.PresentmentCannotSatisfyRequestException
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.uriSchemePresentment
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.toBase64Url
import org.multipaz.verification.MdocVerifiedPresentation
import org.multipaz.verification.QueryData
import org.multipaz.verification.VerificationSession
import org.multipaz.verification.VerificationUtil
import org.multipaz.verification.VerifierIdentity
import org.multipaz.webtoken.buildJwt
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes

class OpenID4VPPhase3Test {
    companion object {
        private const val DNS_NAME = "verifier.invalid"
        private const val ORIGIN = "https://$DNS_NAME"
        private const val RESPONSE_URI = "https://$DNS_NAME/response"
        private const val REQUEST_URI = "https://$DNS_NAME/oid4vp/req"
        private const val CLIENT_ID = "x509_san_dns:$DNS_NAME"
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
            )
        )
        harness.provisionSdJwtVc(
            displayName = "Test PID",
            vct = EUPersonalID.EUPID_VCT,
            data = listOf(
                "given_name" to JsonPrimitive("Erika"),
                "family_name" to JsonPrimitive("Mustermann"),
            )
        )
        harness.documentTypeRepository.addTransactionType(PaymentTransaction)
        return harness
    }

    private suspend fun createVerifierIdentity(
        harness: DocumentStoreTestHarness,
        curve: EcCurve = EcCurve.P256,
        dnsName: String = DNS_NAME,
    ): VerifierIdentity {
        val key = Crypto.createEcPrivateKey(curve)
        val rootCerts = harness.readerRootKey.certChain.certificates
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = key.publicKey,
            subject = X500Name.fromName("CN=Phase 3 Verifier"),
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

    private fun mdlDcql(): JsonObject = buildJsonObject {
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
                            add("given_name")
                        }
                    }
                }
            }
        }
    }

    private fun alternativeCredentialSetsDcql(): JsonObject = buildJsonObject {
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
                            add("given_name")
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
        putJsonArray("credential_sets") {
            addJsonObject {
                put("required", true)
                putJsonArray("options") {
                    addJsonArray { add("mdl") }
                    addJsonArray { add("pid") }
                }
            }
        }
    }

    @Test
    fun walletMetadataDefaultsRoundTripAndValidation() = runTest {
        val defaultWithoutZk = OpenID4VPWalletMetadata.default(includeMsoMdocZk = false)
        assertNull(defaultWithoutZk.vpFormatsSupported?.msoMdocZk)
        assertNotNull(defaultWithoutZk.vpFormatsSupported?.msoMdoc)
        assertNotNull(defaultWithoutZk.vpFormatsSupported?.sdJwtVc)

        val defaultWithZk = OpenID4VPWalletMetadata.default(includeMsoMdocZk = true)
        assertNotNull(defaultWithZk.vpFormatsSupported?.msoMdocZk)

        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val full = OpenID4VPWalletMetadata(
            vpFormatsSupported = defaultWithZk.vpFormatsSupported,
            clientIdPrefixesSupported = listOf("x509_san_dns", "x509_hash"),
            requestObjectSigningAlgValuesSupported = listOf("ES256", "ES384"),
            responseTypesSupported = listOf("vp_token"),
            responseModesSupported = listOf("direct_post", "direct_post.jwt"),
            jwks = listOf(OpenID4VPClientMetadata.createEncryptionJwk(encKey.publicKey, kid = "w1")),
            authorizationEncryptionAlgValuesSupported = listOf("ECDH-ES"),
            authorizationEncryptionEncValuesSupported = listOf("A128GCM", "A256GCM"),
        )
        val roundTripped = OpenID4VPWalletMetadata.fromJsonString(
            Json.encodeToString(JsonObject.serializer(), full.toJson())
        )
        assertEquals(full, roundTripped)

        // Reject malformed inputs
        val badInputs = listOf(
            "[]",
            """{"client_id_prefixes_supported":[]}""",
            """{"client_id_prefixes_supported":["  "]}""",
            """{"request_object_signing_alg_values_supported":[""]}""",
            """{"response_types_supported":[123]}""",
            """{"response_modes_supported":{}}""",
            """{"authorization_encryption_alg_values_supported":[]}""",
            """{"authorization_encryption_enc_values_supported":[" "]}""",
            """{"jwks":[]}""",
            """{"jwks":{}}""",
            """{"jwks":{"keys":"bad"}}""",
            """{"jwks":{"keys":["bad"]}}""",
            """{"vp_formats_supported":{}}""",
        )
        for (raw in badInputs) {
            assertFailsWith<IllegalArgumentException>("Should reject wallet_metadata: $raw") {
                OpenID4VPWalletMetadata.fromJsonString(raw)
            }
        }
        assertEquals(
            emptyList(),
            OpenID4VPWalletMetadata.fromJsonString("""{"jwks":{"keys":[]}}""").jwks,
        )
    }

    @Test
    fun vpFormatsIntersection() {
        val mdocFirst = OpenID4VPVpFormatsSupported(
            msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                issuerAuthAlgValues = listOf(-7, -35),
                deviceAuthAlgValues = null,
            ),
            sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                sdJwtAlgValues = listOf("ES256", "ES384"),
                kbJwtAlgValues = listOf("ES256"),
            ),
        )
        val mdocSecond = OpenID4VPVpFormatsSupported(
            msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                issuerAuthAlgValues = listOf(-35, -36),
                deviceAuthAlgValues = listOf(-7),
            ),
            sdJwtVc = OpenID4VPVpFormatsSupported.SdJwtVcFormat(
                sdJwtAlgValues = listOf("ES384"),
                kbJwtAlgValues = null,
            ),
        )
        val intersected = mdocFirst.intersect(mdocSecond)
        assertNotNull(intersected)
        assertEquals(listOf(-35), intersected.msoMdoc?.issuerAuthAlgValues)
        assertEquals(listOf(-7), intersected.msoMdoc?.deviceAuthAlgValues)
        assertEquals(listOf("ES384"), intersected.sdJwtVc?.sdJwtAlgValues)
        assertEquals(listOf("ES256"), intersected.sdJwtVc?.kbJwtAlgValues)

        val disjoint = OpenID4VPVpFormatsSupported(
            msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(issuerAuthAlgValues = listOf(-36)),
        )
        assertNull(mdocFirst.intersect(disjoint))
    }

    @Test
    fun buildAuthorizationRequestUriAndSessionHelper() = runTest {
        val harness = setupHarness()
        val verifierId = createVerifierIdentity(harness)
        val uriPost = OpenID4VP.buildAuthorizationRequestUri(
            clientId = CLIENT_ID,
            requestUri = REQUEST_URI,
            requestUriMethod = "post",
            scheme = "haip-vp",
        )
        assertTrue(uriPost.startsWith("haip-vp://?"))
        val parsed = uriPost.substringAfter('?').parseUrlEncodedParameters()
        assertEquals(CLIENT_ID, parsed["client_id"])
        assertEquals(REQUEST_URI, parsed["request_uri"])
        assertEquals("post", parsed["request_uri_method"])

        val session = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            responseUri = RESPONSE_URI,
            documentTypeRepository = harness.documentTypeRepository,
        )
        val sessionUri = session.buildOpenID4VPUriSchemeAuthorizationUri(
            requestUri = REQUEST_URI,
            requestUriMethod = "post",
        )
        assertTrue(sessionUri.startsWith("openid4vp://?"))
        val sessionParams = sessionUri.substringAfter('?').parseUrlEncodedParameters()
        assertEquals(CLIENT_ID, sessionParams["client_id"])
        assertEquals("post", sessionParams["request_uri_method"])

        // Reject invalid inputs
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.buildAuthorizationRequestUri(CLIENT_ID, "http://$DNS_NAME/req")
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.buildAuthorizationRequestUri("", REQUEST_URI)
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.buildAuthorizationRequestUri(CLIENT_ID, REQUEST_URI, requestUriMethod = "put")
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.buildAuthorizationRequestUri(CLIENT_ID, REQUEST_URI, scheme = "1bad")
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.buildAuthorizationRequestUri("origin:https://verifier.invalid", REQUEST_URI)
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.buildAuthorizationRequestUri("web-origin:https://verifier.invalid", REQUEST_URI)
        }

        val dcSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.DC_OPENID4VP),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            documentTypeRepository = harness.documentTypeRepository,
        )
        assertFailsWith<IllegalStateException> {
            dcSession.buildOpenID4VPUriSchemeAuthorizationUri(REQUEST_URI)
        }
    }

    @Test
    fun requestUriPostBuilderParsingIntersectionAndRejections() = runTest {
        val harness = setupHarness()
        val verifierId = createVerifierIdentity(harness, curve = EcCurve.P256)
        val session = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            responseUri = RESPONSE_URI,
            documentTypeRepository = harness.documentTypeRepository,
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                        issuerAuthAlgValues = listOf(-7, -35),
                        deviceAuthAlgValues = listOf(-7, -35),
                    ),
                    sdJwtVc = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat(),
                ),
            ),
        )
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
            responseModesSupported = listOf("direct_post.jwt"),
        )
        val postedData = mapOf(
            "wallet_metadata" to Json.encodeToString(JsonObject.serializer(), walletMeta.toJson()),
            "wallet_nonce" to "wn-123456",
        )
        val reqJwt = session.buildOpenID4VPUriSchemeRequestObject(
            verifierIdentity = verifierId,
            postedData = postedData,
        )
        val info = JsonWebSignature.getInfo(reqJwt)
        assertEquals("wn-123456", info.claimsSet["wallet_nonce"]?.jsonPrimitive?.content)
        assertEquals(OpenID4VP.DEFAULT_REQUEST_OBJECT_AUDIENCE, info.claimsSet["aud"]?.jsonPrimitive?.content)
        val parsedMeta = OpenID4VPClientMetadata.fromJson(info.claimsSet["client_metadata"]!!.jsonObject)
        assertEquals(listOf(-7), parsedMeta.vpFormatsSupported?.msoMdoc?.issuerAuthAlgValues)
        assertNull(parsedMeta.vpFormatsSupported?.sdJwtVc)

        // Alternative credential_sets where wallet supports only dc+sd-jwt succeeds
        val altSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = alternativeCredentialSetsDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            responseUri = RESPONSE_URI,
            documentTypeRepository = harness.documentTypeRepository,
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported.default(),
            ),
        )
        val sdJwtOnlyWalletMeta = OpenID4VPWalletMetadata(
            vpFormatsSupported = OpenID4VPVpFormatsSupported(
                sdJwtVc = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat(),
            ),
        )
        val altJwt = altSession.buildOpenID4VPUriSchemeRequestObject(
            verifierIdentity = verifierId,
            postedData = mapOf(
                "wallet_metadata" to Json.encodeToString(JsonObject.serializer(), sdJwtOnlyWalletMeta.toJson()),
                "wallet_nonce" to "alt-wn",
            ),
        )
        val altMeta = OpenID4VPClientMetadata.fromJson(
            JsonWebSignature.getInfo(altJwt).claimsSet["client_metadata"]!!.jsonObject
        )
        assertNull(altMeta.vpFormatsSupported?.msoMdoc)
        assertNotNull(altMeta.vpFormatsSupported?.sdJwtVc)

        // parseRequestUriPost rejections
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.parseRequestUriPost(mapOf("wallet_nonce" to "   "))
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.parseRequestUriPost(mapOf("wallet_metadata" to "   "))
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.parseRequestUriPost(mapOf("wallet_metadata" to "not-json"))
        }

        // buildRequestObjectForRequestUriPost rejections
        val otherVerifier = createVerifierIdentity(harness, dnsName = "other.invalid")
        assertFailsWith<IllegalArgumentException> {
            session.buildOpenID4VPUriSchemeRequestObject(verifierIdentity = otherVerifier, postedData = emptyMap())
        }
        assertFailsWith<IllegalArgumentException> {
            val mismatchPrefix = walletMeta.copy(clientIdPrefixesSupported = listOf("x509_hash"))
            session.buildOpenID4VPUriSchemeRequestObject(
                verifierIdentity = verifierId,
                postedData = mapOf(
                    "wallet_metadata" to Json.encodeToString(JsonObject.serializer(), mismatchPrefix.toJson())
                ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            val mismatchMode = walletMeta.copy(responseModesSupported = listOf("direct_post"))
            session.buildOpenID4VPUriSchemeRequestObject(
                verifierIdentity = verifierId,
                postedData = mapOf(
                    "wallet_metadata" to Json.encodeToString(JsonObject.serializer(), mismatchMode.toJson())
                ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            val mismatchRt = walletMeta.copy(responseTypesSupported = listOf("code"))
            session.buildOpenID4VPUriSchemeRequestObject(
                verifierIdentity = verifierId,
                postedData = mapOf(
                    "wallet_metadata" to Json.encodeToString(JsonObject.serializer(), mismatchRt.toJson())
                ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            val mismatchAlg = walletMeta.copy(requestObjectSigningAlgValuesSupported = listOf("ES384"))
            session.buildOpenID4VPUriSchemeRequestObject(
                verifierIdentity = verifierId,
                postedData = mapOf(
                    "wallet_metadata" to Json.encodeToString(JsonObject.serializer(), mismatchAlg.toJson())
                ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            val disjointVp = walletMeta.copy(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(issuerAuthAlgValues = listOf(-36)),
                )
            )
            session.buildOpenID4VPUriSchemeRequestObject(
                verifierIdentity = verifierId,
                postedData = mapOf(
                    "wallet_metadata" to Json.encodeToString(JsonObject.serializer(), disjointVp.toJson())
                ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            OpenID4VP.buildRequestObjectForRequestUriPost(
                baseRequest = buildJsonObject {
                    putJsonArray("signatures") { addJsonObject { put("protected", "e30") } }
                },
                verifierIdentity = verifierId,
                postedData = emptyMap(),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            val reservedOriginId = VerifierIdentity(
                key = verifierId.key,
                clientId = "origin:https://$DNS_NAME",
            )
            OpenID4VP.buildRequestObjectForRequestUriPost(
                baseRequest = mdlDcql(),
                verifierIdentity = reservedOriginId,
                postedData = emptyMap(),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            val reservedWebOriginId = VerifierIdentity(
                key = verifierId.key,
                clientId = "web-origin:https://$DNS_NAME",
            )
            OpenID4VP.buildRequestObjectForRequestUriPost(
                baseRequest = mdlDcql(),
                verifierIdentity = reservedWebOriginId,
                postedData = emptyMap(),
            )
        }
    }

    @Test
    fun uriSchemePresentmentRequestUriMethodPostEndToEndAndFailures() = runTest {
        val harness = setupHarness()
        harness.readerTrustManager.addX509Cert(
            harness.readerRootKey.certChain.certificates.first(),
            metadata = TrustMetadata(displayName = "Phase 3 Verifier"),
        )
        val verifierId = createVerifierIdentity(harness)
        val session = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            responseUri = RESPONSE_URI,
            state = "req-post-state",
            documentTypeRepository = harness.documentTypeRepository,
        )
        val launchUri = session.buildOpenID4VPUriSchemeAuthorizationUri(
            requestUri = REQUEST_URI,
            requestUriMethod = "post",
        )
        var capturedRequestPost = ""
        val capturedResponsePosts = mutableListOf<String>()
        val customWalletMeta = OpenID4VPWalletMetadata(
            vpFormatsSupported = OpenID4VPVpFormatsSupported.default(),
            clientIdPrefixesSupported = listOf("x509_san_dns"),
        )

        val e2eFactory = object : HttpClientEngineFactory<MockEngineConfig> {
            override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = MockEngine { req ->
                when (req.url.toString()) {
                    REQUEST_URI -> {
                        assertEquals("POST", req.method.value)
                        capturedRequestPost = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
                        val reqParams = capturedRequestPost.parseUrlEncodedParameters()
                        val signedReq = session.buildOpenID4VPUriSchemeRequestObject(
                            verifierIdentity = verifierId,
                            postedData = mapOf(
                                "wallet_metadata" to reqParams["wallet_metadata"]!!,
                                "wallet_nonce" to reqParams["wallet_nonce"]!!,
                            ),
                        )
                        respond(
                            content = signedReq,
                            status = HttpStatusCode.OK,
                            headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                        )
                    }
                    RESPONSE_URI -> {
                        val raw = (req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString()
                        capturedResponsePosts.add(raw)
                        respond(
                            content = """{"redirect_uri":"https://$DNS_NAME/complete"}""",
                            status = HttpStatusCode.OK,
                            headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                        )
                    }
                    else -> error("Unexpected URL ${req.url}")
                }
            }
        }

        val fixedRandom = object : Random() {
            override fun nextBits(bitCount: Int): Int = 0x5A
            override fun nextBytes(array: ByteArray, fromIndex: Int, toIndex: Int): ByteArray {
                for (i in fromIndex until toIndex) array[i] = i.toByte()
                return array
            }
        }
        val redirectUri = uriSchemePresentment(
            source = harness.presentmentSource,
            uri = launchUri,
            appId = null,
            origin = ORIGIN,
            httpClientEngineFactory = e2eFactory,
            walletMetadata = customWalletMeta,
            random = fixedRandom,
        )
        assertEquals("https://$DNS_NAME/complete", redirectUri)
        val reqForm = capturedRequestPost.parseUrlEncodedParameters()
        assertNotNull(reqForm["wallet_metadata"])
        assertNotNull(reqForm["wallet_nonce"])
        assertEquals(1, capturedResponsePosts.size)
        val respParams = capturedResponsePosts.single().parseUrlEncodedParameters()
        val encMap = mapOf("response" to respParams["response"]!!)
        val record = session.processOpenID4VPUriSchemeResponse(encMap, requireApv = true)
        val verified = record.verify(
            atTime = Clock.System.now(),
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = null,
        )
        assertTrue(verified.isNotEmpty())

        // Missing or mismatched wallet_nonce on request_uri_method=post -> fail with 0 POSTs to response_uri
        val baseClaims = JsonWebSignature.getInfo(
            Json.parseToJsonElement(
                session.find<VerificationSession.OpenID4VPUriSchemeRequest>().openID4VPRequest
            ).jsonObject["request"]!!.jsonPrimitive.content
        ).claimsSet
        for (tamperedWalletNonce in listOf<String?>(null, "wrong-nonce")) {
            val reqJwt = buildJwt(key = verifierId.key, type = "oauth-authz-req+jwt") {
                for ((k, v) in baseClaims) {
                    if (k != "wallet_nonce") put(k, v)
                }
                tamperedWalletNonce?.let { put("wallet_nonce", it) }
            }
            var postCount = 0
            val failFactory = object : HttpClientEngineFactory<MockEngineConfig> {
                override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = MockEngine { req ->
                    when (req.url.toString()) {
                        REQUEST_URI -> respond(
                            content = reqJwt,
                            status = HttpStatusCode.OK,
                            headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                        )
                        RESPONSE_URI -> {
                            postCount++
                            respond("", HttpStatusCode.OK)
                        }
                        else -> error("Unexpected ${req.url}")
                    }
                }
            }
            assertFailsWith<IllegalArgumentException> {
                uriSchemePresentment(
                    source = harness.presentmentSource,
                    uri = launchUri,
                    appId = null,
                    origin = ORIGIN,
                    httpClientEngineFactory = failFactory,
                )
            }
            assertEquals(0, postCount)
        }

        // Bad request_uri_method and launch client_id mismatch fail with 0 POSTs
        var zeroPosts = 0
        val okFactory = object : HttpClientEngineFactory<MockEngineConfig> {
            override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = MockEngine { req ->
                when (req.url.toString()) {
                    REQUEST_URI -> respond(
                        content = buildJwt(key = verifierId.key, type = "oauth-authz-req+jwt") {
                            for ((k, v) in baseClaims) put(k, v)
                        },
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                    )
                    RESPONSE_URI -> {
                        zeroPosts++
                        respond("", HttpStatusCode.OK)
                    }
                    else -> error("Unexpected ${req.url}")
                }
            }
        }
        assertFailsWith<IllegalArgumentException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = "openid4vp://?request_uri=https%3A%2F%2F$DNS_NAME%2Foid4vp%2Freq&request_uri_method=put",
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = okFactory,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = OpenID4VP.buildAuthorizationRequestUri(
                    clientId = "x509_san_dns:wrong.invalid",
                    requestUri = REQUEST_URI,
                ),
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = okFactory,
            )
        }
        assertEquals(0, zeroPosts)
    }

    @Test
    fun section85WalletErrorPostsAndSuppressions() = runTest {
        val harness = setupHarness()
        val verifierId = createVerifierIdentity(harness)

        fun makeMockEngine(
            requestJwt: String,
            postResponseStatus: HttpStatusCode = HttpStatusCode.OK,
            postResponseBody: String = """{"redirect_uri":"https://$DNS_NAME/err-redirect"}""",
            postResponseContentType: String = ContentType.Application.Json.toString(),
            capturedPosts: MutableList<String>,
        ): HttpClientEngineFactory<MockEngineConfig> = object : HttpClientEngineFactory<MockEngineConfig> {
            override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = MockEngine { req ->
                when (req.url.toString()) {
                    REQUEST_URI -> respond(
                        content = requestJwt,
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                    )
                    RESPONSE_URI -> {
                        capturedPosts.add((req.body as OutgoingContent.ByteArrayContent).bytes().decodeToString())
                        respond(
                            content = postResponseBody,
                            status = postResponseStatus,
                            headers = headersOf(HttpHeaders.ContentType, postResponseContentType),
                        )
                    }
                    else -> error("Unexpected URL ${req.url}")
                }
            }
        }

        // 1. User cancel -> POSTs access_denied + state + invokes onErrorRedirectUri
        val baseSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            responseUri = RESPONSE_URI,
            state = "err-state-1",
            documentTypeRepository = harness.documentTypeRepository,
        )
        val reqJwt = Json.parseToJsonElement(
            baseSession.find<VerificationSession.OpenID4VPUriSchemeRequest>().openID4VPRequest
        ).jsonObject["request"]!!.jsonPrimitive.content
        val cancelingSource = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            resolveTrustFn = { req ->
                TrustedRequesterIdentity(
                    req.requesterIdentities.first(),
                    TrustMetadata(displayName = "Phase 3 Verifier"),
                )
            },
            showConsentPromptFn = { _, _, _, _, _ -> null },
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = listOf("mdoc"),
            domainsMdocKeyAgreement = listOf("mdoc_key_agreement"),
            domainsKeylessMdoc = listOf("mdoc_keyless"),
            domainsKeylessSdJwt = listOf("sdjwt_keyless"),
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )
        val cancelPosts = mutableListOf<String>()
        var cancelBeforeErrorCalls = 0
        var capturedErrRedirect: String? = null
        assertFailsWith<PresentmentCanceledException> {
            uriSchemePresentment(
                source = cancelingSource,
                uri = baseSession.buildOpenID4VPUriSchemeAuthorizationUri(REQUEST_URI),
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = makeMockEngine(reqJwt, capturedPosts = cancelPosts),
                sendErrorResponse = true,
                onBeforeSendErrorResponse = { cancelBeforeErrorCalls++ },
                onErrorRedirectUri = { capturedErrRedirect = it },
            )
        }
        assertEquals(0, cancelBeforeErrorCalls, "User already interacted in consent prompt")
        assertEquals(1, cancelPosts.size)
        val cancelParams = cancelPosts.single().parseUrlEncodedParameters()
        assertEquals(OpenID4VPErrorCode.ACCESS_DENIED, cancelParams["error"])
        assertEquals("err-state-1", cancelParams["state"])
        assertEquals("https://$DNS_NAME/err-redirect", capturedErrRedirect)

        // 2. Non-HTTPS error redirect_uri is rejected safely without invoking callback or masking error
        var badRedirectInvoked: String? = null
        val badRedirectPosts = mutableListOf<String>()
        var badRedirectBeforeErrorCalls = 0
        assertFailsWith<PresentmentCanceledException> {
            uriSchemePresentment(
                source = cancelingSource,
                uri = baseSession.buildOpenID4VPUriSchemeAuthorizationUri(REQUEST_URI),
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = makeMockEngine(
                    reqJwt,
                    postResponseBody = """{"redirect_uri":"http://$DNS_NAME/bad"}""",
                    capturedPosts = badRedirectPosts,
                ),
                sendErrorResponse = true,
                onBeforeSendErrorResponse = { badRedirectBeforeErrorCalls++ },
                onErrorRedirectUri = { badRedirectInvoked = it },
            )
        }
        assertEquals(0, badRedirectBeforeErrorCalls)
        assertEquals(1, badRedirectPosts.size)
        assertNull(badRedirectInvoked)

        // 3. credential_sets positive control: mdoc OR sd-jwt when client_metadata allows ONLY sd-jwt succeeds
        val altSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = alternativeCredentialSetsDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            responseUri = RESPONSE_URI,
            documentTypeRepository = harness.documentTypeRepository,
            clientMetadata = OpenID4VPClientMetadata(
                vpFormatsSupported = OpenID4VPVpFormatsSupported(
                    sdJwtVc = OpenID4VPVpFormatsSupported.defaultSdJwtVcFormat(),
                ),
            ),
        )
        val altJwt = Json.parseToJsonElement(
            altSession.find<VerificationSession.OpenID4VPUriSchemeRequest>().openID4VPRequest
        ).jsonObject["request"]!!.jsonPrimitive.content
        val altPosts = mutableListOf<String>()
        val altRedirect = uriSchemePresentment(
            source = harness.presentmentSource,
            uri = altSession.buildOpenID4VPUriSchemeAuthorizationUri(REQUEST_URI),
            appId = null,
            origin = ORIGIN,
            httpClientEngineFactory = makeMockEngine(
                altJwt,
                postResponseBody = """{"redirect_uri":"https://$DNS_NAME/ok"}""",
                capturedPosts = altPosts,
            ),
        )
        assertEquals("https://$DNS_NAME/ok", altRedirect)
        assertEquals(1, altPosts.size)
        val altParams = altPosts.single().parseUrlEncodedParameters()
        assertNull(altParams["error"])
        assertNotNull(altParams["response"])

        // 4. invalid_transaction_data maps to INVALID_TRANSACTION_DATA after onBeforeSendErrorResponse gate
        val badTxJwt = buildJwt(key = verifierId.key, type = "oauth-authz-req+jwt") {
            val baseClaims = JsonWebSignature.getInfo(reqJwt).claimsSet
            for ((k, v) in baseClaims) put(k, v)
            putJsonArray("transaction_data") {
                add(
                    buildJsonObject {
                        put("type", "payment_data")
                        putJsonArray("credential_ids") { add("unknown_cred") }
                    }.toString().encodeToByteString().toBase64Url()
                )
            }
        }
        val txPosts = mutableListOf<String>()
        var txPostCountAtBeforeCallback = -1
        var txBeforeErrorCalls = 0
        assertFailsWith<IllegalStateException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = baseSession.buildOpenID4VPUriSchemeAuthorizationUri(REQUEST_URI),
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = makeMockEngine(badTxJwt, capturedPosts = txPosts),
                sendErrorResponse = true,
                onBeforeSendErrorResponse = {
                    txBeforeErrorCalls++
                    txPostCountAtBeforeCallback = txPosts.size
                },
            )
        }
        assertEquals(1, txBeforeErrorCalls)
        assertEquals(0, txPostCountAtBeforeCallback, "No POST before onBeforeSendErrorResponse completes")
        assertEquals(1, txPosts.size)
        assertEquals(
            OpenID4VPErrorCode.INVALID_TRANSACTION_DATA,
            txPosts.single().parseUrlEncodedParameters()["error"],
        )

        // 5. Default sendErrorResponse (false) and explicit sendErrorResponse=false suppress error POSTs
        val defaultSuppressedPosts = mutableListOf<String>()
        assertFailsWith<PresentmentCanceledException> {
            uriSchemePresentment(
                source = cancelingSource,
                uri = baseSession.buildOpenID4VPUriSchemeAuthorizationUri(REQUEST_URI),
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = makeMockEngine(reqJwt, capturedPosts = defaultSuppressedPosts),
            )
        }
        assertEquals(0, defaultSuppressedPosts.size)

        val suppressedPosts = mutableListOf<String>()
        assertFailsWith<PresentmentCanceledException> {
            uriSchemePresentment(
                source = cancelingSource,
                uri = baseSession.buildOpenID4VPUriSchemeAuthorizationUri(REQUEST_URI),
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = makeMockEngine(reqJwt, capturedPosts = suppressedPosts),
                sendErrorResponse = false,
            )
        }
        assertEquals(0, suppressedPosts.size)

        // 6. Pre-response_uri validation error (expired exp) triggers 0 POSTs even when sendErrorResponse=true
        val expiredJwt = buildJwt(key = verifierId.key, type = "oauth-authz-req+jwt") {
            val baseClaims = JsonWebSignature.getInfo(reqJwt).claimsSet
            for ((k, v) in baseClaims) {
                if (k != "exp") put(k, v)
            }
            put("exp", (Clock.System.now() - 5.minutes).epochSeconds)
        }
        val expiredPosts = mutableListOf<String>()
        var expiredBeforeErrorCalls = 0
        assertFailsWith<IllegalArgumentException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = baseSession.buildOpenID4VPUriSchemeAuthorizationUri(REQUEST_URI),
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = makeMockEngine(expiredJwt, capturedPosts = expiredPosts),
                sendErrorResponse = true,
                onBeforeSendErrorResponse = { expiredBeforeErrorCalls++ },
            )
        }
        assertEquals(0, expiredBeforeErrorCalls)
        assertEquals(0, expiredPosts.size)
    }

    @Test
    fun verifierSection85ErrorParsingAcrossAllResponseProcessors() = runTest {
        val harness = setupHarness()
        val verifierId = createVerifierIdentity(harness)
        val expectedState = "verify-state-xyz"

        // A. Unencrypted session (URI scheme & DC API & decryptDcResponse)
        val uriPlainSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            responseUri = RESPONSE_URI,
            state = expectedState,
            encryptResponse = false,
            documentTypeRepository = harness.documentTypeRepository,
        )
        val plainErr = assertFailsWith<OpenID4VPErrorResponseException> {
            uriPlainSession.processOpenID4VPUriSchemeResponse(
                mapOf(
                    "error" to OpenID4VPErrorCode.ACCESS_DENIED,
                    "error_description" to "User canceled",
                    "state" to expectedState,
                )
            )
        }
        assertEquals(OpenID4VPErrorCode.ACCESS_DENIED, plainErr.error)
        assertEquals("User canceled", plainErr.errorDescription)
        assertEquals(expectedState, plainErr.state)

        // State mismatch on error is rejected BEFORE OpenID4VPErrorResponseException
        assertFailsWith<InvalidRequestException> {
            uriPlainSession.processOpenID4VPUriSchemeResponse(
                mapOf("error" to OpenID4VPErrorCode.ACCESS_DENIED, "state" to "wrong-state")
            )
        }
        assertFailsWith<InvalidRequestException> {
            uriPlainSession.processOpenID4VPUriSchemeResponse(
                mapOf("error" to OpenID4VPErrorCode.ACCESS_DENIED)
            )
        }

        // B. Encrypted session: JWE-encrypted error AND unencrypted error fallback
        val uriEncSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.OPENID4VP_URI_SCHEME),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            responseUri = RESPONSE_URI,
            state = expectedState,
            encryptResponse = true,
            documentTypeRepository = harness.documentTypeRepository,
            responseEncryptionKeyId = "enc-kid",
        )
        val encReq = uriEncSession.find<VerificationSession.OpenID4VPUriSchemeRequest>()
        val encNonce = JsonWebSignature.getInfo(
            Json.parseToJsonElement(encReq.openID4VPRequest).jsonObject["request"]!!.jsonPrimitive.content
        ).claimsSet["nonce"]!!.jsonPrimitive.content
        val encKeyPub = encReq.responseEncryptionKey!!.publicKey as EcPublicKey
        val jweErr = JsonWebEncryption.encrypt(
            claimsSet = buildJsonObject {
                put("error", OpenID4VPErrorCode.VP_FORMATS_NOT_SUPPORTED)
                put("error_description", "No supported mdoc alg")
                put("state", expectedState)
            },
            recipientPublicKey = encKeyPub,
            encAlg = Algorithm.A128GCM,
            kid = "enc-kid",
            apu = null,
            apv = encNonce.encodeToByteString(),
        )
        val decErr = assertFailsWith<OpenID4VPErrorResponseException> {
            uriEncSession.processOpenID4VPUriSchemeResponse(mapOf("response" to jweErr), requireApv = true)
        }
        assertEquals(OpenID4VPErrorCode.VP_FORMATS_NOT_SUPPORTED, decErr.error)
        assertEquals(expectedState, decErr.state)

        // Encrypted JWE with state mismatch throws InvalidRequestException BEFORE OpenID4VPErrorResponseException
        val wrongStateJweErr = JsonWebEncryption.encrypt(
            claimsSet = buildJsonObject {
                put("error", OpenID4VPErrorCode.ACCESS_DENIED)
                put("state", "wrong")
            },
            recipientPublicKey = encKeyPub,
            encAlg = Algorithm.A128GCM,
            kid = "enc-kid",
            apu = null,
            apv = encNonce.encodeToByteString(),
        )
        assertFailsWith<InvalidRequestException> {
            uriEncSession.processOpenID4VPUriSchemeResponse(mapOf("response" to wrongStateJweErr))
        }

        // Encrypted-session unencrypted fallback error
        val fallbackErr = assertFailsWith<OpenID4VPErrorResponseException> {
            uriEncSession.processOpenID4VPUriSchemeResponse(
                mapOf(
                    "error" to OpenID4VPErrorCode.INVALID_REQUEST,
                    "state" to expectedState,
                )
            )
        }
        assertEquals(OpenID4VPErrorCode.INVALID_REQUEST, fallbackErr.error)

        // Mutual exclusion & invalid error codes
        assertFailsWith<IllegalArgumentException> {
            uriEncSession.processOpenID4VPUriSchemeResponse(
                mapOf("error" to OpenID4VPErrorCode.ACCESS_DENIED, "response" to jweErr)
            )
        }
        assertFailsWith<IllegalArgumentException> {
            uriPlainSession.processOpenID4VPUriSchemeResponse(
                mapOf(
                    "error" to OpenID4VPErrorCode.ACCESS_DENIED,
                    "vp_token" to "{}",
                    "state" to expectedState,
                )
            )
        }
        for (badCode in listOf("", "bad code", "bad\"code", "bad\\code")) {
            assertFailsWith<IllegalArgumentException> {
                uriPlainSession.processOpenID4VPUriSchemeResponse(
                    mapOf("error" to badCode, "state" to expectedState)
                )
            }
        }
        for (badDesc in listOf("bad\ndesc", "bad\rdesc", "bad\u0000desc", "bad\u007fdesc")) {
            assertFailsWith<IllegalArgumentException> {
                uriPlainSession.processOpenID4VPUriSchemeResponse(
                    mapOf(
                        "error" to OpenID4VPErrorCode.ACCESS_DENIED,
                        "error_description" to badDesc,
                        "state" to expectedState,
                    )
                )
            }
        }

        // C. DC API processDcResponse & decryptDcResponse
        val dcNonce = ByteString(Random.nextBytes(16))
        val dcSession = VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.DC_OPENID4VP),
            dcql = mdlDcql().toString(),
            verifierIdentities = listOf(verifierId),
            origin = ORIGIN,
            nonce = dcNonce,
            state = expectedState,
            encryptResponse = true,
            documentTypeRepository = harness.documentTypeRepository,
            responseEncryptionKeyId = "dc-kid",
        )
        val dcReq = dcSession.find<VerificationSession.DcOpenID4VPRequest>()
        val dcPrivKey = dcReq.responseEncryptionKey!! as EcPrivateKey
        val dcNonceStr = dcNonce.toBase64Url()
        val dcJweErr = JsonWebEncryption.encrypt(
            claimsSet = buildJsonObject {
                put("error", OpenID4VPErrorCode.INVALID_TRANSACTION_DATA)
                put("state", expectedState)
            },
            recipientPublicKey = dcPrivKey.publicKey,
            encAlg = Algorithm.A128GCM,
            kid = "dc-kid",
            apu = null,
            apv = dcNonceStr.encodeToByteString(),
        )
        val dcErrResp = buildJsonObject {
            put("protocol", "openid4vp-v1-signed")
            putJsonObject("data") { put("response", dcJweErr) }
        }
        val dcProcErr = assertFailsWith<OpenID4VPErrorResponseException> {
            dcSession.processDcResponse(dcErrResp, requireApv = true)
        }
        assertEquals(OpenID4VPErrorCode.INVALID_TRANSACTION_DATA, dcProcErr.error)

        val utilErr = assertFailsWith<OpenID4VPErrorResponseException> {
            VerificationUtil.decryptDcResponse(
                response = dcErrResp,
                nonce = dcNonce,
                origin = ORIGIN,
                responseEncryptionKey = AsymmetricKey.anonymous(
                    privateKey = dcPrivKey,
                    algorithm = dcPrivKey.curve.defaultKeyAgreementAlgorithm,
                ),
                expectedState = expectedState,
                requireApv = true,
            )
        }
        assertEquals(OpenID4VPErrorCode.INVALID_TRANSACTION_DATA, utilErr.error)

        // decryptDcResponse: state mismatch checked BEFORE OpenID4VPErrorResponseException
        assertFailsWith<IllegalStateException> {
            VerificationUtil.decryptDcResponse(
                response = dcErrResp,
                nonce = dcNonce,
                origin = ORIGIN,
                responseEncryptionKey = AsymmetricKey.anonymous(
                    privateKey = dcPrivKey,
                    algorithm = dcPrivKey.curve.defaultKeyAgreementAlgorithm,
                ),
                expectedState = "other-state",
            )
        }

        // decryptDcResponse unencrypted fallback + mutual exclusion
        val fallbackDcErrResp = buildJsonObject {
            put("protocol", "openid4vp-v1-signed")
            putJsonObject("data") {
                put("error", OpenID4VPErrorCode.WALLET_UNAVAILABLE)
                put("state", expectedState)
            }
        }
        val fbErr = assertFailsWith<OpenID4VPErrorResponseException> {
            VerificationUtil.decryptDcResponse(
                response = fallbackDcErrResp,
                nonce = dcNonce,
                origin = ORIGIN,
                responseEncryptionKey = AsymmetricKey.anonymous(
                    privateKey = dcPrivKey,
                    algorithm = dcPrivKey.curve.defaultKeyAgreementAlgorithm,
                ),
                expectedState = expectedState,
            )
        }
        assertEquals(OpenID4VPErrorCode.WALLET_UNAVAILABLE, fbErr.error)
        assertFailsWith<IllegalStateException> {
            VerificationUtil.decryptDcResponse(
                response = buildJsonObject {
                    put("protocol", "openid4vp-v1-unsigned")
                    putJsonObject("data") {
                        put("error", OpenID4VPErrorCode.ACCESS_DENIED)
                        putJsonObject("vp_token") {}
                    }
                },
                nonce = dcNonce,
                origin = ORIGIN,
                responseEncryptionKey = null,
            )
        }
    }

    @Test
    fun uniformZkSystemTypeNonArrayRejection() = runTest {
        val harness = setupHarness()
        val badZkValues = listOf(
            JsonPrimitive("mock_spec_1"),
            buildJsonObject { put("id", "mock_spec_1") },
            JsonPrimitive(true),
            JsonPrimitive(42),
            JsonNull,
        )
        for (badZk in badZkValues) {
            val badDcql = buildJsonObject {
                putJsonArray("credentials") {
                    addJsonObject {
                        put("id", "zk_mdl")
                        put("format", "mso_mdoc_zk")
                        putJsonObject("meta") {
                            put("doctype_value", DrivingLicense.MDL_DOCTYPE)
                            put("zk_system_type", badZk)
                        }
                    }
                }
            }
            assertFailsWith<IllegalArgumentException>("DcqlQuery.fromJson should reject $badZk") {
                DcqlQuery.fromJson(badDcql)
            }
            assertFailsWith<IllegalArgumentException>("QueryData.fromDcql should reject $badZk") {
                QueryData.fromDcql(badDcql)
            }
            val directQuery = DcqlCredentialQuery(
                id = "zk_mdl",
                format = "mso_mdoc_zk",
                meta = buildJsonObject {
                    put("doctype_value", DrivingLicense.MDL_DOCTYPE)
                    put("zk_system_type", badZk)
                },
                mdocDocType = DrivingLicense.MDL_DOCTYPE,
                claims = emptyList(),
                claimSets = emptyList(),
                claimIdToClaim = emptyMap(),
            )
            val presentation = MdocVerifiedPresentation(
                documentSignerCertChain = harness.dsKey.certChain,
                issuerSignedClaims = emptyList(),
                deviceSignedClaims = emptyList(),
                zkpUsed = true,
                validFrom = null,
                validUntil = null,
                signedAt = null,
                expectedUpdate = null,
                docType = DrivingLicense.MDL_DOCTYPE,
                transactionResponses = null,
                vpTokenIdentifier = "zk_mdl",
                transactionData = emptyList(),
                zkSystemSpecId = "mock_spec_1",
            )
            assertFailsWith<IllegalStateException>("checkPresentationMatches should reject $badZk") {
                directQuery.checkPresentationMatches(presentation)
            }
        }

        // Positive control with valid array
        val goodDcql = buildJsonObject {
            putJsonArray("credentials") {
                addJsonObject {
                    put("id", "zk_mdl")
                    put("format", "mso_mdoc_zk")
                    putJsonObject("meta") {
                        put("doctype_value", DrivingLicense.MDL_DOCTYPE)
                        putJsonArray("zk_system_type") {
                            addJsonObject {
                                put("system", "mock_zk")
                                put("id", "mock_spec_1")
                            }
                        }
                    }
                }
            }
        }
        val parsed = DcqlQuery.fromJson(goodDcql)
        val qd = QueryData.fromDcql(goodDcql)
        assertEquals(1, qd.size)
        val presentation = MdocVerifiedPresentation(
            documentSignerCertChain = harness.dsKey.certChain,
            issuerSignedClaims = emptyList(),
            deviceSignedClaims = emptyList(),
            zkpUsed = true,
            validFrom = null,
            validUntil = null,
            signedAt = null,
            expectedUpdate = null,
            docType = DrivingLicense.MDL_DOCTYPE,
            transactionResponses = null,
            vpTokenIdentifier = "zk_mdl",
            transactionData = emptyList(),
            zkSystemSpecId = "mock_spec_1",
        )
        parsed.credentialQueries.single().checkPresentationMatches(presentation)

        // buildDeviceRequestFromDcql rejects missing or malformed zk_system_type without NPE
        val missingZkDcql = buildJsonObject {
            putJsonArray("credentials") {
                addJsonObject {
                    put("id", "zk_mdl")
                    put("format", "mso_mdoc_zk")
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
            }
        }
        assertFailsWith<IllegalArgumentException> {
            buildDeviceRequestFromDcql(
                sessionTranscript = buildCborArray { add("t") },
                dcql = missingZkDcql,
            ) {}
        }
    }
}
