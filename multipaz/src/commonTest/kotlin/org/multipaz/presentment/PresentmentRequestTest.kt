package org.multipaz.presentment

import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockEngineConfig
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.util.fromBase64Url
import org.multipaz.verification.VerifierIdentity
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class PresentmentRequestTest {

    private suspend fun createHarnessWithMdl(): DocumentStoreTestHarness {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harness.provisionMdoc(
            displayName = "my-mDL",
            docType = DrivingLicense.MDL_DOCTYPE,
            data = mapOf(
                DrivingLicense.MDL_NAMESPACE to listOf(
                    "given_name" to Tstr("Erika"),
                    "family_name" to Tstr("Mustermann"),
                )
            )
        )
        return harness
    }

    private fun sampleMdlDcqlJson(): String = """
        {
          "credentials": [
            {
              "id": "mdl",
              "format": "mso_mdoc",
              "meta": {
                "doctype_value": "${DrivingLicense.MDL_DOCTYPE}"
              },
              "claims": [
                {"id": "a", "path": ["${DrivingLicense.MDL_NAMESPACE}", "given_name"]}
              ]
            }
          ]
        }
    """.trimIndent()

    private fun mockEngineFactory(
        handler: suspend MockRequestHandleScope.(HttpRequestData) -> HttpResponseData
    ): HttpClientEngineFactory<MockEngineConfig> = object : HttpClientEngineFactory<MockEngineConfig> {
        override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = MockEngine(handler)
    }

    private suspend fun createVerifierIdentity(
        harness: DocumentStoreTestHarness,
        dnsName: String,
    ): VerifierIdentity {
        val readerPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = readerPrivateKey.publicKey,
            subject = X500Name.fromName("CN=Multipaz TEST Reader ($dnsName)"),
            dnsName = dnsName,
            serial = ASN1Integer.fromRandom(128),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
        )
        return VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(
                certChain = X509CertChain(
                    listOf(readerCert) + harness.readerRootKey.certChain.certificates
                ),
                privateKey = readerPrivateKey,
            ),
            clientId = "x509_san_dns:$dnsName",
        )
    }

    @Test
    fun deviceRequestExecutePopulatesIso18013Request() = runTest {
        val harness = createHarnessWithMdl()
        val deviceRequest = buildDeviceRequest(
            sessionTranscript = buildCborArray {
                add(Simple.NULL)
                add(Simple.NULL)
                add(ByteString(1, 2, 3))
            }
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(
                    DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)
                ),
            )
        }

        val presentmentData = deviceRequest.execute(presentmentSource = harness.presentmentSource)
        val request = assertIs<PresentmentRequest.Iso18013>(presentmentData.request)
        assertEquals(deviceRequest, request.deviceRequest)
    }

    @Test
    fun dcqlQueryExecuteLeavesRequestNull() = runTest {
        val harness = createHarnessWithMdl()
        val dcqlObj = Json.parseToJsonElement(sampleMdlDcqlJson()).jsonObject
        val dcqlQuery = DcqlQuery.fromJson(dcqlObj)

        val presentmentData = dcqlQuery.execute(presentmentSource = harness.presentmentSource)
        assertNull(presentmentData.request)
    }

    @Test
    fun openId4VpGenerateResponsePopulatesUnsignedAuthorizationRequest() = runTest {
        val harness = createHarnessWithMdl()
        val recordedData = mutableListOf<PresentmentData>()
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = { requester, trustedIdentity, data, preselected, onDocsInFocus ->
                recordedData.add(data)
                promptModelSilentConsent(requester, trustedIdentity, data, preselected, onDocsInFocus)
            },
            domainsMdocSignature = listOf("mdoc"),
        )
        val dcqlObj = Json.parseToJsonElement(sampleMdlDcqlJson()).jsonObject
        val authRequest = OpenID4VP.generateRequest(
            origin = "https://verifier.invalid",
            nonce = "test-nonce-123",
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcqlObj,
        )

        OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = source,
            appId = null,
            origin = "https://verifier.invalid",
            request = authRequest,
            requesterIdentities = emptyList(),
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
        )

        val presentmentData = recordedData.single()
        val request = assertIs<PresentmentRequest.OpenID4VP>(presentmentData.request)
        assertEquals(authRequest, request.request)
        assertNull(request.requestJwt)
        assertNotNull(request.request["nonce"])
        assertNotNull(request.request["response_mode"])
        assertNotNull(request.request["dcql_query"])
    }

    @Test
    fun digitalCredentialsPresentmentUnsignedPopulatesJsonRequest() = runTest {
        val harness = createHarnessWithMdl()
        val recordedData = mutableListOf<PresentmentData>()
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = { requester, trustedIdentity, data, preselected, onDocsInFocus ->
                recordedData.add(data)
                promptModelSilentConsent(requester, trustedIdentity, data, preselected, onDocsInFocus)
            },
            domainsMdocSignature = listOf("mdoc"),
        )
        val dcqlObj = Json.parseToJsonElement(sampleMdlDcqlJson()).jsonObject
        val authRequest = OpenID4VP.generateRequest(
            origin = "https://verifier.example",
            nonce = "unsigned-nonce-1",
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcqlObj,
        )

        digitalCredentialsPresentment(
            protocol = "openid4vp-v1-unsigned",
            data = Json.encodeToString(JsonObject.serializer(), authRequest),
            appId = null,
            origin = "https://verifier.example",
            preselectedDocuments = emptyList(),
            source = source,
        )

        val presentmentData = recordedData.single()
        val request = assertIs<PresentmentRequest.OpenID4VP>(presentmentData.request)
        assertEquals(authRequest, request.request)
        assertNull(request.requestJwt)
        assertNotNull(request.request["dcql_query"])
    }

    @Test
    fun digitalCredentialsPresentmentSingleSignedPopulatesCompactRequestJwt() = runTest {
        val harness = createHarnessWithMdl()
        val recordedData = mutableListOf<PresentmentData>()
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = { requester, trustedIdentity, data, preselected, onDocsInFocus ->
                recordedData.add(data)
                promptModelSilentConsent(requester, trustedIdentity, data, preselected, onDocsInFocus)
            },
            domainsMdocSignature = listOf("mdoc"),
        )
        val verifierIdentity = createVerifierIdentity(harness, "verifier.example")
        val dcqlObj = Json.parseToJsonElement(sampleMdlDcqlJson()).jsonObject
        val signedWrapper = OpenID4VP.generateRequest(
            origin = "https://verifier.example",
            nonce = "signed-nonce-1",
            responseEncryptionKey = null,
            verifierIdentities = listOf(verifierIdentity),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcqlObj,
        )
        val compactJwt = signedWrapper["request"]!!.jsonPrimitive.content

        digitalCredentialsPresentment(
            protocol = "openid4vp-v1-signed",
            data = Json.encodeToString(JsonObject.serializer(), signedWrapper),
            appId = null,
            origin = "https://verifier.example",
            preselectedDocuments = emptyList(),
            source = source,
        )

        val presentmentData = recordedData.single()
        val request = assertIs<PresentmentRequest.OpenID4VP>(presentmentData.request)
        assertEquals(compactJwt, request.requestJwt)
        val parts = request.requestJwt!!.split(".")
        assertEquals(3, parts.size)
        val headerObj = Json.parseToJsonElement(parts[0].fromBase64Url().decodeToString()).jsonObject
        assertEquals("oauth-authz-req+jwt", headerObj["typ"]?.jsonPrimitive?.content)
        assertNotNull(headerObj["x5c"])
        assertEquals("x509_san_dns:verifier.example", request.request["client_id"]?.jsonPrimitive?.content)
        assertNotNull(request.request["dcql_query"])
    }

    @Test
    fun digitalCredentialsPresentmentMultisignedPopulatesJwsJsonRequestJwt() = runTest {
        val harness = createHarnessWithMdl()
        val recordedData = mutableListOf<PresentmentData>()
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = { requester, trustedIdentity, data, preselected, onDocsInFocus ->
                recordedData.add(data)
                promptModelSilentConsent(requester, trustedIdentity, data, preselected, onDocsInFocus)
            },
            domainsMdocSignature = listOf("mdoc"),
        )
        val v1 = createVerifierIdentity(harness, "verifier1.example")
        val v2 = createVerifierIdentity(harness, "verifier2.example")
        val dcqlObj = Json.parseToJsonElement(sampleMdlDcqlJson()).jsonObject
        val multisignedObj = OpenID4VP.generateRequest(
            origin = "https://verifier1.example",
            nonce = "multi-nonce-1",
            responseEncryptionKey = null,
            verifierIdentities = listOf(v1, v2),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcqlObj,
        )

        // Direct form: {"payload": ..., "signatures": [...]}
        digitalCredentialsPresentment(
            protocol = "openid4vp-v1-multisigned",
            data = Json.encodeToString(JsonObject.serializer(), multisignedObj),
            appId = null,
            origin = "https://verifier1.example",
            preselectedDocuments = emptyList(),
            source = source,
        )

        // Wrapped form: {"request": {"payload": ..., "signatures": [...]}}
        digitalCredentialsPresentment(
            protocol = "openid4vp-v1-multisigned",
            data = Json.encodeToString(
                JsonObject.serializer(),
                buildJsonObject { put("request", multisignedObj) },
            ),
            appId = null,
            origin = "https://verifier1.example",
            preselectedDocuments = emptyList(),
            source = source,
        )

        assertEquals(2, recordedData.size)
        for (presentmentData in recordedData) {
            val request = assertIs<PresentmentRequest.OpenID4VP>(presentmentData.request)
            assertFalse(request.request.containsKey("client_id"))
            assertNotNull(request.request["dcql_query"])
            val jwsJson = Json.parseToJsonElement(request.requestJwt!!).jsonObject
            assertEquals(multisignedObj, jwsJson)
            val sigs = jwsJson["signatures"]!!.jsonArray
            assertEquals(2, sigs.size)
            val clientIds = sigs.map { sig ->
                val protectedB64 = sig.jsonObject["protected"]!!.jsonPrimitive.content
                val header = Json.parseToJsonElement(protectedB64.fromBase64Url().decodeToString()).jsonObject
                header["client_id"]!!.jsonPrimitive.content
            }
            assertEquals(listOf("x509_san_dns:verifier1.example", "x509_san_dns:verifier2.example"), clientIds)
        }
    }

    @Test
    fun uriSchemePresentmentPopulatesCompactRequestJwt() = runTest {
        val harness = createHarnessWithMdl()
        val recordedData = mutableListOf<PresentmentData>()
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = { requester, trustedIdentity, data, preselected, onDocsInFocus ->
                recordedData.add(data)
                promptModelSilentConsent(requester, trustedIdentity, data, preselected, onDocsInFocus)
            },
            domainsMdocSignature = listOf("mdoc"),
        )
        val requestUri = "https://verifier.example/oid4vp/request"
        val responseUri = "https://verifier.example/oid4vp/response"
        val verifierIdentity = createVerifierIdentity(harness, "verifier.example")
        val dcqlObj = Json.parseToJsonElement(sampleMdlDcqlJson()).jsonObject
        val signedWrapper = OpenID4VP.generateRequest(
            origin = "https://verifier.example",
            nonce = "uri-nonce-1",
            responseEncryptionKey = null,
            verifierIdentities = listOf(verifierIdentity),
            responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            responseUri = responseUri,
            dcqlQuery = dcqlObj,
        )
        val signedJwt = signedWrapper["request"]!!.jsonPrimitive.content
        val expectedClaims = JsonWebSignature.getInfo(signedJwt).claimsSet

        val factory = mockEngineFactory { request ->
            when (request.url.toString()) {
                requestUri -> respond(
                    content = signedJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                )
                responseUri -> respond(
                    content = """{"redirect_uri":"https://verifier.example/done"}""",
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                )
                else -> error("Unexpected URL: ${request.url}")
            }
        }

        val redirectUri = uriSchemePresentment(
            source = source,
            uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest",
            appId = null,
            origin = null,
            httpClientEngineFactory = factory,
        )
        assertEquals("https://verifier.example/done", redirectUri)

        val presentmentData = recordedData.single()
        val request = assertIs<PresentmentRequest.OpenID4VP>(presentmentData.request)
        assertEquals(signedJwt, request.requestJwt)
        assertEquals(expectedClaims, request.request)
    }
}
