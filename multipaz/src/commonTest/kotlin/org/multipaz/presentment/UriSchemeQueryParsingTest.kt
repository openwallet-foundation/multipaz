package org.multipaz.presentment

import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockEngineConfig
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.client.engine.mock.toByteArray
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.isActive
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Encoding
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.ASN1TaggedObject
import org.multipaz.asn1.OID
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.buildX509Cert
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.eventlogger.Event
import org.multipaz.eventlogger.EventLogger
import org.multipaz.eventlogger.EventPresentmentUriSchemeOpenID4VP
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.engagement.buildDeviceEngagement
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VP
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.request.OpenID4VPRequesterIdentity
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.Constants
import org.multipaz.util.toBase64Url
import org.multipaz.verification.VerifierIdentity
import org.multipaz.webtoken.buildJwt
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Regression tests for the query parsing and HTTP error handling in [uriSchemePresentment].
 *
 * Running a whole URI through `parseUrlEncodedParameters()` folds the scheme into the first key,
 * so `openid4vp://?request_uri=...` used to lose `request_uri` and only worked when some other
 * parameter happened to precede it.
 */
class UriSchemeQueryParsingTest {

    @Test
    fun requestUriAsOnlyParameter() {
        val parameters = parseQueryParameters(
            "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc"
        )
        assertEquals("https://verifier.example/oid4vp/request/abc", parameters["request_uri"])
    }

    @Test
    fun requestUriAfterClientId() {
        val parameters = parseQueryParameters(
            "openid4vp://?client_id=x509_san_dns%3Averifier.example" +
                    "&request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc"
        )
        assertEquals("x509_san_dns:verifier.example", parameters["client_id"])
        assertEquals("https://verifier.example/oid4vp/request/abc", parameters["request_uri"])
    }

    @Test
    fun schemeIsNotFoldedIntoTheFirstKey() {
        val parameters = parseQueryParameters("haip-vp://?request_uri=https%3A%2F%2Fexample")
        assertEquals(setOf("request_uri"), parameters.names())
    }

    @Test
    fun requestUriMethodIsRead() {
        val parameters = parseQueryParameters(
            "openid4vp://?request_uri=https%3A%2F%2Fexample&request_uri_method=post"
        )
        assertEquals("post", parameters["request_uri_method"])
    }

    @Test
    fun noQueryYieldsNoParameters() {
        assertNull(parseQueryParameters("openid4vp://")["request_uri"])
    }

    private fun mockEngineFactory(
        handler: suspend MockRequestHandleScope.(HttpRequestData) -> HttpResponseData
    ): HttpClientEngineFactory<MockEngineConfig> = object : HttpClientEngineFactory<MockEngineConfig> {
        override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = MockEngine(handler)
    }

    private class RecordingEventLogger : EventLogger {
        val recordedEvents = mutableListOf<Event>()

        override suspend fun addEvent(event: Event): Event {
            recordedEvents.add(event)
            return event
        }

        override fun addEventAsync(event: Event) {
            recordedEvents.add(event)
        }
    }

    private suspend fun createSignedRequestJwt(
        harness: DocumentStoreTestHarness,
        responseUri: String,
        clientId: String = "x509_san_dns:verifier.example",
    ): String {
        val readerPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = readerPrivateKey.publicKey,
            subject = X500Name.fromName("CN=Multipaz TEST Reader"),
            dnsName = "verifier.example",
            serial = ASN1Integer.fromRandom(128),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
        )
        val verifierIdentity = VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(
                certChain = X509CertChain(
                    listOf(readerCert) + harness.readerRootKey.certChain.certificates
                ),
                privateKey = readerPrivateKey
            ),
            clientId = clientId
        )
        val dcqlQuery = Json.decodeFromString<JsonObject>(
            """
            {
              "credentials": [
                {
                  "id": "mdl",
                  "format": "mso_mdoc",
                  "meta": {
                    "doctype_value": "${DrivingLicense.MDL_DOCTYPE}"
                  },
                  "claims": [
                    { "path": ["${DrivingLicense.MDL_NAMESPACE}", "given_name"] }
                  ]
                }
              ]
            }
            """.trimIndent()
        )
        val requestWrapper = OpenID4VP.generateRequest(
            origin = "https://verifier.example",
            nonce = "test-nonce-1234",
            responseEncryptionKey = null,
            verifierIdentities = listOf(verifierIdentity),
            responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            responseUri = responseUri,
            dcqlQuery = dcqlQuery,
            state = "test-state"
        )
        return requestWrapper["request"]!!.jsonPrimitive.content
    }

    @Test
    fun requestUriNonOkStatusDoesNotLeakBody() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        val secretErrorBody = "Internal server secret details 12345"
        val factory = mockEngineFactory {
            respond(
                content = secretErrorBody,
                status = HttpStatusCode.BadGateway,
                headers = headersOf(HttpHeaders.ContentType, "text/plain")
            )
        }
        val exception = assertFailsWith<IllegalStateException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                appId = null,
                origin = "https://verifier.example",
                httpClientEngineFactory = factory
            )
        }
        val message = exception.message ?: ""
        assertTrue(message.contains("502"), "Expected status code in message, got: $message")
        assertTrue(!message.contains(secretErrorBody), "Expected body not to be leaked in message: $message")
    }

    @Test
    fun responseUriErrorIncludesStatusAndBodyAndLogsEvent() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val eventLogger = RecordingEventLogger()
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            eventLogger = eventLogger,
            showConsentPromptFn = ::promptModelSilentConsent,
            domainsMdocSignature = listOf("mdoc"),
        )
        val requestUri = "https://verifier.example/oid4vp/request/abc"
        val responseUri = "https://verifier.example/oid4vp/response/abc"
        val requestJwt = createSignedRequestJwt(harness, responseUri)
        val verifierErrorBody = """{"error":"invalid_request","error_description":"Missing required claim"}"""

        val factory = mockEngineFactory { request ->
            when (request.url.toString()) {
                requestUri -> respond(
                    content = requestJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                )
                responseUri -> respond(
                    content = verifierErrorBody,
                    status = HttpStatusCode.BadRequest,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                else -> error("Unexpected URL: ${request.url}")
            }
        }

        val exception = assertFailsWith<IllegalStateException> {
            uriSchemePresentment(
                source = source,
                uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                appId = null,
                origin = "https://verifier.example",
                httpClientEngineFactory = factory
            )
        }
        val message = exception.message ?: ""
        assertTrue(message.contains("400"), "Expected status 400 in message, got: $message")
        assertTrue(message.contains(verifierErrorBody), "Expected verifier error body in message, got: $message")

        assertEquals(1, eventLogger.recordedEvents.size, "Expected presentment event to be logged even when response_uri returns 400")
        val loggedEvent = assertIs<EventPresentmentUriSchemeOpenID4VP>(eventLogger.recordedEvents.single())
        assertNull(loggedEvent.redirectUri)
        assertEquals("test-state", loggedEvent.state)
    }

    @Test
    fun clientIdNotMatchingCertificateIsRejected() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val requestUri = "https://verifier.example/oid4vp/request/abc"
        val responseUri = "https://verifier.example/oid4vp/response/abc"
        // Signed with a certificate for verifier.example, claiming to be another verifier.
        val requestJwt = createSignedRequestJwt(harness, responseUri, clientId = "x509_san_dns:impersonated.example")
        var responseSent = false
        val factory = mockEngineFactory { request ->
            when (request.url.toString()) {
                requestUri -> respond(
                    content = requestJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                )
                else -> {
                    responseSent = true
                    error("Unexpected URL: ${request.url}")
                }
            }
        }

        assertFailsWith<IllegalArgumentException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                appId = null,
                origin = "https://verifier.example",
                httpClientEngineFactory = factory
            )
        }
        assertTrue(!responseSent, "Expected no response to be sent")
    }

    @Test
    fun launchClientIdMismatchingRequestObjectClientIdIsRejected() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val requestUri = "https://verifier.example/oid4vp/request/abc"
        val responseUri = "https://verifier.example/oid4vp/response/abc"
        val requestJwt = createSignedRequestJwt(
            harness = harness,
            responseUri = responseUri,
            clientId = "x509_san_dns:verifier.example"
        )
        val factory = mockEngineFactory { request ->
            when (request.url.toString()) {
                requestUri -> respond(
                    content = requestJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                )
                else -> error("Unexpected URL: ${request.url}")
            }
        }
        assertFailsWith<IllegalArgumentException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = "openid4vp://?client_id=x509_hash%3AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
                        "&request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                appId = null,
                origin = "https://verifier.example",
                httpClientEngineFactory = factory
            )
        }
    }

    @Test
    fun x509HashClientIdMismatchingLeafCertificateIsRejected() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val requestUri = "https://verifier.example/oid4vp/request/abc"
        val responseUri = "https://verifier.example/oid4vp/response/abc"
        val wrongHashClientId = "x509_hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        val requestJwt = createSignedRequestJwt(
            harness = harness,
            responseUri = responseUri,
            clientId = wrongHashClientId
        )
        val factory = mockEngineFactory { request ->
            when (request.url.toString()) {
                requestUri -> respond(
                    content = requestJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                )
                else -> error("Unexpected URL: ${request.url}")
            }
        }
        assertFailsWith<IllegalArgumentException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = "openid4vp://?client_id=x509_hash%3AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
                        "&request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                appId = null,
                origin = "https://verifier.example",
                httpClientEngineFactory = factory
            )
        }
    }

    @Test
    fun dcApiResponseModeIsRejectedBeforeConsent() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val readerPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = readerPrivateKey.publicKey,
            subject = X500Name.fromName("CN=Multipaz TEST Reader"),
            dnsName = "verifier.example",
            serial = ASN1Integer.fromRandom(128),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
        )
        val readerKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(readerCert) + harness.readerRootKey.certChain.certificates),
            privateKey = readerPrivateKey,
        )
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val requestUri = "https://verifier.example/oid4vp/request/abc"
        val responseUri = "https://verifier.example/oid4vp/response/abc"

        for (mode in listOf("dc_api", "dc_api.jwt")) {
            var consentCalls = 0
            var responseSent = false
            val source = SimplePresentmentSource(
                documentStore = harness.documentStore,
                documentTypeRepository = harness.documentTypeRepository,
                showConsentPromptFn = { requester, trusted, presentmentData, preselected, onFocus ->
                    consentCalls++
                    promptModelSilentConsent(requester, trusted, presentmentData, preselected, onFocus)
                },
                domainsMdocSignature = listOf("mdoc"),
            )
            val requestJwt = buildJwt(key = readerKey, type = "oauth-authz-req+jwt") {
                put("response_type", "vp_token")
                put("response_mode", mode)
                put("response_uri", responseUri)
                put("client_id", "x509_san_dns:verifier.example")
                put("nonce", "test-nonce-dcapi")
                putJsonObject("dcql_query") {
                    putJsonArray("credentials") {
                        add(buildJsonObject {
                            put("id", "mdl")
                            put("format", "mso_mdoc")
                            putJsonObject("meta") {
                                put("doctype_value", DrivingLicense.MDL_DOCTYPE)
                            }
                            putJsonArray("claims") {
                                add(buildJsonObject {
                                    putJsonArray("path") {
                                        add(DrivingLicense.MDL_NAMESPACE)
                                        add("given_name")
                                    }
                                })
                            }
                        })
                    }
                }
                if (mode == "dc_api.jwt") {
                    val encJwk = encKey.publicKey.toJwk(
                        additionalClaims = buildJsonObject {
                            put("kid", "response-encryption-key")
                            put("alg", "ECDH-ES")
                            put("use", "enc")
                        }
                    )
                    putJsonObject("client_metadata") {
                        putJsonObject("jwks") {
                            putJsonArray("keys") {
                                add(encJwk)
                            }
                        }
                    }
                }
            }
            val factory = mockEngineFactory { request ->
                when (request.url.toString()) {
                    requestUri -> respond(
                        content = requestJwt,
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                    )
                    else -> {
                        responseSent = true
                        error("Unexpected URL: ${request.url}")
                    }
                }
            }

            assertFailsWith<IllegalArgumentException> {
                uriSchemePresentment(
                    source = source,
                    uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                    appId = null,
                    origin = "https://verifier.example",
                    httpClientEngineFactory = factory
                )
            }
            assertEquals(0, consentCalls, "Consent must not be prompted when URI scheme receives response_mode=$mode")
            assertTrue(!responseSent, "No HTTP POST may occur for rejected response_mode=$mode")
        }
    }

    @Test
    fun directPostWithoutExpectedOriginsAndNullOriginSucceeds() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        var consentCalls = 0
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = { requester, trusted, presentmentData, preselected, onFocus ->
                consentCalls++
                promptModelSilentConsent(requester, trusted, presentmentData, preselected, onFocus)
            },
            domainsMdocSignature = listOf("mdoc"),
        )
        val requestUri = "https://verifier.example/oid4vp/request/abc"
        val responseUri = "https://verifier.example/oid4vp/response/abc"
        val requestJwt = createSignedRequestJwt(harness, responseUri)
        val factory = mockEngineFactory { request ->
            when (request.url.toString()) {
                requestUri -> respond(
                    content = requestJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                )
                responseUri -> respond(
                    content = """{"redirect_uri":"https://verifier.example/done"}""",
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                )
                else -> error("Unexpected URL: ${request.url}")
            }
        }
        val redirectUri = uriSchemePresentment(
            source = source,
            uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
            appId = null,
            origin = null,
            httpClientEngineFactory = factory
        )
        assertEquals("https://verifier.example/done", redirectUri)
        assertEquals(1, consentCalls)
    }

    private suspend fun createUriReaderKey(
        harness: DocumentStoreTestHarness,
        dnsName: String = "verifier.example",
    ): AsymmetricKey.X509Certified {
        val readerPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = readerPrivateKey.publicKey,
            subject = X500Name.fromName("CN=Multipaz TEST Reader"),
            dnsName = dnsName,
            serial = ASN1Integer.fromRandom(128),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
        )
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(readerCert) + harness.readerRootKey.certChain.certificates),
            privateKey = readerPrivateKey,
        )
    }

    private suspend fun buildSignedUriRequestJwt(
        readerKey: AsymmetricKey.X509Certified,
        clientId: String,
        responseMode: String,
        responseUri: String,
        nonce: String = "test-nonce-uri",
        useSdJwtDcql: Boolean = false,
        encKey: AsymmetricKey? = null,
    ): String = buildJwt(key = readerKey, type = "oauth-authz-req+jwt") {
        put("response_type", "vp_token")
        put("response_mode", responseMode)
        put("response_uri", responseUri)
        put("client_id", clientId)
        put("nonce", nonce)
        put("state", "test-state")
        putJsonObject("dcql_query") {
            putJsonArray("credentials") {
                if (useSdJwtDcql) {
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
                } else {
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
        }
        if (responseMode == "direct_post.jwt") {
            val publicKey = (encKey ?: error("encKey required for direct_post.jwt")).publicKey
            val encJwk = publicKey.toJwk(
                additionalClaims = buildJsonObject {
                    put("kid", "response-encryption-key")
                    put("alg", "ECDH-ES")
                    put("use", "enc")
                }
            )
            putJsonObject("client_metadata") {
                putJsonObject("jwks") {
                    putJsonArray("keys") {
                        add(encJwk)
                    }
                }
            }
        }
    }

    @Test
    fun disallowedAndUnboundClientIdsAreRejectedBeforeConsent() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val readerKey = createUriReaderKey(harness)
        val encKey = AsymmetricKey.anonymous(
            privateKey = Crypto.createEcPrivateKey(EcCurve.P256),
            algorithm = Algorithm.ECDH_P256
        )
        val requestUri = "https://verifier.example/oid4vp/request/abc"
        val responseUri = "https://verifier.example/oid4vp/response/abc"
        val disallowedClientIds = listOf(
            "origin:https://verifier.example",
            "web-origin:https://verifier.example",
            "redirect_uri:$responseUri",
            "decentralized_identifier:did:web:verifier.example",
            "verifier_attestation:verifier.example",
            "openid_federation:https://verifier.example",
            "x509_san_uri:https://verifier.example",
            "verifier.example",
        )

        for (mode in listOf("direct_post", "direct_post.jwt")) {
            for (badClientId in disallowedClientIds) {
                var consentCalls = 0
                var responseSent = false
                val source = SimplePresentmentSource(
                    documentStore = harness.documentStore,
                    documentTypeRepository = harness.documentTypeRepository,
                    showConsentPromptFn = { requester, trusted, presentmentData, preselected, onFocus ->
                        consentCalls++
                        promptModelSilentConsent(requester, trusted, presentmentData, preselected, onFocus)
                    },
                    domainsMdocSignature = listOf("mdoc"),
                )
                val requestJwt = buildSignedUriRequestJwt(
                    readerKey = readerKey,
                    clientId = badClientId,
                    responseMode = mode,
                    responseUri = responseUri,
                    encKey = if (mode == "direct_post.jwt") encKey else null,
                )
                val factory = mockEngineFactory { request ->
                    when (request.url.toString()) {
                        requestUri -> respond(
                            content = requestJwt,
                            status = HttpStatusCode.OK,
                            headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                        )
                        else -> {
                            responseSent = true
                            error("Unexpected URL: ${request.url}")
                        }
                    }
                }
                assertFailsWith<IllegalArgumentException>("Expected rejection for $mode / $badClientId") {
                    uriSchemePresentment(
                        source = source,
                        uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                        appId = null,
                        origin = "https://verifier.example",
                        httpClientEngineFactory = factory
                    )
                }
                assertEquals(0, consentCalls, "Consent must not be shown for $mode / $badClientId")
                assertTrue(!responseSent, "No response may be sent for $mode / $badClientId")
            }
        }
    }

    @Test
    fun untrustedX509SanDnsRejectsUnsafeOrMismatchedResponseUriBeforeConsent() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val readerKey = createUriReaderKey(harness)
        val encKey = AsymmetricKey.anonymous(
            privateKey = Crypto.createEcPrivateKey(EcCurve.P256),
            algorithm = Algorithm.ECDH_P256
        )
        val requestUri = "https://verifier.example/oid4vp/request/abc"
        val badResponseUris = listOf(
            "https://evil.example/cb",
            "http://verifier.example/cb",
            "https:verifier.example",
            "https://user@verifier.example/cb",
            "https://@verifier.example/cb",
            "https://verifier.example\\@evil.example/cb",
            "https://[::1",
        )

        for (mode in listOf("direct_post", "direct_post.jwt")) {
            for (badResponseUri in badResponseUris) {
                var consentCalls = 0
                var responseSent = false
                val source = SimplePresentmentSource(
                    documentStore = harness.documentStore,
                    documentTypeRepository = harness.documentTypeRepository,
                    showConsentPromptFn = { requester, trusted, presentmentData, preselected, onFocus ->
                        consentCalls++
                        promptModelSilentConsent(requester, trusted, presentmentData, preselected, onFocus)
                    },
                    domainsMdocSignature = listOf("mdoc"),
                )
                val requestJwt = buildSignedUriRequestJwt(
                    readerKey = readerKey,
                    clientId = "x509_san_dns:verifier.example",
                    responseMode = mode,
                    responseUri = badResponseUri,
                    encKey = if (mode == "direct_post.jwt") encKey else null,
                )
                val factory = mockEngineFactory { request ->
                    when (request.url.toString()) {
                        requestUri -> respond(
                            content = requestJwt,
                            status = HttpStatusCode.OK,
                            headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                        )
                        else -> {
                            responseSent = true
                            error("Unexpected URL: ${request.url}")
                        }
                    }
                }
                assertFailsWith<IllegalArgumentException>("Expected rejection for $mode / $badResponseUri") {
                    uriSchemePresentment(
                        source = source,
                        uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                        appId = null,
                        origin = null,
                        httpClientEngineFactory = factory
                    )
                }
                assertEquals(0, consentCalls, "Consent must not be shown for $mode / $badResponseUri")
                assertTrue(!responseSent, "No response may be sent for $mode / $badResponseUri")
            }
        }
    }

    @Test
    fun untrustedX509SanDnsMatchingHttpsHostSucceedsAndBindsSdJwtAudience() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val readerKey = createUriReaderKey(harness)
        val requestUri = "https://verifier.example/oid4vp/request/abc"

        for (responseUri in listOf("https://verifier.example/cb", "https://VERIFIER.EXAMPLE/cb")) {
            var consentCalls = 0
            var responseSent = false
            val eventLogger = RecordingEventLogger()
            val source = SimplePresentmentSource(
                documentStore = harness.documentStore,
                documentTypeRepository = harness.documentTypeRepository,
                eventLogger = eventLogger,
                showConsentPromptFn = { requester, trusted, presentmentData, preselected, onFocus ->
                    consentCalls++
                    promptModelSilentConsent(requester, trusted, presentmentData, preselected, onFocus)
                },
                domainsMdocSignature = listOf("mdoc"),
                domainsKeyBoundSdJwt = listOf("sdjwt"),
            )
            val requestJwt = buildSignedUriRequestJwt(
                readerKey = readerKey,
                clientId = "x509_san_dns:verifier.example",
                responseMode = "direct_post",
                responseUri = responseUri,
                useSdJwtDcql = true,
            )
            val factory = mockEngineFactory { request ->
                when {
                    request.url.toString() == requestUri -> respond(
                        content = requestJwt,
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                    )
                    request.url.toString().equals(responseUri, ignoreCase = true) -> {
                        responseSent = true
                        respond(
                            content = """{"redirect_uri":"https://verifier.example/done"}""",
                            status = HttpStatusCode.OK,
                            headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                        )
                    }
                    else -> error("Unexpected URL: ${request.url}")
                }
            }

            val redirectUri = uriSchemePresentment(
                source = source,
                uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                appId = null,
                origin = null,
                httpClientEngineFactory = factory
            )
            assertEquals("https://verifier.example/done", redirectUri)
            assertEquals(1, consentCalls)
            assertTrue(responseSent)

            val loggedEvent = assertIs<EventPresentmentUriSchemeOpenID4VP>(eventLogger.recordedEvents.single())
            val pidToken = Json.parseToJsonElement(loggedEvent.vpToken!!).jsonObject["vp_token"]!!
                .jsonObject["pid"]!!.jsonArray.single().jsonPrimitive.content
            val sdJwtKb = SdJwtKb.fromCompactSerialization(pidToken)
            sdJwtKb.verify(
                issuerKey = harness.dsKey.publicKey,
                checkNonce = { it == "test-nonce-uri" },
                checkAudience = { it == "x509_san_dns:verifier.example" },
                checkCreationTime = { true },
            )
        }
    }

    private suspend fun createMultiSanUriReaderKey(
        harness: DocumentStoreTestHarness,
        dnsNames: List<String>,
    ): AsymmetricKey.X509Certified {
        val readerPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val sanSequence = ASN1Sequence(
            dnsNames.map { dns ->
                ASN1TaggedObject(
                    ASN1TagClass.CONTEXT_SPECIFIC,
                    ASN1Encoding.PRIMITIVE,
                    2,
                    dns.encodeToByteString(),
                )
            }
        )
        val readerCert = buildX509Cert(
            publicKey = readerPrivateKey.publicKey,
            signingKey = harness.readerRootKey,
            serialNumber = ASN1Integer.fromRandom(128),
            subject = X500Name.fromName("CN=Multipaz Multi-SAN Reader"),
            issuer = harness.readerRootKey.certChain.certificates.first().subject,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(harness.readerRootKey.certChain.certificates.first())
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            addExtension(
                oid = OID.X509_EXTENSION_SUBJECT_ALT_NAME.oid,
                critical = false,
                value = ASN1.encode(sanSequence),
            )
        }
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(readerCert) + harness.readerRootKey.certChain.certificates),
            privateKey = readerPrivateKey,
        )
    }

    @Test
    fun trustedX509SanDnsEnforcesLeafSanMatch() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val singleSanKey = createUriReaderKey(harness)
        val multiSanKey = createMultiSanUriReaderKey(
            harness = harness,
            dnsNames = listOf("verifier.example", "cb.verifier.example"),
        )
        val requestUri = "https://verifier.example/oid4vp/request/abc"

        // 1. Even with a trusted chain, x509_san_dns: rejects a response_uri host not in leaf SANs
        var consentCalls = 0
        var responseSent = false
        val trustedSource = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            resolveTrustFn = { requester ->
                val identity = requester.requesterIdentities.single() as OpenID4VPRequesterIdentity
                TrustedRequesterIdentity(
                    identity = identity,
                    trustMetadata = TrustMetadata(displayName = "Trusted Verifier"),
                )
            },
            showConsentPromptFn = { requester, trusted, presentmentData, preselected, onFocus ->
                consentCalls++
                promptModelSilentConsent(requester, trusted, presentmentData, preselected, onFocus)
            },
            domainsMdocSignature = listOf("mdoc"),
        )
        val mismatchedJwt = buildSignedUriRequestJwt(
            readerKey = singleSanKey,
            clientId = "x509_san_dns:verifier.example",
            responseMode = "direct_post",
            responseUri = "https://collector.example/cb",
        )
        val mismatchFactory = mockEngineFactory { request ->
            when (request.url.toString()) {
                requestUri -> respond(
                    content = mismatchedJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                )
                else -> {
                    responseSent = true
                    error("Unexpected URL: ${request.url}")
                }
            }
        }
        assertFailsWith<IllegalArgumentException> {
            uriSchemePresentment(
                source = trustedSource,
                uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                appId = null,
                origin = null,
                httpClientEngineFactory = mismatchFactory
            )
        }
        assertEquals(0, consentCalls)
        assertTrue(!responseSent)

        // 2. Trusted chain succeeds when response_uri host matches another leaf dNSName SAN
        var multiSanResponseSent = false
        val callbackUri = "https://cb.verifier.example/cb"
        val multiSanJwt = buildSignedUriRequestJwt(
            readerKey = multiSanKey,
            clientId = "x509_san_dns:verifier.example",
            responseMode = "direct_post",
            responseUri = callbackUri,
        )
        val multiSanFactory = mockEngineFactory { request ->
            when (request.url.toString()) {
                requestUri -> respond(
                    content = multiSanJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                )
                callbackUri -> {
                    multiSanResponseSent = true
                    respond(
                        content = """{"redirect_uri":"https://verifier.example/done"}""",
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                else -> error("Unexpected URL: ${request.url}")
            }
        }
        val redirectUri = uriSchemePresentment(
            source = trustedSource,
            uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
            appId = null,
            origin = null,
            httpClientEngineFactory = multiSanFactory
        )
        assertEquals("https://verifier.example/done", redirectUri)
        assertEquals(1, consentCalls)
        assertTrue(multiSanResponseSent)
    }

    @Test
    fun rejectsUnsafeRequestRedirectAndNonHttpsX509HashResponseUri() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val readerKey = createUriReaderKey(harness)
        val leafHash = Crypto.digest(
            Algorithm.SHA256,
            readerKey.certChain.certificates.first().encoded.toByteArray()
        ).toBase64Url()
        val hashClientId = "x509_hash:$leafHash"
        val requestUri = "https://verifier.example/oid4vp/request/abc"

        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            resolveTrustFn = { requester ->
                val identity = requester.requesterIdentities.single() as OpenID4VPRequesterIdentity
                TrustedRequesterIdentity(
                    identity = identity,
                    trustMetadata = TrustMetadata(displayName = "Trusted Verifier"),
                )
            },
            showConsentPromptFn = ::promptModelSilentConsent,
            domainsMdocSignature = listOf("mdoc"),
        )

        // 1. Cleartext http:// request_uri is rejected before HTTP fetch
        var networkCalled = false
        val unusedFactory = mockEngineFactory {
            networkCalled = true
            error("Unexpected fetch")
        }
        assertFailsWith<IllegalArgumentException> {
            uriSchemePresentment(
                source = source,
                uri = "openid4vp://?request_uri=http%3A%2F%2Fverifier.example%2Freq",
                appId = null,
                origin = null,
                httpClientEngineFactory = unusedFactory,
            )
        }
        assertTrue(!networkCalled)

        // 2. HTTP 302 redirect on request_uri is not followed
        var redirectTargetHit = false
        val redirectFactory = mockEngineFactory { request ->
            when (request.url.toString()) {
                requestUri -> respond(
                    content = "",
                    status = HttpStatusCode.Found,
                    headers = headersOf(HttpHeaders.Location, "https://evil.example/req"),
                )
                else -> {
                    redirectTargetHit = true
                    error("Should not follow redirect to ${request.url}")
                }
            }
        }
        assertFailsWith<IllegalStateException> {
            uriSchemePresentment(
                source = source,
                uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                appId = null,
                origin = null,
                httpClientEngineFactory = redirectFactory,
            )
        }
        assertTrue(!redirectTargetHit)

        // 3. Trusted x509_hash: with http:// response_uri is rejected before consent
        val cleartextHashJwt = buildSignedUriRequestJwt(
            readerKey = readerKey,
            clientId = hashClientId,
            responseMode = "direct_post",
            responseUri = "http://collector.example/cb",
        )
        val cleartextHashFactory = mockEngineFactory { request ->
            when (request.url.toString()) {
                requestUri -> respond(
                    content = cleartextHashJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                )
                else -> error("Unexpected URL: ${request.url}")
            }
        }
        assertFailsWith<IllegalArgumentException> {
            uriSchemePresentment(
                source = source,
                uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                appId = null,
                origin = null,
                httpClientEngineFactory = cleartextHashFactory,
            )
        }

        // 4. Non-https redirect_uri or JsonNull redirect_uri in direct_post response is rejected
        val validJwt = buildSignedUriRequestJwt(
            readerKey = readerKey,
            clientId = hashClientId,
            responseMode = "direct_post",
            responseUri = "https://collector.example/cb",
        )
        for (badBody in listOf(
            """{"redirect_uri":"javascript:alert(1)"}""",
            """{"redirect_uri":"http://verifier.example/done"}""",
            """{"redirect_uri":null}""",
        )) {
            val badRedirectFactory = mockEngineFactory { request ->
                when (request.url.toString()) {
                    requestUri -> respond(
                        content = validJwt,
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                    )
                    "https://collector.example/cb" -> respond(
                        content = badBody,
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                    )
                    else -> error("Unexpected URL: ${request.url}")
                }
            }
            assertFailsWith<IllegalArgumentException>("Expected rejection for $badBody") {
                uriSchemePresentment(
                    source = source,
                    uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                    appId = null,
                    origin = null,
                    httpClientEngineFactory = badRedirectFactory,
                )
            }
        }
    }

    @Test
    fun x509HashSucceedsWithDifferentResponseUriHostAndBindsSdJwtAudience() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val readerKey = createUriReaderKey(harness)
        val leafHash = Crypto.digest(
            Algorithm.SHA256,
            readerKey.certChain.certificates.first().encoded.toByteArray()
        ).toBase64Url()
        val clientId = "x509_hash:$leafHash"
        val requestUri = "https://verifier.example/oid4vp/request/abc"
        val collectorResponseUri = "https://collector.example/cb"
        var consentCalls = 0
        var responseSent = false
        val eventLogger = RecordingEventLogger()

        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            eventLogger = eventLogger,
            showConsentPromptFn = { requester, trusted, presentmentData, preselected, onFocus ->
                consentCalls++
                promptModelSilentConsent(requester, trusted, presentmentData, preselected, onFocus)
            },
            domainsMdocSignature = listOf("mdoc"),
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )
        val requestJwt = buildSignedUriRequestJwt(
            readerKey = readerKey,
            clientId = clientId,
            responseMode = "direct_post",
            responseUri = collectorResponseUri,
            useSdJwtDcql = true,
        )
        val factory = mockEngineFactory { request ->
            when (request.url.toString()) {
                requestUri -> respond(
                    content = requestJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt")
                )
                collectorResponseUri -> {
                    responseSent = true
                    respond(
                        content = """{"redirect_uri":"https://verifier.example/done"}""",
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                    )
                }
                else -> error("Unexpected URL: ${request.url}")
            }
        }

        val redirectUri = uriSchemePresentment(
            source = source,
            uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
            appId = null,
            origin = null,
            httpClientEngineFactory = factory
        )
        assertEquals("https://verifier.example/done", redirectUri)
        assertEquals(1, consentCalls)
        assertTrue(responseSent)

        val loggedEvent = assertIs<EventPresentmentUriSchemeOpenID4VP>(eventLogger.recordedEvents.single())
        val pidToken = Json.parseToJsonElement(loggedEvent.vpToken!!).jsonObject["vp_token"]!!
            .jsonObject["pid"]!!.jsonArray.single().jsonPrimitive.content
        val sdJwtKb = SdJwtKb.fromCompactSerialization(pidToken)
        sdJwtKb.verify(
            issuerKey = harness.dsKey.publicKey,
            checkNonce = { it == "test-nonce-uri" },
            checkAudience = { it == clientId },
            checkCreationTime = { true },
        )
    }

    @Test
    fun readerQrUriSchemeIsRejectedByUriSchemePresentment() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        var httpRequests = 0
        val factory = mockEngineFactory {
            httpRequests++
            error("uriSchemePresentment must not issue HTTP requests for Reader QR URIs")
        }
        for (badUri in listOf("${ReaderEngagement.QR_URI_PREFIX}AAAA", "MDOCREADER:AAAA")) {
            val error = assertFailsWith<IllegalArgumentException> {
                uriSchemePresentment(
                    source = harness.presentmentSource,
                    uri = badUri,
                    appId = null,
                    origin = null,
                    httpClientEngineFactory = factory,
                )
            }
            assertTrue(error.message.orEmpty().contains("Iso18013ReaderQrPresentment"))
        }
        assertEquals(0, httpRequests)
    }

    @Test
    fun httpClientIsClosedAfterOpenId4VpAndMdocPresentmentSuccessAndFailure() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.provisionStandardDocuments()
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = ::promptModelSilentConsent,
            domainsMdocSignature = listOf("mdoc"),
        )

        fun trackingEngineFactory(
            engines: MutableList<HttpClientEngine>,
            handler: suspend MockRequestHandleScope.(HttpRequestData) -> HttpResponseData,
        ): HttpClientEngineFactory<MockEngineConfig> = object : HttpClientEngineFactory<MockEngineConfig> {
            override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine =
                MockEngine(handler).also { engines.add(it) }
        }

        // 1. OpenID4VP success closes HttpClient
        val requestUri = "https://verifier.example/oid4vp/request/abc"
        val responseUri = "https://verifier.example/oid4vp/response/abc"
        val requestJwt = createSignedRequestJwt(harness, responseUri)
        val oid4vpSuccessEngines = mutableListOf<HttpClientEngine>()
        var oid4vpSuccessTelemetry: PresentmentTelemetry? = null
        val redirectUri = uriSchemePresentment(
            source = source,
            uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
            appId = null,
            origin = null,
            httpClientEngineFactory = trackingEngineFactory(oid4vpSuccessEngines) { request ->
                when (request.url.toString()) {
                    requestUri -> respond(
                        content = requestJwt,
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
            },
            onTelemetry = { oid4vpSuccessTelemetry = it },
        )
        assertEquals("https://verifier.example/done", redirectUri)
        assertNotNull(oid4vpSuccessTelemetry)
        assertEquals(1, oid4vpSuccessEngines.size)
        assertFalse(oid4vpSuccessEngines.single().isActive, "OpenID4VP HttpClient must be closed on success")

        // 2. OpenID4VP failure closes HttpClient
        val oid4vpFailureEngines = mutableListOf<HttpClientEngine>()
        var oid4vpFailureTelemetry: PresentmentTelemetry? = null
        assertFailsWith<IllegalStateException> {
            uriSchemePresentment(
                source = source,
                uri = "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc",
                appId = null,
                origin = null,
                httpClientEngineFactory = trackingEngineFactory(oid4vpFailureEngines) {
                    respond(
                        content = "bad gateway",
                        status = HttpStatusCode.BadGateway,
                        headers = headersOf(HttpHeaders.ContentType, "text/plain"),
                    )
                },
                onTelemetry = { oid4vpFailureTelemetry = it },
            )
        }
        assertNotNull(oid4vpFailureTelemetry)
        assertEquals(1, oid4vpFailureEngines.size)
        assertFalse(oid4vpFailureEngines.single().isActive, "OpenID4VP HttpClient must be closed on failure")

        // Build valid mdoc:// URI for Annex A tests
        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerUrl = "https://reader.example/session"
        val readerEngagement = buildDeviceEngagement(eDeviceKey = eReaderKey.publicKey) {
            addConnectionMethod(MdocConnectionMethod.Http(uri = readerUrl))
        }
        val readerEngagementEncoded = Cbor.encode(readerEngagement.toDataItem())
        val mdocUri = "mdoc://${readerEngagementEncoded.toByteArray().toBase64Url()}"

        // 3. mdoc:// failure closes HttpClient
        val mdocFailureEngines = mutableListOf<HttpClientEngine>()
        var mdocFailureTelemetry: PresentmentTelemetry? = null
        assertFailsWith<IllegalStateException> {
            uriSchemePresentment(
                source = source,
                uri = mdocUri,
                appId = null,
                origin = null,
                httpClientEngineFactory = trackingEngineFactory(mdocFailureEngines) {
                    respond(
                        content = ByteArray(0),
                        status = HttpStatusCode.InternalServerError,
                    )
                },
                onTelemetry = { mdocFailureTelemetry = it },
            )
        }
        assertNotNull(mdocFailureTelemetry)
        assertEquals(1, mdocFailureEngines.size)
        assertFalse(mdocFailureEngines.single().isActive, "mdoc:// HttpClient must be closed on failure")

        // 4. mdoc:// success (session termination) closes HttpClient
        val mdocSuccessEngines = mutableListOf<HttpClientEngine>()
        var mdocSuccessTelemetry: PresentmentTelemetry? = null
        val mdocResult = uriSchemePresentment(
            source = source,
            uri = mdocUri,
            appId = null,
            origin = null,
            httpClientEngineFactory = trackingEngineFactory(mdocSuccessEngines) { request ->
                assertEquals(readerUrl, request.url.toString())
                val requestMap = Cbor.decode(ByteString(request.body.toByteArray()))
                val deviceEngagementBytesDataItem = requestMap["deviceEngagementBytes"]
                val deviceEngagement = DeviceEngagement.fromDataItem(
                    deviceEngagementBytesDataItem.asTaggedEncodedCbor
                )
                val engagementToApp = Bstr(
                    ByteString(
                        Crypto.digest(
                            Algorithm.SHA256,
                            Cbor.encode(
                                Tagged(
                                    tagNumber = Tagged.ENCODED_CBOR,
                                    taggedItem = Bstr(readerEngagementEncoded),
                                )
                            ).toByteArray()
                        )
                    )
                )
                val sessionTranscript = buildCborArray {
                    add(deviceEngagementBytesDataItem)
                    add(Cbor.decode(readerEngagement.eDeviceKeyBytes))
                    add(engagementToApp)
                }
                val readerSessionEncryption = SessionEncryption(
                    role = MdocRole.MDOC_READER,
                    eSelfKey = eReaderKey,
                    remotePublicKey = deviceEngagement.eDeviceKey,
                    encodedSessionTranscript = Cbor.encode(sessionTranscript).toByteArray(),
                ).apply {
                    setSendSessionEstablishment(false)
                }
                val terminationMsg = readerSessionEncryption.use {
                    it.encryptMessage(
                        messagePlaintext = null,
                        statusCode = Constants.SESSION_DATA_STATUS_SESSION_TERMINATION,
                    )
                }
                respond(
                    content = terminationMsg,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Cbor.toString()),
                )
            },
            onTelemetry = { mdocSuccessTelemetry = it },
        )
        assertNull(mdocResult)
        assertNotNull(mdocSuccessTelemetry)
        assertEquals(PresentmentOutcome.SUCCESS, mdocSuccessTelemetry.outcome)
        assertEquals(1, mdocSuccessEngines.size)
        assertFalse(mdocSuccessEngines.single().isActive, "mdoc:// HttpClient must be closed on success")

        // 5. mdoc:// early failure before SessionEncryption creation still cleans up and emits telemetry
        var mdocEarlyFailureTelemetry: PresentmentTelemetry? = null
        val failingFactory = object : HttpClientEngineFactory<MockEngineConfig> {
            override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine {
                throw IllegalStateException("Simulated HttpClient engine creation failure")
            }
        }
        assertFailsWith<IllegalStateException> {
            uriSchemePresentment(
                source = source,
                uri = mdocUri,
                appId = null,
                origin = null,
                httpClientEngineFactory = failingFactory,
                onTelemetry = { mdocEarlyFailureTelemetry = it },
            )
        }
        assertNotNull(mdocEarlyFailureTelemetry)
    }
}
