package org.multipaz.presentment

import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.MockEngineConfig
import io.ktor.client.engine.mock.MockRequestHandleScope
import io.ktor.client.engine.mock.respond
import io.ktor.client.engine.mock.toByteArray
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.http.parseUrlEncodedParameters
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.facematch.CameraFrame
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.facematch.FaceMatcher
import org.multipaz.facematch.FaceMatcherSession
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.OpenID4VPClientMetadata
import org.multipaz.openid.OpenID4VPErrorCode
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.prompt.FaceMatcherPromptDialogModel
import org.multipaz.prompt.PromptDialogModel
import org.multipaz.prompt.PromptModel
import org.multipaz.prompt.PromptUiNotAvailableException
import org.multipaz.prompt.TransactionDataRenderer
import org.multipaz.prompt.TransactionDataRendererNotAvailableException
import org.multipaz.prompt.TransactionDataRendererRepository
import org.multipaz.prompt.approvingSilentConsent
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.securearea.PassphraseConstraints
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.util.toBase64Url
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.verification.VerifierIdentity
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Privacy and anti-probing regression tests for GHSA-hgvc-cpjx-qgc7 on [uriSchemePresentment].
 *
 * Ensures that pre-interaction failures (DCQL claim `values` mismatches, missing credential types,
 * `trusted_authorities` mismatches, unavailable transaction-data renderers, and prompt-UI errors)
 * never emit OpenID4VP error responses without End-User interaction first, and produce identical
 * `access_denied` wire payloads across all post-matching outcomes.
 */
class UriSchemeErrorResponsePrivacyTest {

    companion object {
        private const val DNS_NAME = "verifier.example"
        private const val CLIENT_ID = "x509_san_dns:$DNS_NAME"
        private const val ORIGIN = "https://$DNS_NAME"
        private const val REQUEST_URI = "https://$DNS_NAME/oid4vp/request/abc"
        private const val RESPONSE_URI = "https://$DNS_NAME/cb"
        private const val LAUNCH_URI =
            "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc"
        private const val HELD_VCT = "https://example.com/repro_pid"
        private const val HELD_FAMILY_NAME = "Mustermann"
        private const val TEST_STATE = "test-state"
    }

    private class TestPromptModel private constructor(builder: Builder) : PromptModel(builder) {
        override val promptModelScope = CoroutineScope(Dispatchers.Default + SupervisorJob() + this)

        class Builder : PromptModel.Builder(toHumanReadable = { _, _ -> throw IllegalStateException() }) {
            override fun build(): PromptModel = TestPromptModel(this)
        }
    }

    private fun mockEngineFactory(
        handler: suspend MockRequestHandleScope.(HttpRequestData) -> HttpResponseData
    ): HttpClientEngineFactory<MockEngineConfig> = object : HttpClientEngineFactory<MockEngineConfig> {
        override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = MockEngine(handler)
    }

    private suspend fun setupHarnessWithSinglePid(
        createKeySettings: SoftwareCreateKeySettings? = null,
    ): DocumentStoreTestHarness {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harness.provisionSdJwtVc(
            displayName = "Repro PID",
            vct = HELD_VCT,
            data = listOf("family_name" to JsonPrimitive(HELD_FAMILY_NAME)),
            createKeySettings = createKeySettings,
        )
        return harness
    }

    private suspend fun createSignedSdJwtRequestJwt(
        harness: DocumentStoreTestHarness,
        requestedVct: String = HELD_VCT,
        requestedFamilyNameValue: String? = HELD_FAMILY_NAME,
        trustedAuthorityAki: String? = null,
        clientMetadata: OpenID4VPClientMetadata? = null,
        transactionData: List<String> = emptyList(),
    ): String {
        val readerPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = readerPrivateKey.publicKey,
            subject = X500Name.fromName("CN=Privacy Test Reader"),
            dnsName = DNS_NAME,
            serial = ASN1Integer.fromRandom(128),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
        )
        val verifierIdentity = VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(
                certChain = X509CertChain(
                    listOf(readerCert) + harness.readerRootKey.certChain.certificates
                ),
                privateKey = readerPrivateKey,
            ),
            clientId = CLIENT_ID,
        )
        val dcqlQuery = buildJsonObject {
            putJsonArray("credentials") {
                addJsonObject {
                    put("id", "pid")
                    put("format", "dc+sd-jwt")
                    putJsonObject("meta") {
                        putJsonArray("vct_values") { add(requestedVct) }
                    }
                    if (trustedAuthorityAki != null) {
                        putJsonArray("trusted_authorities") {
                            addJsonObject {
                                put("type", "aki")
                                putJsonArray("values") { add(trustedAuthorityAki) }
                            }
                        }
                    }
                    putJsonArray("claims") {
                        addJsonObject {
                            putJsonArray("path") { add("family_name") }
                            if (requestedFamilyNameValue != null) {
                                putJsonArray("values") { add(requestedFamilyNameValue) }
                            }
                        }
                    }
                }
            }
        }
        val requestWrapper = OpenID4VP.generateRequest(
            origin = ORIGIN,
            nonce = "test-nonce-privacy",
            responseEncryptionKey = null,
            verifierIdentities = listOf(verifierIdentity),
            responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
            responseUri = RESPONSE_URI,
            dcqlQuery = dcqlQuery,
            state = TEST_STATE,
            clientMetadata = clientMetadata,
            jsonTransactionData = transactionData,
        )
        return requestWrapper["request"]!!.jsonPrimitive.content
    }

    private fun recordingEngine(
        requestJwt: String,
        events: MutableList<String>,
        postedBodies: MutableList<String>,
        postResponseBody: String = """{"redirect_uri":"https://$DNS_NAME/err-redirect"}""",
    ): HttpClientEngineFactory<MockEngineConfig> = mockEngineFactory { request ->
        when (request.url.toString()) {
            REQUEST_URI -> {
                events.add("GET_REQUEST")
                respond(
                    content = requestJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                )
            }
            RESPONSE_URI -> {
                val body = request.body.toByteArray().decodeToString()
                postedBodies.add(body)
                events.add("POST_RESPONSE")
                respond(
                    content = postResponseBody,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                )
            }
            else -> error("Unexpected URL: ${request.url}")
        }
    }

    @Test
    fun defaultSendErrorResponseIsFalseAcrossAllPreConsentArms() = runTest {
        val harness = setupHarnessWithSinglePid()
        var promptCalls = 0
        val decliningSource = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = { _, _, _, _, _ ->
                promptCalls++
                null
            },
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )

        // Arm 1: values mismatch -> throws PresentmentCannotSatisfyRequestException, 0 POSTs, 0 prompts
        val mismatchJwt = createSignedSdJwtRequestJwt(harness, requestedFamilyNameValue = "Nobody")
        val mismatchPosts = mutableListOf<String>()
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            uriSchemePresentment(
                source = decliningSource,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = recordingEngine(mismatchJwt, mutableListOf(), mismatchPosts),
            )
        }
        assertEquals(0, promptCalls)
        assertEquals(0, mismatchPosts.size, "Default sendErrorResponse must suppress mismatch POSTs")

        // Arm 2: values match + consent declined -> throws PresentmentCanceledException, 0 POSTs
        val matchJwt = createSignedSdJwtRequestJwt(harness, requestedFamilyNameValue = HELD_FAMILY_NAME)
        val cancelPosts = mutableListOf<String>()
        assertFailsWith<PresentmentCanceledException> {
            uriSchemePresentment(
                source = decliningSource,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = recordingEngine(matchJwt, mutableListOf(), cancelPosts),
            )
        }
        assertEquals(1, promptCalls)
        assertEquals(0, cancelPosts.size, "Default sendErrorResponse must suppress cancel POSTs")

        // Arm 3: missing vct -> throws PresentmentCannotSatisfyRequestException, 0 POSTs
        val missingVctJwt = createSignedSdJwtRequestJwt(harness, requestedVct = "https://example.com/other_vct")
        val missingVctPosts = mutableListOf<String>()
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            uriSchemePresentment(
                source = decliningSource,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = recordingEngine(missingVctJwt, mutableListOf(), missingVctPosts),
            )
        }
        assertEquals(0, missingVctPosts.size, "Default sendErrorResponse must suppress missing-vct POSTs")

        // Arm 4: malformed transaction_data -> throws IllegalStateException, 0 POSTs
        val badTxSignedJwt = createSignedSdJwtRequestJwt(
            harness = harness,
            transactionData = listOf(
                buildJsonObject {
                    put("type", PingTransaction.identifier)
                    putJsonArray("credential_ids") { add("nonexistent_cred_id") }
                }.toString().encodeToByteString().toBase64Url()
            ),
        )
        val badTxPosts = mutableListOf<String>()
        assertFailsWith<IllegalStateException> {
            uriSchemePresentment(
                source = decliningSource,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = recordingEngine(badTxSignedJwt, mutableListOf(), badTxPosts),
            )
        }
        assertEquals(0, badTxPosts.size, "Default sendErrorResponse must suppress malformed transaction POSTs")
    }

    @Test
    fun sendErrorResponseTrueWithoutBeforeCallbackFailsBeforeAnyNetworkIo() = runTest {
        val harness = setupHarnessWithSinglePid()
        var httpCalls = 0
        val failOnNetworkFactory = mockEngineFactory {
            httpCalls++
            error("Must not perform HTTP I/O when contract is violated")
        }

        assertFailsWith<IllegalArgumentException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = failOnNetworkFactory,
                sendErrorResponse = true,
                onBeforeSendErrorResponse = null,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = "mdoc://AAAA",
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = failOnNetworkFactory,
                sendErrorResponse = true,
                onBeforeSendErrorResponse = null,
            )
        }
        assertEquals(0, httpCalls)
    }

    @Test
    fun mismatchMissingVctAndTrustedAuthoritiesMatchConsentCancelWirePayloadAndOrdering() = runTest {
        val harness = setupHarnessWithSinglePid()

        // Values match + user declines consent
        val matchEvents = mutableListOf<String>()
        val matchPosts = mutableListOf<String>()
        var matchCallbackCalls = 0
        var matchRedirect: String? = null
        val decliningSource = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = { _, _, _, _, _ ->
                matchEvents.add("PROMPT")
                null
            },
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )
        assertFailsWith<PresentmentCanceledException> {
            uriSchemePresentment(
                source = decliningSource,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = recordingEngine(
                    requestJwt = createSignedSdJwtRequestJwt(harness, requestedFamilyNameValue = HELD_FAMILY_NAME),
                    events = matchEvents,
                    postedBodies = matchPosts,
                ),
                sendErrorResponse = true,
                onBeforeSendErrorResponse = { matchCallbackCalls++ },
                onErrorRedirectUri = { matchRedirect = it },
            )
        }
        assertEquals(0, matchCallbackCalls)
        assertEquals(listOf("GET_REQUEST", "PROMPT", "POST_RESPONSE"), matchEvents)
        assertEquals(1, matchPosts.size)
        assertEquals("https://$DNS_NAME/err-redirect", matchRedirect)

        val mismatchJwt = createSignedSdJwtRequestJwt(harness, requestedFamilyNameValue = "Nobody")
        val missingVctJwt = createSignedSdJwtRequestJwt(harness, requestedVct = "https://example.com/missing_vct")
        val akiMismatchJwt = createSignedSdJwtRequestJwt(
            harness,
            requestedFamilyNameValue = null,
            trustedAuthorityAki = ByteString(1, 2, 3, 4).toBase64Url(),
        )

        for (reqJwt in listOf(mismatchJwt, missingVctJwt, akiMismatchJwt)) {
            val events = mutableListOf<String>()
            val posts = mutableListOf<String>()
            var callbackError: Exception? = null
            var errorRedirect: String? = null
            assertFailsWith<PresentmentCannotSatisfyRequestException> {
                uriSchemePresentment(
                    source = decliningSource,
                    uri = LAUNCH_URI,
                    appId = null,
                    origin = ORIGIN,
                    httpClientEngineFactory = recordingEngine(reqJwt, events, posts),
                    sendErrorResponse = true,
                    onBeforeSendErrorResponse = { err ->
                        callbackError = err
                        assertNull(errorRedirect, "onErrorRedirectUri must not run before user interaction")
                        assertEquals(0, posts.size, "No POST before user interaction")
                        events.add("BEFORE_ERROR_CALLBACK")
                    },
                    onErrorRedirectUri = { errorRedirect = it },
                )
            }
            assertTrue(callbackError is PresentmentCannotSatisfyRequestException)
            assertEquals(listOf("GET_REQUEST", "BEFORE_ERROR_CALLBACK", "POST_RESPONSE"), events)
            assertEquals(matchPosts.single(), posts.single(), "Wire POST must be indistinguishable from consent cancel")
            val params = posts.single().parseUrlEncodedParameters()
            assertEquals(OpenID4VPErrorCode.ACCESS_DENIED, params["error"])
            assertEquals(TEST_STATE, params["state"])
            assertEquals("https://$DNS_NAME/err-redirect", errorRedirect)
        }
    }

    @Test
    fun postDcqlPreUiConsentFailuresGateAndNormalizeToAccessDenied() = runTest {
        val harness = setupHarnessWithSinglePid()
        val txData = listOf(
            PingTransaction.sampleData.getSerializedJson(credentialIds = listOf("pid"))
        )
        val reqWithTxJwt = createSignedSdJwtRequestJwt(
            harness = harness,
            requestedFamilyNameValue = HELD_FAMILY_NAME,
            transactionData = txData,
        )

        // 1. Missing transaction-data renderer (after dcqlQuery.execute matched) -> gates + sends access_denied
        val noRendererSource = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            transactionDataRendererRepository = TransactionDataRendererRepository(),
            showConsentPromptFn = approvingSilentConsent,
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )
        val txEvents = mutableListOf<String>()
        val txPosts = mutableListOf<String>()
        var txCallbackErr: Exception? = null
        assertFailsWith<TransactionDataRendererNotAvailableException> {
            uriSchemePresentment(
                source = noRendererSource,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = recordingEngine(reqWithTxJwt, txEvents, txPosts),
                sendErrorResponse = true,
                onBeforeSendErrorResponse = { err ->
                    txCallbackErr = err
                    assertEquals(0, txPosts.size)
                    txEvents.add("BEFORE_ERROR_CALLBACK")
                },
            )
        }
        assertTrue(txCallbackErr is TransactionDataRendererNotAvailableException)
        assertEquals(listOf("GET_REQUEST", "BEFORE_ERROR_CALLBACK", "POST_RESPONSE"), txEvents)
        assertEquals(OpenID4VPErrorCode.ACCESS_DENIED, txPosts.single().parseUrlEncodedParameters()["error"])

        // 2. PromptUiNotAvailableException thrown inside showConsentPrompt -> gates + sends access_denied
        val repoWithDummyRenderer = TransactionDataRendererRepository().apply {
            addRenderer(PingTransaction.identifier, object : TransactionDataRenderer() {})
        }
        val promptUiSource = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            transactionDataRendererRepository = repoWithDummyRenderer,
            showConsentPromptFn = null,
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )
        val promptModelWithoutUi = TestPromptModel.Builder().apply { addCommonDialogs() }.build()
        val uiEvents = mutableListOf<String>()
        val uiPosts = mutableListOf<String>()
        var uiCallbackErr: Exception? = null
        assertFailsWith<PromptUiNotAvailableException> {
            withContext(promptModelWithoutUi) {
                uriSchemePresentment(
                    source = promptUiSource,
                    uri = LAUNCH_URI,
                    appId = null,
                    origin = ORIGIN,
                    httpClientEngineFactory = recordingEngine(reqWithTxJwt, uiEvents, uiPosts),
                    sendErrorResponse = true,
                    onBeforeSendErrorResponse = { err ->
                        uiCallbackErr = err
                        assertEquals(0, uiPosts.size)
                        uiEvents.add("BEFORE_ERROR_CALLBACK")
                    },
                )
            }
        }
        assertTrue(uiCallbackErr is PromptUiNotAvailableException)
        assertEquals(listOf("GET_REQUEST", "BEFORE_ERROR_CALLBACK", "POST_RESPONSE"), uiEvents)
        assertEquals(OpenID4VPErrorCode.ACCESS_DENIED, uiPosts.single().parseUrlEncodedParameters()["error"])
    }

    @Test
    fun preDcqlStaticErrorsPreserveSpecErrorCodesAfterUserGate() = runTest {
        val harness = setupHarnessWithSinglePid()
        var promptCalls = 0
        val source = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            showConsentPromptFn = { _, _, _, _, _ ->
                promptCalls++
                null
            },
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )

        // 1. vp_formats_not_supported is evaluated statically before DocumentStore
        val mdocOnlyFormatMeta = OpenID4VPClientMetadata(
            vpFormatsSupported = OpenID4VPVpFormatsSupported(
                msoMdoc = OpenID4VPVpFormatsSupported.defaultMsoMdocFormat(),
            )
        )
        val formatMismatchJwt = createSignedSdJwtRequestJwt(harness, clientMetadata = mdocOnlyFormatMeta)
        val formatEvents = mutableListOf<String>()
        val formatPosts = mutableListOf<String>()
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            uriSchemePresentment(
                source = source,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = recordingEngine(formatMismatchJwt, formatEvents, formatPosts),
                sendErrorResponse = true,
                onBeforeSendErrorResponse = { formatEvents.add("BEFORE_ERROR_CALLBACK") },
            )
        }
        assertEquals(0, promptCalls)
        assertEquals(listOf("GET_REQUEST", "BEFORE_ERROR_CALLBACK", "POST_RESPONSE"), formatEvents)
        assertEquals(
            OpenID4VPErrorCode.VP_FORMATS_NOT_SUPPORTED,
            formatPosts.single().parseUrlEncodedParameters()["error"],
        )

        // 2. invalid_transaction_data preserves INVALID_TRANSACTION_DATA after gate
        val badTxJwt = createSignedSdJwtRequestJwt(
            harness = harness,
            transactionData = listOf(
                buildJsonObject {
                    put("type", PingTransaction.identifier)
                    putJsonArray("credential_ids") { add("unknown_cred") }
                }.toString().encodeToByteString().toBase64Url()
            ),
        )
        val txEvents = mutableListOf<String>()
        val txPosts = mutableListOf<String>()
        assertFailsWith<IllegalStateException> {
            uriSchemePresentment(
                source = source,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = recordingEngine(badTxJwt, txEvents, txPosts),
                sendErrorResponse = true,
                onBeforeSendErrorResponse = { txEvents.add("BEFORE_ERROR_CALLBACK") },
            )
        }
        assertEquals(listOf("GET_REQUEST", "BEFORE_ERROR_CALLBACK", "POST_RESPONSE"), txEvents)
        assertEquals(
            OpenID4VPErrorCode.INVALID_TRANSACTION_DATA,
            txPosts.single().parseUrlEncodedParameters()["error"],
        )
    }

    @Test
    fun beforeCallbackAbortOrExceptionSuppressesErrorPost() = runTest {
        val harness = setupHarnessWithSinglePid()
        val mismatchJwt = createSignedSdJwtRequestJwt(harness, requestedFamilyNameValue = "Nobody")

        // 1. Callback throws CancellationException -> rethrown directly with 0 POSTs
        val canceledPosts = mutableListOf<String>()
        assertFailsWith<CancellationException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = recordingEngine(mismatchJwt, mutableListOf(), canceledPosts),
                sendErrorResponse = true,
                onBeforeSendErrorResponse = { throw CancellationException("User closed activity") },
            )
        }
        assertEquals(0, canceledPosts.size)

        // 2. Callback throws non-cancellation Exception -> suppresses POST and rethrows original error
        val failedPosts = mutableListOf<String>()
        assertFailsWith<PresentmentCannotSatisfyRequestException> {
            uriSchemePresentment(
                source = harness.presentmentSource,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = recordingEngine(mismatchJwt, mutableListOf(), failedPosts),
                sendErrorResponse = true,
                onBeforeSendErrorResponse = { throw IllegalStateException("UI failed") },
            )
        }
        assertEquals(0, failedPosts.size)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun postConsentAuthAndFaceFailuresSkipBeforeCallbackAndPositiveControlSucceeds() = runTest {
        // 1. Post-consent AuthenticationFailedException skips onBeforeSendErrorResponse
        val lockedHarness = setupHarnessWithSinglePid(
            createKeySettings = SoftwareCreateKeySettings.Builder()
                .setPassphraseRequired(true, "1234", PassphraseConstraints.PIN_FOUR_DIGITS)
                .build(),
        )
        val lockedSource = SimplePresentmentSource(
            documentStore = lockedHarness.documentStore,
            documentTypeRepository = lockedHarness.documentTypeRepository,
            showConsentPromptFn = ::promptModelSilentConsent,
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )
        val authJwt = createSignedSdJwtRequestJwt(lockedHarness)
        val authPosts = mutableListOf<String>()
        var authBeforeCalls = 0
        assertFailsWith<AuthenticationFailedException> {
            uriSchemePresentment(
                source = lockedSource,
                uri = LAUNCH_URI,
                appId = null,
                origin = ORIGIN,
                httpClientEngineFactory = recordingEngine(authJwt, mutableListOf(), authPosts),
                sendErrorResponse = true,
                onBeforeSendErrorResponse = { authBeforeCalls++ },
            )
        }
        assertEquals(0, authBeforeCalls)
        assertEquals(1, authPosts.size)
        assertEquals(OpenID4VPErrorCode.ACCESS_DENIED, authPosts.single().parseUrlEncodedParameters()["error"])

        // 2. Post-consent FaceNotMatchedException skips onBeforeSendErrorResponse
        val faceHarness = setupHarnessWithSinglePid()
        val fakeFaceMatcher = object : FaceMatcher {
            override val name = "test"
            override fun createSession(referencePortrait: ByteString): FaceMatcherSession =
                object : FaceMatcherSession(referencePortrait) {
                    override suspend fun feedFrame(frame: CameraFrame) {}
                }
        }
        val promptModel = TestPromptModel.Builder().apply { addCommonDialogs() }.build()
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) {
            val dialogModel = promptModel.getDialogModel(FaceMatcherPromptDialogModel.DialogType)
            dialogModel.dialogState.collect { state ->
                if (state is PromptDialogModel.DialogShownState) {
                    state.resultChannel.send(false)
                }
            }
        }
        val faceSource = SimplePresentmentSource(
            documentStore = faceHarness.documentStore,
            documentTypeRepository = faceHarness.documentTypeRepository,
            showConsentPromptFn = ::promptModelSilentConsent,
            getFaceMatcherFn = { fakeFaceMatcher },
            getFaceMatchingModeFn = { _, _ -> FaceMatchingMode.ALWAYS },
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )
        val faceJwt = createSignedSdJwtRequestJwt(faceHarness)
        val facePosts = mutableListOf<String>()
        var faceBeforeCalls = 0
        assertFailsWith<FaceNotMatchedException> {
            withContext(promptModel) {
                uriSchemePresentment(
                    source = faceSource,
                    uri = LAUNCH_URI,
                    appId = null,
                    origin = ORIGIN,
                    httpClientEngineFactory = recordingEngine(faceJwt, mutableListOf(), facePosts),
                    sendErrorResponse = true,
                    onBeforeSendErrorResponse = { faceBeforeCalls++ },
                )
            }
        }
        assertEquals(0, faceBeforeCalls)
        assertEquals(1, facePosts.size)
        assertEquals(OpenID4VPErrorCode.ACCESS_DENIED, facePosts.single().parseUrlEncodedParameters()["error"])

        // 3. Positive control: matching claim approved -> sends vp_token and never calls onBeforeSendErrorResponse
        val okPosts = mutableListOf<String>()
        var okBeforeCalls = 0
        val okSource = SimplePresentmentSource(
            documentStore = faceHarness.documentStore,
            documentTypeRepository = faceHarness.documentTypeRepository,
            showConsentPromptFn = ::promptModelSilentConsent,
            domainsKeyBoundSdJwt = listOf("sdjwt"),
        )
        val redirect = uriSchemePresentment(
            source = okSource,
            uri = LAUNCH_URI,
            appId = null,
            origin = ORIGIN,
            httpClientEngineFactory = recordingEngine(
                requestJwt = faceJwt,
                events = mutableListOf(),
                postedBodies = okPosts,
                postResponseBody = """{"redirect_uri":"https://$DNS_NAME/ok"}""",
            ),
            sendErrorResponse = true,
            onBeforeSendErrorResponse = { okBeforeCalls++ },
        )
        assertEquals("https://$DNS_NAME/ok", redirect)
        assertEquals(0, okBeforeCalls)
        assertEquals(1, okPosts.size)
        val okParams = okPosts.single().parseUrlEncodedParameters()
        assertNull(okParams["error"])
        assertFalse(okParams["vp_token"].isNullOrBlank())
    }
}
