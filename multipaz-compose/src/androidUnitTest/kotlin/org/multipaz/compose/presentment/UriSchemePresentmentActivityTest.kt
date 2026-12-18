package org.multipaz.compose.presentment

import android.app.Application
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.fragment.app.FragmentActivity
import androidx.test.core.app.ApplicationProvider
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
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.asn1.ASN1Integer
import org.multipaz.compose.prompt.PresentmentActivityContent
import org.multipaz.compose.prompt.requiresErrorBottomSheet
import org.multipaz.context.initializeApplication
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VP
import org.multipaz.openid.OpenID4VPErrorCode
import org.multipaz.openid.dcql.DcqlCredentialQueryException
import org.multipaz.presentment.AuthenticationFailedException
import org.multipaz.presentment.FaceNotMatchedException
import org.multipaz.presentment.Iso18013PresentmentNfcDisconnectedException
import org.multipaz.presentment.PresentmentCanceledException
import org.multipaz.presentment.PresentmentCannotSatisfyRequestException
import org.multipaz.presentment.PresentmentModel
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.prompt.TransactionDataRendererNotAvailableException
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.truncateToWholeSeconds
import org.multipaz.verification.VerifierIdentity
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.Security
import kotlinx.io.bytestring.encodeToByteString
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds

internal class TestUriSchemePresentmentActivity : UriSchemePresentmentActivity() {
    override suspend fun getSettings(): Settings {
        throw UnsupportedOperationException("Unused in unit tests")
    }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w412dp-h915dp-xxhdpi")
class UriSchemePresentmentActivityTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    private lateinit var source: SimplePresentmentSource
    private lateinit var signedMismatchJwt: String

    companion object {
        private const val DNS_NAME = "verifier.example"
        private const val CLIENT_ID = "x509_san_dns:$DNS_NAME"
        private const val ORIGIN = "https://$DNS_NAME"
        private const val REQUEST_URI = "https://$DNS_NAME/oid4vp/request/abc"
        private const val RESPONSE_URI = "https://$DNS_NAME/cb"
        private const val LAUNCH_URI =
            "openid4vp://?request_uri=https%3A%2F%2Fverifier.example%2Foid4vp%2Frequest%2Fabc"
        private const val HELD_VCT = "https://example.com/repro_pid"
        private const val TEST_STATE = "test-state"
    }

    private fun mockEngineFactory(
        handler: suspend MockRequestHandleScope.(HttpRequestData) -> HttpResponseData
    ): HttpClientEngineFactory<MockEngineConfig> = object : HttpClientEngineFactory<MockEngineConfig> {
        override fun create(block: MockEngineConfig.() -> Unit): HttpClientEngine = MockEngine(handler)
    }

    @Before
    fun setUp() {
        Security.addProvider(BouncyCastleProvider())
        val app = ApplicationProvider.getApplicationContext<Application>()
        initializeApplication(app)

        runBlocking {
            val storage = EphemeralStorage()
            val secureArea = SoftwareSecureArea.create(storage)
            val secureAreaRepository = SecureAreaRepository.Builder().add(secureArea).build()
            val documentStore = buildDocumentStore(
                storage = storage,
                secureAreaRepository = secureAreaRepository,
            ) {}
            val documentTypeRepository = DocumentTypeRepository()

            val now = Clock.System.now().truncateToWholeSeconds()
            val validFrom = now - 1.days
            val validUntil = now + 365.days

            val iacaPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val iacaCert = MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.anonymous(iacaPrivateKey),
                subject = X500Name.fromName("C=US,CN=Test IACA"),
                serial = ASN1Integer.fromRandom(128),
                validFrom = validFrom,
                validUntil = validUntil,
                issuerAltNameUrl = "https://issuer.example",
                crlUrl = "https://issuer.example/crl",
            )
            val iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPrivateKey)
            val dsPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val dsCert = MdocUtil.generateDsCertificate(
                iacaKey = iacaKey,
                dsKey = dsPrivateKey.publicKey,
                subject = X500Name.fromName("C=US,CN=Test DS"),
                serial = ASN1Integer.fromRandom(128),
                validFrom = validFrom,
                validUntil = validUntil,
            )
            val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert)), dsPrivateKey)

            val doc = documentStore.createDocument(displayName = "Test PID")
            val cred = KeyBoundSdJwtVcCredential.create(
                document = doc,
                asReplacementForIdentifier = null,
                domain = "sdjwt",
                secureArea = secureArea,
                vct = HELD_VCT,
                createKeySettings = SoftwareCreateKeySettings.Builder().build(),
                otherVcts = emptyList(),
            )
            val sdJwt = SdJwt.create(
                issuerKey = dsKey,
                kbKey = secureArea.getKeyInfo(cred.alias).publicKey,
                claims = buildJsonObject { put("family_name", "Mustermann") },
                nonSdClaims = buildJsonObject {
                    put("iss", "https://issuer.example")
                    put("vct", HELD_VCT)
                    put("iat", now.epochSeconds)
                    put("nbf", validFrom.epochSeconds)
                    put("exp", validUntil.epochSeconds)
                },
            )
            cred.certify(sdJwt.compactSerialization.encodeToByteString())

            source = SimplePresentmentSource(
                documentStore = documentStore,
                documentTypeRepository = documentTypeRepository,
                domainsKeyBoundSdJwt = listOf("sdjwt"),
            )

            val readerRootPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val readerRootCert = MdocUtil.generateReaderRootCertificate(
                readerRootKey = AsymmetricKey.anonymous(readerRootPrivateKey),
                subject = X500Name.fromName("C=US,CN=Test Reader Root"),
                serial = ASN1Integer.fromRandom(128),
                validFrom = validFrom,
                validUntil = validUntil,
                crlUrl = "https://verifier.example/crl",
            )
            val readerRootKey = AsymmetricKey.X509CertifiedExplicit(
                X509CertChain(listOf(readerRootCert)),
                readerRootPrivateKey,
            )
            val readerPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val readerCert = MdocUtil.generateReaderCertificate(
                readerRootKey = readerRootKey,
                readerKey = readerPrivateKey.publicKey,
                subject = X500Name.fromName("CN=Test Reader"),
                dnsName = DNS_NAME,
                serial = ASN1Integer.fromRandom(128),
                validFrom = validFrom,
                validUntil = validUntil,
            )
            val verifierIdentity = VerifierIdentity(
                key = AsymmetricKey.X509CertifiedExplicit(
                    certChain = X509CertChain(listOf(readerCert) + readerRootKey.certChain.certificates),
                    privateKey = readerPrivateKey,
                ),
                clientId = CLIENT_ID,
            )
            val dcql = buildJsonObject {
                putJsonArray("credentials") {
                    addJsonObject {
                        put("id", "pid")
                        put("format", "dc+sd-jwt")
                        putJsonObject("meta") { putJsonArray("vct_values") { add(HELD_VCT) } }
                        putJsonArray("claims") {
                            addJsonObject {
                                putJsonArray("path") { add("family_name") }
                                putJsonArray("values") { add("Nobody") }
                            }
                        }
                    }
                }
            }
            signedMismatchJwt = OpenID4VP.generateRequest(
                origin = ORIGIN,
                nonce = "test-nonce-compose",
                responseEncryptionKey = null,
                verifierIdentities = listOf(verifierIdentity),
                responseMode = OpenID4VP.ResponseMode.DIRECT_POST,
                responseUri = RESPONSE_URI,
                dcqlQuery = dcql,
                state = TEST_STATE,
            )["request"]!!.jsonPrimitive.content
        }
    }

    @Test
    fun presentmentModelShowErrorAndWaitForDismissalTransitions() {
        runBlocking {
            val model = PresentmentModel()
            model.reset(source = source, preselectedDocuments = emptyList())
            model.setWaitingForUserInput()

            val err = PresentmentCannotSatisfyRequestException("nope", DcqlCredentialQueryException("nope"))
            val job = CoroutineScope(Dispatchers.Default).async {
                model.showErrorAndWaitForDismissal(err)
            }
            val showing = withTimeout(5.seconds) {
                model.state.first { it is PresentmentModel.State.ShowingError }
            } as PresentmentModel.State.ShowingError
            assertEquals(err, showing.error)
            assertTrue(model.isActive)

            showing.onDismiss()
            job.await()
            assertEquals(PresentmentModel.State.WaitingForUserInput, model.state.value)

            // Cancel while showing error -> throws CancellationException and moves to CanceledByUser
            val cancelJob = CoroutineScope(Dispatchers.Default).async {
                model.showErrorAndWaitForDismissal(err)
            }
            withTimeout(5.seconds) {
                model.state.first { it is PresentmentModel.State.ShowingError }
            }
            model.setCanceledByUser()
            assertEquals(PresentmentModel.State.CanceledByUser, model.state.value)
            assertFailsWith<CancellationException> {
                cancelJob.await()
            }
        }
    }

    @Test
    fun uriSchemeActivityShowsErrorBeforePostingAndPostsOnlyAfterDismissal() {
        runBlocking {
        val activity = Robolectric.buildActivity(TestUriSchemePresentmentActivity::class.java).get()
        activity.presentmentModel.reset(source = source, preselectedDocuments = emptyList())

        val posts = mutableListOf<String>()
        val factory = mockEngineFactory { request ->
            when (request.url.toString()) {
                REQUEST_URI -> respond(
                    content = signedMismatchJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                )
                RESPONSE_URI -> {
                    posts.add(request.body.toByteArray().decodeToString())
                    respond(
                        content = """{"redirect_uri":"https://$DNS_NAME/err-done"}""",
                        status = HttpStatusCode.OK,
                        headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString()),
                    )
                }
                else -> error("Unexpected URL ${request.url}")
            }
        }

        val job = CoroutineScope(Dispatchers.Default).async {
            activity.startPresentment(
                url = LAUNCH_URI,
                appId = null,
                referrerUrl = null,
                settings = UriSchemePresentmentActivity.Settings(
                    source = source,
                    httpClientEngineFactory = factory,
                ),
            )
        }

        val showing = withTimeout(5.seconds) {
            activity.presentmentModel.state.first { it is PresentmentModel.State.ShowingError }
        } as PresentmentModel.State.ShowingError
        assertIs<PresentmentCannotSatisfyRequestException>(showing.error)
        assertEquals(0, posts.size, "Must not POST before user dismisses error sheet")

        showing.onDismiss()
        job.await()

        val completed = assertIs<PresentmentModel.State.Completed>(activity.presentmentModel.state.value)
        assertIs<PresentmentCannotSatisfyRequestException>(completed.error)
        assertTrue(completed.errorAlreadyShown)
        assertEquals(1, posts.size)
        val params = posts.single().parseUrlEncodedParameters()
        assertEquals(OpenID4VPErrorCode.ACCESS_DENIED, params["error"])
        assertEquals(TEST_STATE, params["state"])
        assertEquals("https://$DNS_NAME/err-done", activity.openRedirectUri)
        }
    }

    @Test
    fun cancelingActivityWhileShowingErrorSuppressesPost() {
        runBlocking {
        val activity = Robolectric.buildActivity(TestUriSchemePresentmentActivity::class.java).get()
        activity.presentmentModel.reset(source = source, preselectedDocuments = emptyList())

        val posts = mutableListOf<String>()
        val factory = mockEngineFactory { request ->
            when (request.url.toString()) {
                REQUEST_URI -> respond(
                    content = signedMismatchJwt,
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/oauth-authz-req+jwt"),
                )
                RESPONSE_URI -> {
                    posts.add(request.body.toByteArray().decodeToString())
                    respond("{}", HttpStatusCode.OK)
                }
                else -> error("Unexpected URL ${request.url}")
            }
        }

        val job = CoroutineScope(Dispatchers.Default).async {
            activity.startPresentment(
                url = LAUNCH_URI,
                appId = null,
                referrerUrl = null,
                settings = UriSchemePresentmentActivity.Settings(
                    source = source,
                    httpClientEngineFactory = factory,
                ),
            )
        }

        withTimeout(5.seconds) {
            activity.presentmentModel.state.first { it is PresentmentModel.State.ShowingError }
        }
        assertEquals(0, posts.size)

        activity.presentmentModel.setCanceledByUser()
        assertFailsWith<CancellationException> { job.await() }
        assertEquals(0, posts.size, "Canceled session must not POST error")
        }
    }

    @Test
    fun preResponseUriMalformedRequestCompletesWithoutShowingErrorBeforehand() {
        runBlocking {
        val activity = Robolectric.buildActivity(TestUriSchemePresentmentActivity::class.java).get()
        activity.presentmentModel.reset(source = source, preselectedDocuments = emptyList())

        val posts = mutableListOf<String>()
        val factory = mockEngineFactory { request ->
            if (request.url.toString() == RESPONSE_URI) {
                posts.add(request.body.toByteArray().decodeToString())
            }
            respond(
                content = "bad gateway",
                status = HttpStatusCode.BadGateway,
                headers = headersOf(HttpHeaders.ContentType, "text/plain"),
            )
        }

        activity.startPresentment(
            url = LAUNCH_URI,
            appId = null,
            referrerUrl = null,
            settings = UriSchemePresentmentActivity.Settings(
                source = source,
                httpClientEngineFactory = factory,
            ),
        )

        val completed = assertIs<PresentmentModel.State.Completed>(activity.presentmentModel.state.value)
        assertIs<IllegalStateException>(completed.error)
        assertFalse(completed.errorAlreadyShown)
        assertEquals(0, posts.size)
        }
    }

    @Test
    fun requiresErrorBottomSheetClassification() {
        assertTrue(
            requiresErrorBottomSheet(
                PresentmentCannotSatisfyRequestException("no match", DcqlCredentialQueryException("no match"))
            )
        )
        assertTrue(requiresErrorBottomSheet(TransactionDataRendererNotAvailableException("tx")))
        assertTrue(requiresErrorBottomSheet(IllegalArgumentException("bad request")))
        assertTrue(requiresErrorBottomSheet(IllegalStateException("bad state")))

        assertFalse(requiresErrorBottomSheet(PresentmentCanceledException("canceled")))
        assertFalse(requiresErrorBottomSheet(AuthenticationFailedException("auth failed")))
        assertFalse(requiresErrorBottomSheet(FaceNotMatchedException("face failed")))
        assertFalse(requiresErrorBottomSheet(Iso18013PresentmentNfcDisconnectedException("nfc lost")))
    }

    @Test
    fun composePresentmentActivityContentRequiresCloseClickForShowingError() {
        val hostActivity = Robolectric.buildActivity(FragmentActivity::class.java).create().get()
        val model = PresentmentModel()
        model.reset(source = source, preselectedDocuments = emptyList())
        var finishCount = 0
        composeTestRule.setContent {
            MaterialTheme {
                PresentmentActivityContent(
                    window = hostActivity.window,
                    getPresentmentModel = { model },
                    onFadedIn = {},
                    onFinish = { finishCount++ },
                )
            }
        }
        composeTestRule.waitForIdle()
        composeTestRule.mainClock.advanceTimeBy(500)
        composeTestRule.waitForIdle()

        var dismissed = false
        val job = CoroutineScope(Dispatchers.Default).async {
            model.showErrorAndWaitForDismissal(
                PresentmentCannotSatisfyRequestException("no match", DcqlCredentialQueryException("no match"))
            )
            dismissed = true
        }
        runBlocking {
            withTimeout(5.seconds) {
                model.state.first { it is PresentmentModel.State.ShowingError }
            }
        }
        composeTestRule.waitForIdle()

        // Wait past 2 seconds to confirm the sheet does NOT auto-dismiss
        composeTestRule.mainClock.advanceTimeBy(3000)
        composeTestRule.waitForIdle()
        assertFalse(dismissed, "ShowingError sheet must stay open until the user clicks Close")
        composeTestRule.onNodeWithText("Pass cannot be sent").assertIsDisplayed()
        composeTestRule.onNodeWithText("Cannot satisfy request").assertIsDisplayed()
        composeTestRule.onNodeWithText("Close").assertIsDisplayed()

        composeTestRule.onNodeWithText("Close").performClick()
        composeTestRule.waitForIdle()
        runBlocking {
            withTimeout(5.seconds) { job.await() }
        }
        assertTrue(dismissed)

        model.setCompleted(
            error = PresentmentCannotSatisfyRequestException("no match", DcqlCredentialQueryException("no match")),
            errorAlreadyShown = true,
        )
        composeTestRule.waitForIdle()
        composeTestRule.mainClock.advanceTimeBy(500)
        composeTestRule.waitForIdle()
        assertEquals(1, finishCount, "Completed with errorAlreadyShown=true should finish cleanly")
    }

    @Test
    fun composePresentmentActivityContentRequiresCloseClickForCompletedError() {
        val hostActivity = Robolectric.buildActivity(FragmentActivity::class.java).create().get()
        val model = PresentmentModel()
        model.reset(source = source, preselectedDocuments = emptyList())
        var finishCount = 0
        composeTestRule.setContent {
            MaterialTheme {
                PresentmentActivityContent(
                    window = hostActivity.window,
                    getPresentmentModel = { model },
                    onFadedIn = {},
                    onFinish = { finishCount++ },
                )
            }
        }
        composeTestRule.waitForIdle()
        composeTestRule.mainClock.advanceTimeBy(500)
        composeTestRule.waitForIdle()

        model.setCompleted(
            error = TransactionDataRendererNotAvailableException("org.example.tx"),
            errorAlreadyShown = false,
        )
        composeTestRule.waitForIdle()

        // Confirm it does NOT auto-dismiss after 2 seconds
        composeTestRule.mainClock.advanceTimeBy(3000)
        composeTestRule.waitForIdle()
        assertEquals(0, finishCount, "Completed error sheet must wait for explicit Close click")
        composeTestRule.onNodeWithText("Pass cannot be sent").assertIsDisplayed()
        composeTestRule.onNodeWithText("Its transaction details can't be shown").assertIsDisplayed()

        composeTestRule.onNodeWithText("Close").performClick()
        composeTestRule.waitForIdle()
        composeTestRule.mainClock.advanceTimeBy(1000)
        composeTestRule.waitForIdle()
        assertEquals(1, finishCount, "Clicking Close should fade out and finish")
    }
}
