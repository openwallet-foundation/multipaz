package org.multipaz.compose.presentment

import android.app.Application
import android.content.ClipboardManager
import android.content.Context
import android.os.Looper
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.click
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.text.TextLayoutResult
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.Simple
import org.multipaz.cbor.buildCborArray
import org.multipaz.compose.viewers.prettyPrintJson
import org.multipaz.context.initializeApplication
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
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentRequest
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.prompt.ConsentOptions
import org.multipaz.request.Requester
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.util.fromBase64Url
import org.multipaz.verification.VerifierIdentity
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.security.Security
import java.util.Locale
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [34], qualifiers = "w412dp-h915dp-xxhdpi")
class ConsentRequestDetailsTest {

    @get:Rule
    val composeTestRule = createComposeRule()

    private lateinit var app: Application

    private data class ScenarioSpec(
        val key: String,
        val requester: Requester,
        val trustedRequesterIdentity: TrustedRequesterIdentity?,
        val presentmentData: PresentmentData,
        val consentOptions: ConsentOptions,
    )

    @Before
    fun setUp() {
        Security.addProvider(BouncyCastleProvider())
        Locale.setDefault(Locale.US)
        app = ApplicationProvider.getApplicationContext()
        initializeApplication(app)
        ConsentGoldenEcosystem.registerFakeAndroidApps(app)
    }

    private fun settleUi() {
        composeTestRule.waitForIdle()
        Shadows.shadowOf(Looper.getMainLooper()).idle()
    }

    private fun openRequesterInfo() {
        val linkText = "More information"
        val interaction = composeTestRule.onNodeWithText(linkText, substring = true)
            .performScrollTo()
        val node = interaction.fetchSemanticsNode()
        val layoutResults = mutableListOf<TextLayoutResult>()
        node.config[SemanticsActions.GetTextLayoutResult].action?.invoke(layoutResults)
        val textLayout = layoutResults.firstOrNull()
        if (textLayout != null) {
            val textStr = textLayout.layoutInput.text.text
            val linkIdx = textStr.indexOf(linkText)
            if (linkIdx >= 0) {
                val charBox = textLayout.getBoundingBox(linkIdx + (linkText.length / 2))
                interaction.performTouchInput { click(charBox.center) }
                settleUi()
                return
            }
        }
        interaction.performClick()
        settleUi()
    }

    private fun renderConsent(spec: ScenarioSpec) {
        var activeSpec by mutableStateOf<ScenarioSpec?>(null)
        composeTestRule.setContent {
            val current = activeSpec
            if (current != null) {
                key(current.key) {
                    val colorScheme = lightColorScheme()
                    MaterialTheme(colorScheme = colorScheme) {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            color = colorScheme.surfaceContainer,
                        ) {
                            Consent(
                                requester = current.requester,
                                trustedRequesterIdentity = current.trustedRequesterIdentity,
                                presentmentData = current.presentmentData,
                                preselectedDocuments = emptyList(),
                                imageLoader = null,
                                consentOptions = current.consentOptions,
                                onDocumentsInFocus = {},
                                onConfirm = {},
                                onCancel = {},
                                onError = {},
                            )
                        }
                    }
                }
            }
        }
        activeSpec = spec
        settleUi()
    }

    private suspend fun createIso18013PresentmentData(eco: ConsentGoldenEcosystem): PresentmentData {
        val sessionTranscript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            add(ByteString(1, 2, 3))
        }
        val deviceRequest = buildDeviceRequest(sessionTranscript = sessionTranscript) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(
                    DrivingLicense.MDL_NAMESPACE to mapOf(
                        "given_name" to false,
                    )
                ),
            )
        }
        val source = SimplePresentmentSource(
            documentStore = eco.documentStore,
            documentTypeRepository = eco.documentTypeRepository,
            domainsMdocSignature = listOf("mdoc"),
        )
        return deviceRequest.execute(presentmentSource = source)
    }

    private suspend fun createVerifierIdentity(dnsName: String): VerifierIdentity {
        val now = Clock.System.now()
        val validFrom = now - 1.days
        val validUntil = now + 1.days
        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCert = MdocUtil.generateReaderRootCertificate(
            readerRootKey = AsymmetricKey.anonymous(rootKey),
            subject = X500Name.fromName("CN=Test Reader Root"),
            serial = ASN1Integer.fromRandom(128),
            validFrom = validFrom,
            validUntil = validUntil,
            crlUrl = "https://verifier.example.com/crl",
        )
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafCert = MdocUtil.generateReaderCertificate(
            readerRootKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(rootCert)), rootKey),
            readerKey = leafKey.publicKey,
            subject = X500Name.fromName("CN=Test Reader ($dnsName)"),
            dnsName = dnsName,
            serial = ASN1Integer.fromRandom(128),
            validFrom = validFrom,
            validUntil = validUntil,
        )
        return VerifierIdentity(
            key = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(leafCert, rootCert)), leafKey),
            clientId = "x509_san_dns:$dnsName",
        )
    }

    @Test
    fun defaultConsentOptionsHidesRequestRow() {
        runBlocking {
            val eco = ConsentGoldenEcosystem.create()
            val (requester, trusted) = eco.trustedProximityRequester(ConsentGoldenEcosystem.RP_VINEYARDS)
            val presentmentData = createIso18013PresentmentData(eco)

            renderConsent(
                ScenarioSpec(
                    key = "default-hides",
                    requester = requester,
                    trustedRequesterIdentity = trusted,
                    presentmentData = presentmentData,
                    consentOptions = ConsentOptions.Default,
                )
            )

            openRequesterInfo()
            composeTestRule.onNodeWithText("Requester information").assertExists()
            composeTestRule.onNodeWithText("Request").assertDoesNotExist()
        }
    }

    @Test
    fun showRequestInDetailsShowsIso18013RequestWithCborViewerForAnonymousProximityRequester() {
        runBlocking {
            val eco = ConsentGoldenEcosystem.create()
            val presentmentData = createIso18013PresentmentData(eco)
            val isoRequest = assertIs<PresentmentRequest.Iso18013>(presentmentData.request)

            renderConsent(
                ScenarioSpec(
                    key = "iso-anonymous",
                    requester = Requester(),
                    trustedRequesterIdentity = null,
                    presentmentData = presentmentData,
                    consentOptions = ConsentOptions(showRequestInDetails = true),
                )
            )

            openRequesterInfo()
            composeTestRule.onNodeWithText("Technical details").performScrollTo().assertExists()
            composeTestRule.onNodeWithText("ISO/IEC 18013-5 CBOR").performScrollTo().assertExists()
            composeTestRule.onNodeWithText("Request").performScrollTo().performClick()
            settleUi()

            composeTestRule.onNodeWithText("Encoded CBOR size:", substring = true).assertExists()
            composeTestRule.onNodeWithText(DrivingLicense.MDL_DOCTYPE, substring = true).assertExists()
            composeTestRule.onNodeWithContentDescription("Copy").performClick()
            settleUi()

            val clipboard = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clipText = assertNotNull(clipboard.primaryClip?.getItemAt(0)?.text?.toString())
            assertEquals(Cdn.encode(isoRequest.deviceRequest.toDataItem(), CdnGeneratorOptions.Pretty), clipText)
        }
    }

    @Test
    fun showRequestInDetailsShowsUnsignedOpenId4VpRequestWithJsonViewer() {
        runBlocking {
            val eco = ConsentGoldenEcosystem.create()
            val mDLRequests = DrivingLicense.getDocumentType().cannedRequests.associateBy { it.id }
            val canned = mDLRequests.getValue("age_over_21")
            val dcqlObject = checkNotNull(canned.mdocRequest).toDcql(emptyList())
            val authRequest = OpenID4VP.generateRequest(
                origin = "https://verifier.example.com",
                nonce = "unsigned-ui-nonce",
                responseEncryptionKey = null,
                verifierIdentities = emptyList(),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = dcqlObject,
            )
            val presentmentData = eco.executeCannedDcql(canned).copy(
                request = PresentmentRequest.OpenID4VP(request = authRequest, requestJwt = null)
            )
            val (requester, trusted) = eco.unverifiedWebRequester(origin = "https://verifier.example.com")

            renderConsent(
                ScenarioSpec(
                    key = "oid4vp-unsigned",
                    requester = requester,
                    trustedRequesterIdentity = trusted,
                    presentmentData = presentmentData,
                    consentOptions = ConsentOptions(showRequestInDetails = true),
                )
            )

            openRequesterInfo()
            composeTestRule.onNodeWithText("OpenID4VP JSON").performScrollTo().assertExists()
            composeTestRule.onNodeWithText("Request").performScrollTo().performClick()
            settleUi()

            composeTestRule.onNodeWithText("JSON payload size:", substring = true).assertExists()
            composeTestRule.onNodeWithText("\"dcql_query\"", substring = true).assertExists()
            composeTestRule.onNodeWithContentDescription("Copy").performClick()
            settleUi()

            val clipboard = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clipText = assertNotNull(clipboard.primaryClip?.getItemAt(0)?.text?.toString())
            assertEquals(prettyPrintJson(authRequest), clipText)
        }
    }

    @Test
    fun showRequestInDetailsShowsSingleSignedOpenId4VpRequestWithJwtViewer() {
        runBlocking {
            val eco = ConsentGoldenEcosystem.create()
            val mDLRequests = DrivingLicense.getDocumentType().cannedRequests.associateBy { it.id }
            val canned = mDLRequests.getValue("age_over_21")
            val dcqlObject = checkNotNull(canned.mdocRequest).toDcql(emptyList())
            val verifierIdentity = createVerifierIdentity("verifier.example.com")
            val signedWrapper = OpenID4VP.generateRequest(
                origin = "https://verifier.example.com",
                nonce = "signed-ui-nonce",
                responseEncryptionKey = null,
                verifierIdentities = listOf(verifierIdentity),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = dcqlObject,
            )
            val compactJwt = signedWrapper["request"]!!.jsonPrimitive.content
            val decodedClaims = JsonWebSignature.getInfo(compactJwt).claimsSet
            val presentmentData = eco.executeCannedDcql(canned).copy(
                request = PresentmentRequest.OpenID4VP(
                    request = decodedClaims,
                    requestJwt = compactJwt,
                )
            )
            val (requester, trusted) = eco.unverifiedWebRequester(origin = "https://verifier.example.com")

            renderConsent(
                ScenarioSpec(
                    key = "oid4vp-single-signed",
                    requester = requester,
                    trustedRequesterIdentity = trusted,
                    presentmentData = presentmentData,
                    consentOptions = ConsentOptions(showRequestInDetails = true),
                )
            )

            openRequesterInfo()
            composeTestRule.onNodeWithText("OpenID4VP JWT").performScrollTo().assertExists()
            composeTestRule.onNodeWithText("Request").performScrollTo().performClick()
            settleUi()

            composeTestRule.onNodeWithText("JWT size:", substring = true).assertExists()
            composeTestRule.onNodeWithText("Header").performScrollTo().assertExists()
            composeTestRule.onNodeWithText("oauth-authz-req+jwt", substring = true).performScrollTo().assertExists()
            composeTestRule.onNodeWithText("Payload").performScrollTo().assertExists()
            composeTestRule.onNodeWithText("Signature").performScrollTo().assertExists()
            composeTestRule.onAllNodesWithContentDescription("Copy").onFirst().performClick()
            settleUi()

            val clipboard = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clipText = assertNotNull(clipboard.primaryClip?.getItemAt(0)?.text?.toString())
            assertEquals(compactJwt, clipText)
        }
    }

    @Test
    fun showRequestInDetailsShowsMultisignedOpenId4VpRequestWithJwtViewer() {
        runBlocking {
            val eco = ConsentGoldenEcosystem.create()
            val mDLRequests = DrivingLicense.getDocumentType().cannedRequests.associateBy { it.id }
            val canned = mDLRequests.getValue("age_over_21")
            val dcqlObject = checkNotNull(canned.mdocRequest).toDcql(emptyList())
            val v1 = createVerifierIdentity("verifier1.example.com")
            val v2 = createVerifierIdentity("verifier2.example.com")
            val multisignedObj = OpenID4VP.generateRequest(
                origin = "https://verifier1.example.com",
                nonce = "multi-ui-nonce",
                responseEncryptionKey = null,
                verifierIdentities = listOf(v1, v2),
                responseMode = OpenID4VP.ResponseMode.DC_API,
                responseUri = null,
                dcqlQuery = dcqlObject,
            )
            val jwsJsonStr = Json.encodeToString(JsonObject.serializer(), multisignedObj)
            val decodedPayload = Json.parseToJsonElement(
                multisignedObj["payload"]!!.jsonPrimitive.content.fromBase64Url().decodeToString()
            ).jsonObject
            val presentmentData = eco.executeCannedDcql(canned).copy(
                request = PresentmentRequest.OpenID4VP(
                    request = decodedPayload,
                    requestJwt = jwsJsonStr,
                )
            )
            val (requester, trusted) = eco.unverifiedWebRequester(origin = "https://verifier1.example.com")

            renderConsent(
                ScenarioSpec(
                    key = "oid4vp-multisigned",
                    requester = requester,
                    trustedRequesterIdentity = trusted,
                    presentmentData = presentmentData,
                    consentOptions = ConsentOptions(showRequestInDetails = true),
                )
            )

            openRequesterInfo()
            composeTestRule.onNodeWithText("OpenID4VP JWT").performScrollTo().assertExists()
            composeTestRule.onNodeWithText("Request").performScrollTo().performClick()
            settleUi()

            composeTestRule.onNodeWithText("Multisigned JWT size:", substring = true).assertExists()
            composeTestRule.onNodeWithText("Payload").performScrollTo().assertExists()
            composeTestRule.onNodeWithText("Signatures (2)").performScrollTo().assertExists()
            composeTestRule.onNodeWithText("Signature 1 (x509_san_dns:verifier1.example.com)")
                .performScrollTo()
                .assertExists()
            composeTestRule.onNodeWithText("Signature 2 (x509_san_dns:verifier2.example.com)")
                .performScrollTo()
                .assertExists()

            composeTestRule.onAllNodesWithContentDescription("Copy").onFirst().performClick()
            settleUi()

            val clipboard = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clipText = assertNotNull(clipboard.primaryClip?.getItemAt(0)?.text?.toString())
            assertEquals(jwsJsonStr, clipText)
        }
    }

    @Test
    fun showRequestInDetailsHidesRowWhenRequestIsNull() {
        runBlocking {
            val eco = ConsentGoldenEcosystem.create()
            val (requester, trusted) = eco.trustedProximityRequester(ConsentGoldenEcosystem.RP_VINEYARDS)
            val presentmentData = createIso18013PresentmentData(eco).copy(request = null)

            renderConsent(
                ScenarioSpec(
                    key = "null-request",
                    requester = requester,
                    trustedRequesterIdentity = trusted,
                    presentmentData = presentmentData,
                    consentOptions = ConsentOptions(showRequestInDetails = true),
                )
            )

            openRequesterInfo()
            composeTestRule.onNodeWithText("Requester information").assertExists()
            composeTestRule.onNodeWithText("Request").assertDoesNotExist()
        }
    }
}
