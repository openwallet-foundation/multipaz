package org.multipaz.testapp

import androidx.compose.animation.EnterTransition
import androidx.compose.animation.ExitTransition
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.navigation.NavController
import androidx.navigation.NavDestination.Companion.hasRoute
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.toRoute
import coil3.ImageLoader
import coil3.compose.LocalPlatformContext
import coil3.network.ktor3.KtorNetworkFetcherFactory
import io.ktor.client.HttpClient
import io.ktor.http.Url
import io.ktor.http.decodeURLPart
import io.ktor.http.protocolWithAuthority
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.atStartOfDayIn
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import multipazproject.samples.testapp.generated.resources.Res
import org.jetbrains.compose.resources.ExperimentalResourceApi
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.OID
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.certext.MultipazExtension
import org.multipaz.certext.fromCbor
import org.multipaz.compose.branding.Branding
import org.multipaz.compose.cards.rememberVerticalCardListState
import org.multipaz.compose.document.DocumentModel
import org.multipaz.compose.prompt.PromptDialogs
import org.multipaz.compose.provisioning.ProvisioningBottomSheet
import org.multipaz.compose.trustmanagement.TrustManagerModel
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.HybridPrivateKey
import org.multipaz.crypto.MlDsaPrivateKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.digitalcredentials.DigitalCredentials
import org.multipaz.document.Document
import org.multipaz.document.DocumentBadge
import org.multipaz.document.DocumentBadgeColor
import org.multipaz.document.DocumentCredentialUsageUpdated
import org.multipaz.document.DocumentStore
import org.multipaz.document.buildDocumentStore
import org.multipaz.document.setIosMdocDoctypes
import org.multipaz.document.setIosSdJwtVcTypes
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.knowntypes.addKnownTypes
import org.multipaz.eventlogger.SimpleEventLogger
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import org.multipaz.mpzpass.MpzPass
import org.multipaz.nfc.ExternalNfcReaderStore
import org.multipaz.presentment.PresentmentSource
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.SimpleRequesterHistory
import org.multipaz.presentment.uriSchemePresentment
import org.multipaz.facenet.FaceNetFaceMatcher
import org.multipaz.facenet.FaceNetModelConfig
import org.multipaz.facematch.FaceMatcherRepository
import org.multipaz.facematch.FacePose
import org.multipaz.compose.presentment.addDefaultComposeRenderers
import org.multipaz.prompt.ConsentOptions
import org.multipaz.prompt.PromptModel
import org.multipaz.prompt.TransactionDataRendererRepository
import org.multipaz.prompt.promptModelRequestConsent
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.provisioning.DocumentProvisioningHandler
import org.multipaz.provisioning.ProvisioningModel
import org.multipaz.request.Requester
import org.multipaz.request.RequesterIdentity
import org.multipaz.request.TrustedRequesterIdentity
import org.multipaz.revocation.CachingRevocationChecker
import org.multipaz.revocation.RevocationChecker
import org.multipaz.secure_area_test_app.ui.CloudSecureAreaScreen
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.cloud.CloudSecureArea
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.testapp.provisioning.ProvisioningSupport
import org.multipaz.testapp.ui.AboutScreen
import org.multipaz.testapp.ui.AndroidKeystoreSecureAreaScreen
import org.multipaz.testapp.ui.CertificateScreen
import org.multipaz.testapp.ui.CertificateViewerExamplesScreen
import org.multipaz.testapp.ui.ConsentPromptScreen
import org.multipaz.testapp.ui.createPlatformConsentOptions
import org.multipaz.testapp.ui.testAppTransactionDataRenderers
import org.multipaz.testapp.ui.FaceMatcherPromptScreen
import org.multipaz.testapp.ui.FakeIssuerApprovalScreen
import org.multipaz.testapp.ui.saveFaceMatcherReferencePortrait
import org.multipaz.facenet.testdata.FaceTestData
import org.multipaz.testapp.ui.CredentialClaimsViewerScreen
import org.multipaz.testapp.ui.CredentialViewerScreen
import org.multipaz.testapp.ui.DcRequestScreen
import org.multipaz.testapp.ui.DeviceCheckScreen
import org.multipaz.testapp.ui.DocumentStoreScreen
import org.multipaz.testapp.ui.DocumentViewerScreen
import org.multipaz.testapp.ui.EventLoggerScreen
import org.multipaz.testapp.ui.EventViewerScreen
import org.multipaz.testapp.ui.LazySegmentedItemListScreen
import org.multipaz.testapp.ui.SegmentedItemListScreen
import org.multipaz.testapp.ui.GenerateMpzPassScreen
import org.multipaz.testapp.ui.IsoMdocMultiDeviceTestingScreen
import org.multipaz.testapp.ui.IsoMdocProximityReadingScreen
import org.multipaz.testapp.ui.IsoMdocProximitySharingScreen
import org.multipaz.testapp.ui.NfcObserveModeScreen
import org.multipaz.testapp.ui.NfcReaderScreen
import org.multipaz.testapp.ui.NfcReadersScreen
import org.multipaz.testapp.ui.NfcScreen
import org.multipaz.testapp.ui.NotificationsScreen
import org.multipaz.testapp.ui.PassphraseEntryFieldScreen
import org.multipaz.testapp.ui.PassphrasePromptScreen
import org.multipaz.testapp.ui.PickersScreen
import org.multipaz.testapp.ui.QrCodesScreen
import org.multipaz.testapp.ui.RichTextScreen
import org.multipaz.testapp.ui.ScreenLockScreen
import org.multipaz.testapp.ui.SecureEnclaveSecureAreaScreen
import org.multipaz.testapp.ui.SettingsScreen
import org.multipaz.testapp.ui.ShareSheetScreen
import org.multipaz.testapp.ui.ShowResponseScreen
import org.multipaz.testapp.ui.SoftwareSecureAreaScreen
import org.multipaz.testapp.ui.StartScreen
import org.multipaz.testapp.ui.TrustEntryEditScreen
import org.multipaz.testapp.ui.TrustEntryRicalEntryScreen
import org.multipaz.testapp.ui.TrustEntryScreen
import org.multipaz.testapp.ui.TrustEntryVicalEntryScreen
import org.multipaz.testapp.ui.TrustManagerScreen
import org.multipaz.testapp.ui.VerticalCardListScreen
import org.multipaz.trustmanagement.CompositeTrustManager
import org.multipaz.trustmanagement.ConfigurableTrustManager
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.Logger
import org.multipaz.util.Platform
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHexByteString
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.multipaz.utopia.knowntypes.addUtopiaTypes
import org.multipaz.verification.VerificationSession
import kotlin.time.Clock

/**
 * Application singleton.
 */
class App private constructor (val promptModel: PromptModel) {

    private val MULTIPAZ_IDENTITY_READER_CERT_UNTRUSTED_DEVICES = X509Cert(
        "308202893082020FA003020102021041DFFB3D7133B2623E535E09D9C3B56E300A06082A8648CE3D0403033047310B300906035504060C0255533138303606035504030C2F4D756C746970617A204964656E74697479205265616465722043412028556E74727573746564204465766963657329301E170D3235303731393233303831345A170D3330303731393233303831345A3047310B300906035504060C0255533138303606035504030C2F4D756C746970617A204964656E74697479205265616465722043412028556E747275737465642044657669636573293076301006072A8648CE3D020106052B8104002203620004EA8A139ED395B79C877255FEF2138987262CFBB6CA1F72688D4E89F062C3CA05B2704531DAEC0304F93A007CD84F31A119F3794151306082C4D4352855A752F9C733D2FA32B4B462644769F2F7E53280F1AD519C443AE9462B923C64877EDF91A381BF3081BC300E0603551D0F0101FF04040302010630120603551D130101FF040830060101FF02010030560603551D1F044F304D304BA049A047864568747470733A2F2F6769746875622E636F6D2F6F70656E77616C6C65742D666F756E646174696F6E2D6C6162732F6964656E746974792D63726564656E7469616C2F63726C301D0603551D0E041604149BCFDAFD2059978E21869C7DD28AAF7481EBABC5301F0603551D230418301680149BCFDAFD2059978E21869C7DD28AAF7481EBABC5300A06082A8648CE3D0403030368003065023100A26AA37C97B6935EB64B959ACB7B04053723EFE0CFBDA2C972C96812C8FF1DA4E122C296A909502B180DBB5AC4FD7AF202307F1AAE9412B8162A5B29A7E2A9CEE00059A2A4F9B32370CE1A28E28E5378AD981FBD8D74D0DBDD0373C327595C1006CE".fromHexByteString()
    )

    private val MULTIPAZ_IDENTITY_READER_CERT_UNTRUSTED_DEVICES_PUBLIC_KEY by lazy {
        MULTIPAZ_IDENTITY_READER_CERT_UNTRUSTED_DEVICES.publicKey
    }

    private val MULTIPAZ_IDENTITY_READER_CERT = X509Cert(
        encoded = "30820261308201E7A00302010202103925792727AC38B28778373ED2A9ADB9300A06082A8648CE3D0403033033310B300906035504060C0255533124302206035504030C1B4D756C746970617A204964656E7469747920526561646572204341301E170D3235303730353132323032315A170D3330303730353132323032315A3033310B300906035504060C0255533124302206035504030C1B4D756C746970617A204964656E74697479205265616465722043413076301006072A8648CE3D020106052B81040022036200043E145F98DA6C32EE4688C4A7DAEC6640046CFF0872E8F7A8DE3005462AE9488E92850B30E2D46FEEFC620A279BEB09470AB20C9F66C584E396A9625BC3E90DFBA54197A3668D901AAA41F493C89E4AC20689794FED1352CD2086413965006C54A381BF3081BC300E0603551D0F0101FF04040302010630120603551D130101FF040830060101FF02010030560603551D1F044F304D304BA049A047864568747470733A2F2F6769746875622E636F6D2F6F70656E77616C6C65742D666F756E646174696F6E2D6C6162732F6964656E746974792D63726564656E7469616C2F63726C301D0603551D0E04160414CFA4AF87907312962E4D7A17646ACC1C45719B21301F0603551D23041830168014CFA4AF87907312962E4D7A17646ACC1C45719B21300A06082A8648CE3D040303036800306502310090FB8F814BCC87DB42957D22B54D20BF45F44CE0CF5734167ED27F5E3E0F5FB57505B797B894175D2BD98BF16CE726EA02305BA4F1ECB894A9DBE27B9BBF988F233C2E0BB0B4BADAA3EC5B3EA9D99C58DAD26128A4B363849E32626A9D5C3CE3E4DA".fromHexByteString()
    )

    private val MULTIPAZ_IDENTITY_READER_CERT_PUBLIC_KEY by lazy {
        MULTIPAZ_IDENTITY_READER_CERT.publicKey
    }

    lateinit var settingsModel: TestAppSettingsModel

    lateinit var documentTypeRepository: DocumentTypeRepository

    lateinit var secureAreaRepository: SecureAreaRepository
    lateinit var faceMatcherRepository: FaceMatcherRepository
    lateinit var softwareSecureArea: SoftwareSecureArea
    lateinit var documentStore: DocumentStore
    lateinit var documentModel: DocumentModel

    lateinit var revocationChecker: RevocationChecker

    lateinit var iacaKey: AsymmetricKey.X509Certified
    lateinit var iacaKeyPq: AsymmetricKey.X509Certified
    lateinit var iacaKeyPqt: AsymmetricKey.X509Certified

    lateinit var readerRootKey: AsymmetricKey.X509Certified
    lateinit var readerKey: AsymmetricKey.X509Certified

    lateinit var builtInIssuerTrustManager: ConfigurableTrustManager
    lateinit var userIssuerTrustManager: TrustManager

    lateinit var issuerTrustManager: CompositeTrustManager

    lateinit var builtInReaderTrustManager: ConfigurableTrustManager
    lateinit var userReaderTrustManager: TrustManager

    lateinit var readerTrustManager: CompositeTrustManager


    private lateinit var provisioningModel: ProvisioningModel

    private val credentialOffers = Channel<String>()

    private val mpzPassesToImport = Channel<ByteString>()

    private val urlsToOpen = Channel<String>()

    private val documentsToView = Channel<String>()

    lateinit var provisioningSupport: ProvisioningSupport
        private set

    lateinit var zkSystemRepository: ZkSystemRepository
    private val initLock = Mutex()
    var initialized = false
        private set

    /**
     * The SDK's renderers for the SDK's own transaction types, used when the app's own are off.
     */
    private val defaultTransactionDataRenderers = TransactionDataRendererRepository().apply {
        addDefaultComposeRenderers()
    }

    /**
     * Gets the renderers the consent prompt uses for transaction data.
     *
     * @return the app's renderers if enabled in the settings, otherwise the SDK's renderers for
     *   the SDK's own transaction types. A type with no renderer in either is refused.
     */
    fun getTransactionDataRendererRepository(): TransactionDataRendererRepository =
        if (settingsModel.presentmentUseTransactionDataRenderers.value) testAppTransactionDataRenderers
        else defaultTransactionDataRenderers

    fun getPresentmentSource(): PresentmentSource {
        val useAuth = settingsModel.presentmentRequireAuthentication.value
        val transactionDataRendererRepository = getTransactionDataRendererRepository()
        return SimplePresentmentSource(
            documentStore = documentStore,
            documentTypeRepository = documentTypeRepository,
            zkSystemRepository = zkSystemRepository,
            eventLogger = eventLogger,
            requesterHistory = requesterHistory,
            getFaceMatcherFn = {
                val selected = settingsModel.presentmentFaceMatcher.value
                if (selected == "None") {
                    null
                } else {
                    faceMatcherRepository.all.find { it.displayName == selected }
                        ?: faceMatcherRepository.lookup(selected)
                        ?: faceMatcherRepository.defaultMatcher
                }
            },
            resolveTrustFn = ::resolveTrust,
            transactionDataRendererRepository = transactionDataRendererRepository,
            showConsentPromptFn = if (settingsModel.presentmentShowConsentPrompt.value) {
                { requester, trustedRequesterIdentity, presentmentData, preselectedDocuments, onDocumentsInFocus ->
                    promptModelRequestConsent(
                        requester = requester,
                        trustedRequesterIdentity = trustedRequesterIdentity,
                        presentmentData = presentmentData,
                        preselectedDocuments = preselectedDocuments,
                        onDocumentsInFocus = onDocumentsInFocus,
                        transactionDataRendererRepository = transactionDataRendererRepository,
                        requesterHistory = requesterHistory,
                        consentOptions = ConsentOptions(
                            showRequestInDetails = settingsModel.presentmentShowRequestInDetails.value,
                            platformSpecific = createPlatformConsentOptions(
                                showOnBiometricPrompt = settingsModel.presentmentUseEmbeddedBiometricPrompt.value
                            ),
                        ),
                    )
                }
            } else {
                ::promptModelSilentConsent
            },
            getBadgesFn = ::getBadgesForDocument,
            preferSignatureToKeyAgreement = settingsModel.presentmentPreferSignatureToKeyAgreement.value,
            domainsMdocSignature = TestAppUtils.mdocSignatureDomainsFor(
                useAuth = useAuth,
                preference = settingsModel.presentmentMdocSignaturePreference.value,
            ),
            domainsMdocKeyAgreement = if (useAuth) {
                listOf(TestAppUtils.CREDENTIAL_DOMAIN_MDOC_MAC_USER_AUTH, TestAppUtils.CREDENTIAL_DOMAIN_MDOC_SOFTWARE)
            } else {
                listOf(TestAppUtils.CREDENTIAL_DOMAIN_MDOC_MAC_NO_USER_AUTH, TestAppUtils.CREDENTIAL_DOMAIN_MDOC_SOFTWARE)
            },
            domainsKeylessMdoc = listOf(TestAppUtils.CREDENTIAL_DOMAIN_MDOC_KEYLESS),
            domainsKeylessSdJwt = listOf(TestAppUtils.CREDENTIAL_DOMAIN_SDJWT_KEYLESS),
            domainsKeyBoundSdJwt = if (useAuth) {
                listOf(TestAppUtils.CREDENTIAL_DOMAIN_SDJWT_USER_AUTH, TestAppUtils.CREDENTIAL_DOMAIN_SDJWT_SOFTWARE)
            } else {
                listOf(TestAppUtils.CREDENTIAL_DOMAIN_SDJWT_NO_USER_AUTH, TestAppUtils.CREDENTIAL_DOMAIN_SDJWT_SOFTWARE)
            },
        )
    }

    suspend fun resolveTrust(requester: Requester): TrustedRequesterIdentity? {
        // Pick the first trusted
        for (requesterIdentity in requester.requesterIdentities) {
            val trustMetadata = resolveTrust(requesterIdentity) ?: continue
            return TrustedRequesterIdentity(requesterIdentity, trustMetadata)
        }
        return null
    }

    private suspend fun resolveTrust(requesterIdentity: RequesterIdentity): TrustMetadata? {
        val trustResult = readerTrustManager.verify(requesterIdentity.certChain.certificates)
        if (!trustResult.isTrusted) {
            return null
        }
        val trustPoint = trustResult.trustPoints.firstOrNull() ?: return null
        val trustedRootCert = trustPoint.certificate
        val rootPublicKey = trustedRootCert.publicKey
        // If available, use dynamic metadata in Multipaz X509 extension for a Google account... Since this is
        // TestApp also trust the "Untrusted Devices" CA (production wallets would not want to do that)
        if (rootPublicKey == MULTIPAZ_IDENTITY_READER_CERT_PUBLIC_KEY ||
            rootPublicKey == MULTIPAZ_IDENTITY_READER_CERT_UNTRUSTED_DEVICES_PUBLIC_KEY) {
            val readerCert = requesterIdentity.certChain.certificates.first()
            readerCert.getExtensionValue(OID.X509_EXTENSION_MULTIPAZ_EXTENSION.oid)?.let { extData ->
                MultipazExtension.fromCbor(extData).googleAccount?.let { googleAccount ->
                    if (googleAccount.emailAddress != null && googleAccount.profilePictureUri != null) {
                        val rootSki = trustedRootCert.subjectKeyIdentifier?.toHex().orEmpty()
                        return TrustMetadata(
                            identifier = "${rootSki}_${googleAccount.id}",
                            displayName = googleAccount.emailAddress,
                            displayIconUrl = googleAccount.profilePictureUri,
                            disclaimer = "The email and picture shown are from the requester's Google Account. " +
                                "This information has been verified but may not be their real identity",
                        )
                    }
                }
            }
        }
        return trustPoint.metadata
    }

    suspend fun initialize() {
        initLock.withLock {
            if (initialized) {
                return
            }
            val initFuncs = listOf<Pair<suspend () -> Unit, String>>(
                Pair(TestAppConfiguration::init, "TestAppConfiguration::init"),
                Pair(::settingsInit, "settingsInit"),
                Pair(::eventLoggerInit, "eventLoggerInit"),
                Pair(::platformCryptoInit, "platformCryptoInit"),
                Pair(::platformExternalNfcTagReadersInit, "platformExternalNfcTagReadersInit"),
                Pair(::documentTypeRepositoryInit, "documentTypeRepositoryInit"),
                Pair(::documentStoreInit, "documentStoreInit"),
                Pair(::documentModelInit, "documentModelInit"),
                Pair(::revocationCheckerInit, "revocationCheckerInit"),
                Pair(::keyStorageInit, "keyStorageInit"),
                Pair(::iacaInit, "iacaInit"),
                Pair(::readerRootInit, "readerRootInit"),
                Pair(::readerInit, "readerInit"),
                Pair(::trustManagersInit, "trustManagersInit"),
                Pair(::provisioningModelInit, "provisioningModelInit"),
                Pair(::zkSystemRepositoryInit, "zkSystemRepositoryInit"),
                Pair(::faceMatcherRepositoryInit, "faceMatcherRepositoryInit"),
                Pair(::observeModeInit, "observeModeInit"),
                Pair(::digitalCredentialsInit, "digitalCredentialsInit"),
            )

            val begin = Clock.System.now()
            for ((func, name) in initFuncs) {
                val funcBegin = Clock.System.now()
                func()
                val funcEnd = Clock.System.now()
                Logger.i(TAG, "$name initialization time: ${(funcEnd - funcBegin).inWholeMilliseconds} ms")
            }
            val end = Clock.System.now()
            Logger.i(TAG, "Total application initialization time: ${(end - begin).inWholeMilliseconds} ms")
            initialized = true
        }
    }

    private suspend fun platformCryptoInit() {
        TestAppConfiguration.cryptoInit(settingsModel)
    }

    lateinit var externalNfcReaderStore: ExternalNfcReaderStore

    private suspend fun platformExternalNfcTagReadersInit() {
        externalNfcReaderStore = ExternalNfcReaderStore.create(TestAppConfiguration.storage)
    }

    private suspend fun settingsInit() {
        settingsModel = TestAppSettingsModel.create(TestAppConfiguration.storage)
    }

    private suspend fun documentTypeRepositoryInit() {
        documentTypeRepository = DocumentTypeRepository()
        documentTypeRepository.addKnownTypes()
        documentTypeRepository.addUtopiaTypes()
    }

    private suspend fun documentStoreInit() {
        softwareSecureArea = SoftwareSecureArea.create(Platform.nonBackedUpStorage)
        val secureAreaRepositoryBuilder = SecureAreaRepository.Builder()
            .add(softwareSecureArea)
            .addFactory(CloudSecureArea.IDENTIFIER_PREFIX) { identifier ->
                val queryString = identifier.substring(CloudSecureArea.IDENTIFIER_PREFIX.length + 1)
                val params = queryString.split("&").associate {
                    val parts = it.split("=", ignoreCase = false, limit = 2)
                    parts[0] to parts[1].decodeURLPart()
                }
                val cloudSecureAreaUrl = params["url"]!!
                Logger.i(TAG, "Creating CSA with url $cloudSecureAreaUrl for $identifier")
                CloudSecureArea.create(
                    TestAppConfiguration.storage,
                    identifier,
                    cloudSecureAreaUrl,
                    TestAppConfiguration.httpClientEngineFactory
                )
            }
        val platformSecureArea = Platform.getSecureArea(TestAppConfiguration.storage)
        // It's possible the platform SecureArea _is_ SoftwareSecureArea so avoid duplicates.
        if (platformSecureArea !is SoftwareSecureArea) {
            secureAreaRepositoryBuilder.add(platformSecureArea)
        }
        secureAreaRepository = secureAreaRepositoryBuilder.build()
        documentStore = buildDocumentStore(
            storage = TestAppConfiguration.storage,
            secureAreaRepository = secureAreaRepository,
        ) {
            //setTableSpec(testDocumentTableSpec)
        }
    }

    private suspend fun documentModelInit() {
        documentModel = DocumentModel.create(
            documentStore = documentStore,
            documentTypeRepository = documentTypeRepository,
            badgeFunction = ::getBadgesForDocument
        )
    }

    private suspend fun revocationCheckerInit() {
        revocationChecker = CachingRevocationChecker(
            storage = TestAppConfiguration.storage,
            httpClient = HttpClient(TestAppConfiguration.httpClientEngineFactory)
        )
    }

    // For testing of the badge rendering, always add a badge with the document name
    suspend fun getBadgesForDocument(document: Document): List<DocumentBadge> {
        val displayName = document.displayName ?: "Unknown Document"
        val colorRgb = displayName.hashCode()
        val badge = DocumentBadge(
            text = displayName,
            color = DocumentBadgeColor(
                red = colorRgb.and(0xff),
                green = colorRgb.rotateRight(8).and(0xff),
                blue = colorRgb.rotateRight(16).and(0xff),
            )
        )
        return listOf(badge)
    }

    private suspend fun trustManagersInit() {
        generateTrustManagers()
    }

    private fun getTrustManagerModelFromId(identifier: String): TrustManagerModel {
        return when (identifier) {
            "builtInIssuerTrustManager" -> builtInIssuerTrustManagerModel
            "userIssuerTrustManager" -> userIssuerTrustManagerModel
            "builtInReaderTrustManager" -> builtInReaderTrustManagerModel
            "userReaderTrustManager" -> userReaderTrustManagerModel
            else -> throw IllegalStateException("Unexpected TrustManager id $identifier")
        }
    }


    private suspend fun provisioningModelInit() {
        provisioningModel = createProvisioningModel(promptModel)
        provisioningSupport = ProvisioningSupport(
            storage = TestAppConfiguration.storage,
            secureArea = Platform.getSecureArea(TestAppConfiguration.storage),
        )
        provisioningSupport.init()
    }

    /**
     * Creates a [ProvisioningModel] using [promptModel] for its UI.
     *
     * This is also used for provisioning credentials offered through the W3C Digital Credentials API, which
     * happens in another activity on Android.
     */
    suspend fun createProvisioningModel(promptModel: PromptModel): ProvisioningModel {
        val secureArea = Platform.getSecureArea(TestAppConfiguration.storage)
        return ProvisioningModel(
            documentProvisioningHandler = DocumentProvisioningHandler(
                documentStore = documentStore,
                secureArea = secureArea,
            ),
            httpClient = HttpClient(TestAppConfiguration.httpClientEngineFactory) {
                followRedirects = false
            },
            promptModel = promptModel,
            authorizationSecureArea = secureArea,
            eventLogger = eventLogger
        )
    }

    @OptIn(ExperimentalResourceApi::class)
    private suspend fun zkSystemRepositoryInit() {
        val longfellowSystem = LongfellowZkSystem()
        longfellowSystem.addDefaultCircuits()
        zkSystemRepository = ZkSystemRepository().apply {
            add(longfellowSystem)
        }
    }

    private suspend fun faceMatcherRepositoryInit() {
        faceMatcherRepository = FaceMatcherRepository().apply {
            add(
                FaceNetFaceMatcher(
                    modelBytes = FaceTestData.testModel,
                    config = FaceNetModelConfig.MOBILE_FACENET
                )
            )
            add(
                FaceNetFaceMatcher(
                    modelBytes = FaceTestData.testModel,
                    config = FaceNetModelConfig.MOBILE_FACENET,
                    debug = true
                )
            )
            TestAppConfiguration.getPlatformFaceMatchers().forEach { add(it) }
        }
    }

    private val certsValidFrom = LocalDate.parse("2024-12-01").atStartOfDayIn(TimeZone.UTC)
    private val certsValidUntil = LocalDate.parse("2034-12-01").atStartOfDayIn(TimeZone.UTC)

    private val bundledIacaKey: EcPrivateKey by lazy {
        val iacaKeyPub = EcPublicKey.fromPem(
            """
                    -----BEGIN PUBLIC KEY-----
                    MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE+QDye70m2O0llPXMjVjxVZz3m5k6agT+
                    wih+L79b7jyqUl99sbeUnpxaLD+cmB3HK3twkA7fmVJSobBc+9CDhkh3mx6n+YoH
                    5RulaSWThWBfMyRjsfVODkosHLCDnbPV
                    -----END PUBLIC KEY-----
                """.trimIndent().trim(),
        )
        EcPrivateKey.fromPem(
            """
                    -----BEGIN PRIVATE KEY-----
                    MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCcRuzXW3pW2h9W8pu5
                    /CSR6JSnfnZVATq+408WPoNC3LzXqJEQSMzPsI9U1q+wZ2yhZANiAAT5APJ7vSbY
                    7SWU9cyNWPFVnPebmTpqBP7CKH4vv1vuPKpSX32xt5SenFosP5yYHccre3CQDt+Z
                    UlKhsFz70IOGSHebHqf5igflG6VpJZOFYF8zJGOx9U4OSiwcsIOds9U=
                    -----END PRIVATE KEY-----
                """.trimIndent().trim(),
            iacaKeyPub
        )
    }

    private val bundledReaderRootKey: EcPrivateKey by lazy {
        val readerRootKeyPub = EcPublicKey.fromPem(
            """
                    -----BEGIN PUBLIC KEY-----
                    MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE+QDye70m2O0llPXMjVjxVZz3m5k6agT+
                    wih+L79b7jyqUl99sbeUnpxaLD+cmB3HK3twkA7fmVJSobBc+9CDhkh3mx6n+YoH
                    5RulaSWThWBfMyRjsfVODkosHLCDnbPV
                    -----END PUBLIC KEY-----
                """.trimIndent().trim(),
        )
        EcPrivateKey.fromPem(
            """
                    -----BEGIN PRIVATE KEY-----
                    MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCcRuzXW3pW2h9W8pu5
                    /CSR6JSnfnZVATq+408WPoNC3LzXqJEQSMzPsI9U1q+wZ2yhZANiAAT5APJ7vSbY
                    7SWU9cyNWPFVnPebmTpqBP7CKH4vv1vuPKpSX32xt5SenFosP5yYHccre3CQDt+Z
                    UlKhsFz70IOGSHebHqf5igflG6VpJZOFYF8zJGOx9U4OSiwcsIOds9U=
                    -----END PRIVATE KEY-----
                """.trimIndent().trim(),
            readerRootKeyPub
        )
    }

    private lateinit var keyStorage: StorageTable

    private suspend fun keyStorageInit() {
        keyStorage = TestAppConfiguration.storage.getTable(
            StorageTableSpec(
                name = "TestAppKeys",
                supportPartitions = false,
                supportExpiration = false
            )
        )
    }

    private suspend fun iacaInit() {
        val iacaPrivateKey = keyStorage.get("iacaKey")?.let { EcPrivateKey.fromDataItem(Cbor.decode(it.toByteArray())) }
            ?: run {
                keyStorage.insert("iacaKey", ByteString(Cbor.encode(bundledIacaKey.toDataItem())))
                bundledIacaKey
            }
        val iacaCert = keyStorage.get("iacaCert")?.let { X509Cert.fromDataItem(Cbor.decode(it.toByteArray())) }
            ?: run {
                val bundledIacaCert = MdocUtil.generateIacaCertificate(
                    iacaKey = AsymmetricKey.anonymous(iacaPrivateKey),
                    subject = X500Name.fromName("C=US,CN=OWF Multipaz TEST IACA"),
                    serial = ASN1Integer.fromRandom(numBits = 128),
                    validFrom = certsValidFrom,
                    validUntil = certsValidUntil,
                    issuerAltNameUrl = "https://github.com/openwallet-foundation-labs/identity-credential",
                    crlUrl = "https://github.com/openwallet-foundation-labs/identity-credential/crl"
                )
                keyStorage.insert("iacaCert", ByteString(Cbor.encode(bundledIacaCert.toDataItem())))
                bundledIacaCert
            }
        iacaKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(iacaCert)),
            privateKey = iacaPrivateKey
        )

        val iacaPrivateKeyPq = keyStorage.get("iacaKeyPq")?.let {
            MlDsaPrivateKey.fromDataItem(Cbor.decode(it.toByteArray()))
        } ?: run {
            keyStorage.insert(
                "iacaKeyPq",
                ByteString(Cbor.encode(TestAppBundledIacas.iacaPrivateKeyPq.toDataItem()))
            )
            TestAppBundledIacas.iacaPrivateKeyPq
        }
        val iacaCertPq = keyStorage.get("iacaCertPq")?.let {
            X509Cert.fromDataItem(Cbor.decode(it.toByteArray()))
        } ?: run {
            keyStorage.insert(
                "iacaCertPq",
                ByteString(Cbor.encode(TestAppBundledIacas.iacaCertPq.toDataItem()))
            )
            TestAppBundledIacas.iacaCertPq
        }
        iacaKeyPq = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(iacaCertPq)),
            privateKey = iacaPrivateKeyPq,
            algorithm = iacaPrivateKeyPq.algorithm,
        )

        val iacaPrivateKeyPqt = keyStorage.get("iacaKeyPqt")?.let {
            HybridPrivateKey.fromDataItem(Cbor.decode(it.toByteArray()))
        } ?: run {
            keyStorage.insert(
                "iacaKeyPqt",
                ByteString(Cbor.encode(TestAppBundledIacas.iacaPrivateKeyPqt.toDataItem()))
            )
            TestAppBundledIacas.iacaPrivateKeyPqt
        }
        val iacaCertPqt = keyStorage.get("iacaCertPqt")?.let {
            X509Cert.fromDataItem(Cbor.decode(it.toByteArray()))
        } ?: run {
            keyStorage.insert(
                "iacaCertPqt",
                ByteString(Cbor.encode(TestAppBundledIacas.iacaCertPqt.toDataItem()))
            )
            TestAppBundledIacas.iacaCertPqt
        }
        iacaKeyPqt = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(iacaCertPqt)),
            privateKey = iacaPrivateKeyPqt,
            algorithm = iacaPrivateKeyPqt.algorithm,
        )
    }

    private suspend fun readerRootInit() {
        val readerRootPrivateKey = keyStorage.get("readerRootKey")?.let { EcPrivateKey.fromDataItem(Cbor.decode(it.toByteArray())) }
            ?: run {
                keyStorage.insert("readerRootKey", ByteString(Cbor.encode(bundledReaderRootKey.toDataItem())))
                bundledReaderRootKey
            }
        val readerRootCert = keyStorage.get("readerRootCert")?.let { X509Cert.fromDataItem(Cbor.decode(it.toByteArray())) }
            ?: run {
                val bundledReaderRootCert = MdocUtil.generateReaderRootCertificate(
                    readerRootKey = AsymmetricKey.anonymous(bundledReaderRootKey),
                    subject = X500Name.fromName("CN=OWF Multipaz TestApp Reader Root"),
                    serial = ASN1Integer.fromRandom(numBits = 128),
                    validFrom = certsValidFrom,
                    validUntil = certsValidUntil,
                    crlUrl = "https://github.com/openwallet-foundation-labs/identity-credential/crl"
                )
                keyStorage.insert("readerRootCert", ByteString(Cbor.encode(bundledReaderRootCert.toDataItem())))
                bundledReaderRootCert
            }
        readerRootKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(readerRootCert)),
            privateKey = readerRootPrivateKey
        )
    }

    private suspend fun readerInit() {
        val readerPrivateKey = keyStorage.get("readerKey")?.let { EcPrivateKey.fromDataItem(Cbor.decode(it.toByteArray())) }
            ?: run {
                val key = Crypto.createEcPrivateKey(EcCurve.P256)
                keyStorage.insert("readerKey", ByteString(Cbor.encode(key.toDataItem())))
                key
            }
        val readerCert = keyStorage.get("readerCert")?.let {
            X509Cert.fromDataItem(Cbor.decode(it.toByteArray())) }
            ?: run {
                val cert = MdocUtil.generateReaderCertificate(
                    readerRootKey = readerRootKey,
                    readerKey = readerPrivateKey.publicKey,
                    subject = X500Name.fromName("CN=OWF Multipaz TestApp Reader Cert"),
                    dnsName = null,
                    serial = ASN1Integer.fromRandom(numBits = 128),
                    validFrom = certsValidFrom,
                    validUntil = certsValidUntil,
                )
                keyStorage.insert("readerCert", ByteString(Cbor.encode(cert.toDataItem())))
                cert
            }
        readerKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(readerCert) + readerRootKey.certChain.certificates),
            privateKey = readerPrivateKey
        )
    }

    @OptIn(ExperimentalResourceApi::class)
    private suspend fun generateTrustManagers() {
        builtInIssuerTrustManager = ConfigurableTrustManager(
            identifier = "builtInIssuerTrustManager",
            entries = buildList {
                var idCount = 0
                add(TrustEntryX509Cert(
                    identifier = "${idCount++}",
                    metadata = TrustMetadata(
                        displayName = "OWF Multipaz TestApp Issuer",
                        displayIconUrl = "https://www.multipaz.org/multipaz-logo-200x200.png",
                    ),
                    certificate = iacaKey.certChain.certificates.first()
                ))
                add(TrustEntryX509Cert(
                    identifier = "${idCount++}",
                    metadata = TrustMetadata(
                        displayName = "OWF Multipaz TestApp Issuer (PQ)",
                        displayIconUrl = "https://www.multipaz.org/multipaz-logo-200x200.png",
                    ),
                    certificate = iacaKeyPq.certChain.certificates.first()
                ))
                add(TrustEntryX509Cert(
                    identifier = "${idCount++}",
                    metadata = TrustMetadata(
                        displayName = "OWF Multipaz TestApp Issuer (PQ/T)",
                        displayIconUrl = "https://www.multipaz.org/multipaz-logo-200x200.png",
                    ),
                    certificate = iacaKeyPqt.certChain.certificates.first()
                ))
                add(TrustEntryX509Cert(
                    identifier = "${idCount++}",
                    metadata = TrustMetadata(
                        displayName = "issuer.multipaz.org",
                        displayIconUrl = "https://www.multipaz.org/multipaz-logo-200x200.png",
                    ),
                    certificate = X509Cert.fromPem(
                        """
                    -----BEGIN CERTIFICATE-----
                    MIICvTCCAkKgAwIBAgIQGae+XGbhr63RY7K+8qcoGTAKBggqhkjOPQQDAzBOMT8wPQYDVQQDDDZP
                    cGVuSUQ0VkNJIFJvb3QgYXQgaHR0cHM6Ly9pc3N1ZXIubXVsdGlwYXoub3JnL3JlY29yZHMxCzAJ
                    BgNVBAYMAlVTMB4XDTI2MDEwNTE2MTkxMVoXDTQxMDEwMTE2MTkxMVowTjE/MD0GA1UEAww2T3Bl
                    bklENFZDSSBSb290IGF0IGh0dHBzOi8vaXNzdWVyLm11bHRpcGF6Lm9yZy9yZWNvcmRzMQswCQYD
                    VQQGDAJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABJdqwFT75XRwnTtjNrLC0Nxr2Sig+3eAJcCq
                    hBpf7+/G8JEmH4Qm3RmJCs/x7gG3HRK3i4EF6vpuUdjD9W8r9SpTDeB5HEEFwCBVAGjxXpjHjWgu
                    QPz0hSNL3kxmLV/TeqOB5DCB4TAOBgNVHQ8BAf8EBAMCAQYwEgYDVR0TAQH/BAgwBgEB/wIBADAu
                    BgNVHRIEJzAlhiNodHRwczovL2lzc3Vlci5tdWx0aXBhei5vcmcvcmVjb3JkczBLBgNVHR8ERDBC
                    MECgPqA8hjpodHRwczovL2lzc3Vlci5tdWx0aXBhei5vcmcvcmVjb3Jkcy9jcmwvY3JlZGVudGlh
                    bF9zaWduaW5nMB0GA1UdDgQWBBQhFDa78rDnSUTQYRLvyQ4q0NDQuzAfBgNVHSMEGDAWgBQhFDa7
                    8rDnSUTQYRLvyQ4q0NDQuzAKBggqhkjOPQQDAwNpADBmAjEAx0yXAeGEGk6fILMjGhgWurcO8+SG
                    XNtN+LxjJ44Smvrzso1TRsMuNYrFEM5+TJkUAjEAhr/sIbjOVBifcjZYMyNHitwgCJyY+40MstjX
                    u/YcDSz6dBNZ5mAillH9vpjOP2uZ
                    -----END CERTIFICATE-----
                """.trimIndent()
                    )
                ))
                add(TrustEntryX509Cert(
                    identifier = "${idCount++}",
                    metadata = TrustMetadata(displayName = "OWF Multipaz TestApp Issuer"),
                    certificate = iacaKey.certChain.certificates.first()
                ))
            }
        )

        userIssuerTrustManager = TrustManager(
            storage = TestAppConfiguration.storage,
            identifier = "userIssuerTrustManager"
        )
        issuerTrustManager = CompositeTrustManager(
            trustManagers = listOf(builtInIssuerTrustManager, userIssuerTrustManager),
            identifier = "issuers"
        )

        builtInReaderTrustManager = ConfigurableTrustManager(
            identifier = "builtInReaderTrustManager",
            entries = buildList {
                var idCount = 0
                add(TrustEntryX509Cert(
                    identifier = "${idCount++}",
                    metadata = TrustMetadata(
                        displayName = "Multipaz TestApp",
                        displayIcon = ByteString(Res.readBytes("files/utopia-marketplace.png")),
                        privacyPolicyUrl = "https://apps.multipaz.org"
                    ),
                    certificate = readerRootKey.certChain.certificates.first(),
                ))
                // This is for https://verifier.multipaz.org website.
                add(TrustEntryX509Cert(
                    identifier = "${idCount++}",
                    metadata = TrustMetadata(
                        displayName = "Multipaz Verifier",
                        displayIconUrl = "https://www.multipaz.org/multipaz-logo-200x200.png",
                        privacyPolicyUrl = "https://apps.multipaz.org"
                    ),
                    certificate = X509Cert.fromPem(
                        """
                    -----BEGIN CERTIFICATE-----
                    MIICaTCCAe+gAwIBAgIQtzUvFDCKLUBWQAZ4UnCw5zAKBggqhkjOPQQDAzA3MQswCQYDVQQGDAJV
                    UzEoMCYGA1UEAwwfdmVyaWZpZXIubXVsdGlwYXoub3JnIFJlYWRlciBDQTAeFw0yNTA2MTkyMjE2
                    MzJaFw0zMDA2MTkyMjE2MzJaMDcxCzAJBgNVBAYMAlVTMSgwJgYDVQQDDB92ZXJpZmllci5tdWx0
                    aXBhei5vcmcgUmVhZGVyIENBMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEa6oCzC8rfHfwVOmQf83W
                    yHEQFE8HrLK+NxsufJDrSFgMXjhRvPt3fIjlMyRAaf94Y25Ux9tXg+28EzzB/xG7q8P/FQ9nOSJk
                    w4cQJVdD/ufN599uVdfp1URdG95Vncuoo4G/MIG8MA4GA1UdDwEB/wQEAwIBBjASBgNVHRMBAf8E
                    CDAGAQH/AgEAMFYGA1UdHwRPME0wS6BJoEeGRWh0dHBzOi8vZ2l0aHViLmNvbS9vcGVud2FsbGV0
                    LWZvdW5kYXRpb24tbGFicy9pZGVudGl0eS1jcmVkZW50aWFsL2NybDAdBgNVHQ4EFgQUsYQ5hS9K
                    buq/6mKtvFHQgfdIhykwHwYDVR0jBBgwFoAUsYQ5hS9Kbuq/6mKtvFHQgfdIhykwCgYIKoZIzj0E
                    AwMDaAAwZQIwKh87sK/cMbzuc9PFvyiSRedr2RoP0fuFK0X8ddOpi6hEMOapHL/Gs/QByROCpDpk
                    AjEA2yLSJDZEu1GI8uChAsDBZwJPtv5KHUjq1Vpok69SNn+zzb1mNpqmiey+tchPBjZm
                    -----END CERTIFICATE-----
                """.trimIndent()
                    ),
                ))
                // This is for Multipaz Identity Reader app from https://apps.multipaz.org on devices in
                // the GREEN boot state.
                add(TrustEntryX509Cert(
                    identifier = "${idCount++}",
                    metadata = TrustMetadata(
                        displayName = "Multipaz Identity Reader",
                        displayIcon = ByteString(Res.readBytes("drawable/mpz_identity_reader.webp")),
                        privacyPolicyUrl = "https://apps.multipaz.org"
                    ),
                    certificate = MULTIPAZ_IDENTITY_READER_CERT,
                ))
                // This is for Multipaz Identity Reader either compiled locally or the APK from https://apps.multipaz.org
                // but running on a device that isn't in the GREEN boot state.
                add(TrustEntryX509Cert(
                    identifier = "${idCount++}",
                    metadata = TrustMetadata(
                        displayName = "Multipaz Identity Reader (Untrusted Devices)",
                        displayIcon = ByteString(Res.readBytes("drawable/mpz_identity_reader.webp")),
                        privacyPolicyUrl = "https://apps.multipaz.org"
                    ),
                    certificate = MULTIPAZ_IDENTITY_READER_CERT_UNTRUSTED_DEVICES,
                ))
                // "secondary" verifier identity for multisigned request testing
                add(TrustEntryX509Cert(
                    identifier = "Secondary Verifier Identity",
                    metadata = TrustMetadata(
                        displayName = "Secondary Verifier Identity",
                        privacyPolicyUrl = "https://apps.multipaz.org"
                    ),
                    certificate = X509Cert.fromPem("""
                        -----BEGIN CERTIFICATE-----
                        MIICDTCCAZOgAwIBAgIQMCloGIxTSblptvBQkKLg7zAKBggqhkjOPQQDAzAZMRcwFQYDVQQDDA5z
                        ZWNvbmRhcnkgcm9vdDAeFw0yNjA2MjIwMjMzMjVaFw0zMTA2MjIwMjMzMjVaMBkxFzAVBgNVBAMM
                        DnNlY29uZGFyeSByb290MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAESXo1mV/8EwV2azIIJt12vO4s
                        9QUa5sGr1k0C9Or/0063S92gjzQWRsqs6MgO4DfxA/C4alEPnUZ0Nl0ylWXsVISY1oiWZCIzLz+4
                        Trdt95RtZDis2pTJxvqIDSBmoShbo4GfMIGcMA4GA1UdDwEB/wQEAwIBBjASBgNVHRMBAf8ECDAG
                        AQH/AgEAMDYGA1UdHwQvMC0wK6ApoCeGJWh0dHBzOi8vcmVhZGVyLWNhLmV4YW1wbGUuY29tL2Ny
                        bC5jcmwwHQYDVR0OBBYEFFUcUqsC/ET2XyVpb0NO9e7RxDYaMB8GA1UdIwQYMBaAFFUcUqsC/ET2
                        XyVpb0NO9e7RxDYaMAoGCCqGSM49BAMDA2gAMGUCMQClOf4ArIb5uNM353fjt5XMl5UlNlGDoywj
                        c7Suz6E9PHlLsWGtqO3xDHaJGWBcd5UCMHGzTCI4qATnnFUoq6d5yDIewrUpl2NkhGbXqJvXJ9fB
                        F7h0WtDmwDVbFBdororOhg==
                        -----END CERTIFICATE-----
                    """.trimIndent())
                ))
                // Some reader identities from the Multipaz Identity Reader as distributed from apps.multipaz.org
                for ((displayName: String, displayIcon: ByteString?, cert: X509Cert) in listOf(
                    Triple(
                        "Utopia Brewing Company",
                        "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAAAXNSR0IB2cksfwAAAARnQU1BAACxjwv8YQUAAAAgY0hSTQAAeiYAAICEAAD6AAAAgOgAAHUwAADqYAAAOpgAABdwnLpRPAAAAAZiS0dEAAAAAAAA-UO7fwAAAAlwSFlzAAAuIwAALiMBeKU_dgAAAAd0SU1FB-kHGBUYJH7nXpkAABOZSURBVHjavZt5dJTlvcc_zzv7mmXIhCQYIAiIIiKyt1KLdcPtKi703rb2VL22t0W62HrusafLbe05VtvqvfZaq1dblyouLRY3RLEKYiAsIiIkAULIMkkmmSwzmf19n_vHvDOTSSbJJGDfnJyTycw87_P8nt_v-_v-vr_nFQCB9vrlwL1CiM8BFikln8UlhADgdIwvBEiZGnOC48WAD4B7Sivn1gp98dsAG5_hlV58XgMICVJMeLxTNGQEWG0E7k0v_jQMOuo15rgTXPxp8iIbcK8ItNdHActnbYAc12XsHR8-j4mHjgQKMmpMSS9-6M2GuuupuHr-nWPcxY_2uuB5FT59i_JPdfUJGnLozqfHzbdBOa_FxO6vfJaLOB3GlFKOaoi885X6b4GXcfgNT8X9T9ei03MYLfbH3iAxUQ8YCTajGSHtfqdqpBELmmRoTOS9MQwgxrVseuC0C55qiKTHUrU44cE-QEtlhlGMlM_wk92E4d9TRtud4Tc9nbgg0RgMdvPuU7_lrYfupLXxYDY9TiAUT4cnTBgETy0EJFKoNB2q482H1lNUVsH8K77Brqd_Qu3mZ0hEQ0ihjQC8UUMnD1cYbw3D_y8C7UdkOgwKJULZz8nCQUdI4tEQ-976K76P3-T867_PjHOWANDX3cqujY-gJuIsX7eeUu80pBQIJcUZhBB6epMglbyAmfXckURrrHWJgO-IzOKnUhjSiiHINS6PlyAkXScbqd34IMVVs1lyzS1YnSUIqUOQkGjJOJ_s2EL9lj8wb816zl5xMUIYdY9TQGipG0sxIlRzd1ibUDYQgfZ6mRpDFB4KYgh2D1-8yE3EWjLOoZ1v0_DOY5yz5jvMXfJFFMWIRNPfT6AYTSnjKxJfUz27Nz6Es_xMllz7VZzFUzKG0v20INcv2JsD7fVyeM49tZpAZow0EOig9sVHkckIy2--k-KyaSkvRgUkxz7eReP2V7n4tnswWeyp-wLxSIg9bzxP6_4tLLn5bmaesygVEoiCwTA7_7HD1Hi6mODQGASVhn07-eiV_-bMC9ex4AtrMJrtWdwQ0N1-nIYdr9HfspvGj3cy-7yVmCx2AMw2Jyuu-wbNc85jz0sP0Hn0Cs6_5DrMNhcgdUMUCsRiHA_w1Q9JwQWAmtB0t8_nepJ4tJ-6116g5_huFq_dwLTZ5wKQTMSRUsNoshAd7Gfzr2_Hs2QtdqcD3773mLviMs5eeQlSShLRCGabEwSEAp3sfOkx4v2dLL1pA2XTpgPKBI0wRhrMulUKrBDaiIJiaOpLAeXIGwsFfE2f8uZDdyFkgsvX_45pZy7I3sho1EFMxdd0CLN3PuZ4P_7aTXjOWkZP21FCvX5A6p_VQJO4SrxccuuPqFlxJe8-sp4D725GUxM6Z5CTKoDygKDIEJRcYioQKCNAJ_1aIhFIEokIH23bTOvul1lwzQZmnbcCIYwZjwn1d2N3lSCEQmdzAztefpSqJVfQ_NZjWOnHOP8mTEYDDjXEypv-A0UoBPt7cBVNycxHAt1tTdS99AhGm5vF191KsWeq7g2cmgFGoKaO5OndzsWE3DDp87dQ-8LvUUxmVtz4LdyeCn3Oeq5Mpy89TPa-83cSMknH7s1UrriBzpZmXIQwFk3F39HJtbd_F8Vgzs5HSwGLEKk9T8Si7NvyAq11mzj_hv9kxvwLECgFk7Ph6VPJWwRJoRMOkVdpSXlKksO1W3nn4fWcsXAVX7r1Hlyl5dm0KDQQEOzrydy0P9CJarbSuucfEG6j23cSzxkz8TfspmP3M5TOPJOWxkOZiQ70-pEZApRSU0xmC0uv_gpLv_IzPtr0P2zf-CjxWFA39MSLqdwQyIP-ue-l3o8M9lG36U-Euo6y-Ib1eKbVEOzpRqINM5mguKwi86p-9zYOb32CypU30XbiJMWmBKGWjyhaeDXxSAQZOI4CXHz7T3OMH49FGezvQU2GMRjMlEydAVIyOBBg96anCLY3sPzffkhZVc3Y4ZCHtCljFjtDSE3GckLS03aCsP8Yl3z7Psqq5zLQ7cM71UZllZvKSjcVVW4qqlxYTIPEoyEdJAXBbh9EuvHteI7KGTPoOlKLGvYRDgWRgROEW2oZ8DUi1WRmCp3NB4mFTlBeYaNquoeSMgudzXuRUsPhLuWir66n9MwLaPukroDCeqRaYhw75-sZUg4ri5EYnSWYranc7vf38uHT_4WUgotuvYvtzz1BMtpDNDzIhbf9mvKpTno7WkiqcaZ9_su0732L9vefpnr1vyIUhfCJw_SfrKNy8fWYbE6aDu1l1oLlIMBgNuJwO-np6sDudGGyWojGIqhqEqPRjEDBXjwFLREdn_tn6ogsjhnHVVXlyFyPGMrKBOFQGDXoQyAJ-HzEOz5m2oVf5tjuLUSjCYQQqKpGR91GqlfdQtWyK4lFkxjVCMEOH-ayCmZM_yqK0cyJrY9gX_PDtN-BNOJrbqenw4cmJUJAdyCE23MWNrsTq9WiA6QcUSSN3n8QYzPB7OKVvLaRMpf2CqMh5VxCEEwYCEVVmnduAk0vawGzzYKKCUVROL7t_5h75fdo3PIoqFFmXHwHTR9sYvrSy0hIK1anE6SWqdbr64_je__PGAwGkppKQpUMJm0c_vgg6390V5p-FsAJlRHCS8GqcFYgUbK1kD6W1e5AlRKTu5r9rz2Pzarg9NaQjEewWMwgVY7v3cGsL34FYTLhnvF5uo5_ipaMAJIT7z1L9ZJLifQHmHPFLTQd2AGaCkAorNL2yX5UTZJUJaqmYTBYuezqq1mweDGJRELfMKXgFDgpA0i0LCiK3BTpcDnRVEki2o8zdhwDEk1ViSclRUUlgIK1yMvRd__CoL-DWStX4z_yDzA58Z57KSI5gM3txu7x0vDm08ikBkYTAIkk4P8o65QyxViFQPeSVGIWaHnCdXz5TMmJDzE-isp0Th5yFbndhGMqQhE6BxIkgj6Swo3D6SAaCRHsaqZm1U0YrFbMdjsIC1IaMLtK0DSJ1V1CIhFjxqobcZR66Dx5VK_ttSGZSyKkXgxJ8Hf6URSdYgtl1NJgLIlNGdqfkzK10ymio2X-TlPkDAWWuZTZbLUQSQoSoQAm93QwlZCI9OIsn4UQAovNQaC5nt4TDQhM1D19P3O-tA6DfQpgoPqiW2h8_00G29tIhAdp3v0yruJSXQgZQlw0kFKgJeM8fP_9LFm5AqfTSV7Az_ykBFdNZv-TvxwWkmQ8RkdTw3B9FoFACrA6nHirZjJ15hw8lRuQusnD4Qg1S9bgsBkwWW0kYlE0NUlfWEPVUsaavepaPn7-xwjFQMXC1Rzb-hRzr7gdT1UFBzdvxOQoxeGtpP3DZ6m-YB12V4leRSaxGI0ppJdgwsRgLMkdGzbgsKfK47lLv4CiG6qvp5OBHn-GPcoc6i4pKa_CXeTJYwApMBpNlJ8xPY8tU6nDYDSABLPFjtlizxhH0zSSwkl_REIEJBYkFjAZScTjmMxmpp-9iJPzrqL38GY0bTnTll1Hy8E9KCzDbHfjnHoGrR88g7GohvMuWau7tSAYDLHwa79CSjUzk3A4QmhgAIfNBQjsjqKMSuVwu7HZbEMMMLQpCUarPSctZoqh8Vu6clTZS6RjEC03lQqJ1LKfSySi1Ndtp6t-D1Nmn8vsRRdisjhoP3qAxu2v466oYd7nL8dVPCUzejwWIxaLjchIDqczJZUxFLuymuGY5xGGendBBshDE8KDIQYG-rHb7bjdxSAEgR4_8Xg8x-KKwUhZuZd4PEFz03E0CRWV5bjdboRiwNfaBkKgCFBMJkpLPRgUhU6fD4Ap3jIMigGEoNvfhVAMeDyeLKeXMlswC3SjjK8GTzgNDidDg4MhfnH7tbS3taXlTxobGmk92cz777zNY7-5j2gsyvb33qWtpYWH7_sVFouZ4mI3zz_5Z_bu3gtobNn8Cs_84fdEY1H21u7ioV_8F4ODQba98TrPP_6HIYuR_P2FjfzktpsJDvTr3qYhgYa696j_8C2kLKw3MLoBhFZQp04IidVqJSnB7rDr4SooKnIx-6yzKK-qxOZyMaNmFldeew2_v_fnrFl7A9Nn1lBRUcnNX_86T_7ye_ja2ynxTKHU62X6zDO57Kqr6Gg6zIF9-ykqKcZdXIKiGFKldF8_8xctoqx6Lgf27c_ZjUion0gomCXnE2jcGHPjWoyp86cGzvRRMCpiCCUUOiWVekimxjrZ3Ex_60HKvN4sbyh2U1I1h8ZDR1AURT80oYGUaKqGQckSLSFT27Svro6Vq1ahaZJX_vw4S1csw2yyZmu8PDJeIQq3klsppoWQ_I1JKbWcllWqOFFywCHN_YUOwYpiQKQnkO73I1BViUHXCcP9vRxtaGTTCy9y5sKlnHf-ogzmSpECwrod77P19S243C7UeISGI_VDdEEJBbTC8nmGklc-FjLj1jmF8RC0NZlNoNgIh6MZo4RCIcwmU85w06qrKaleSIevIyuj9fbR19XC3LPPQmoaisGExWph1cUX8a27foTN7hjSeJEcPnyYr33zDlZfupq2lhaMBoW3N2_WNyU9ZTmpPmZ-EBzWf5NS5rbCkFitNq7_5t28-MRjHDr4CXV1ewgPDuJ0F-H3dxMMdBONRrGYLXzzxz_l9Ree48inn3KyuZnnnvwTd_7qITxeL_6uLsLhMFMrKvB4ynRU1wh0Bwj4_fT29rDznbcp807Fbndy2ZqruOPHv-Ro7d_Zu7suHXXZ8jnPCZOxQLHgNJiO_7TbDQb7sDld9Pi7GegfwOlyUV5RmUqH3X60ZJzi0lKMRnNKzIxH8bW1o6oqU6sqsdsdSAk9_i40qeKZ4k2lO_3q9vvRNBWH00lkcJApXm-qnBUQjUQIBQcwmU0UFZewb-vfEGqChZeuG1USG617VHg1KFNUVKAQDvbxxoN38d7zj-NyOpg1ezblU3U1WGqUekpJhPsI9nYDKu3HDjE40EtlVQVWo0SqSQKd7fT3dGC3GXE6bPT7fbQ3HQZUOk42IpNhvOXlxIK9mA2aLsCnYt1qtTKlzIvb7ebQzm0ce-8p3FOrJ3TuKO0NE-YBUkrsrhIu33AfajLBq7_9Aa3HjugAqWUwqbezha7WoyiKQk_rUfo6WtFUlV5_OyaTAdDwHTvAsY92YrHa6PO3Y7akCE-g9SjdrU0Ig4H2piMIZeQ0w8E-tj39MA3b_8qq2-9n1nkrxxREpRxZCAEY7v7Bd36WSYEToIJmi4MZ5y5GM9moffbnJBUX3ukz9bwtGegLYHE4cZWUoakaUkgcxVOIhAawO4twl5QRi0Sw2JyUlJ9BeDBIUk1SVOIlHo9jNJsp9pSjauAq9mDU9QEh4MThj3j_iZ_hmTGPC9dtoNhTOT4AZjiOGOV8gJxkf0VIAh0n2bnxf0ExsPzGO_CUn5GZbLrjK4bUJKnSQsvSdylySIzUP5jtU6SmHouG2PvWJjoOvMmi6zfoByyUvClwZC2g8xeZzwDyFE99CUkiHmbf1ldo2v4si9bezewLViCEYYhcJzI1lZQqyUQMg8FAsC9AkcdLMpHAaLLknMBIExkhoKutmR3P_g6Hp5LP3XAbdveUUduCYx6XGUb0CswChYWIFBodTfV8-OwDuKrOZsX1t-AoKqX9-BHUZAKJxrSas1GMCtv_-ieqZs0h2NODJiQ185dR5K2io6meRCIOUmPq9NkYTWYOvPcG9VsfY-G132XO4lUIxTTmbLK9zpx6eNgadK5TWDksh_T7xhfNwqFe9rz6HD2Nu1h04_epPmt-SkwVKVdPJuNs-ePPifYcw2AwoSgGln35HrzVc1LiCxKhQF93B3V_e5L4YIClN3yLKZU1BR4qHELa0jL4CIqfxwCj8uY8B5TGNJbudo37P2Dvi79h5oq1XHDZWowWK4reWPG3nmDHX35HPNDIvCu-zYIvXIWQSkbCajpYx96XHqB66bVccOlaDEZrphdR2NE9mT3KI4V-xEbkyhpC5PeAXBExP3iMbXmR8biBng4-fOlxwv1drFh3J-Vn1GREFjURIxzsx11armOEIBLqZddrz9F3fA9LbvwulbPmp3QnOdkQHX3-oxpgYvEvc4-OiZSnSL2LA4KkGuWT7VtofPuPzLv8O8xbeXGqSBp28tN3ooG6Fx7EWTmHZdfcgt1VWrjLT_KUwOQUoTHdf6g4L7LWF9DVcpTdGx_E7C5n6fW3UuSZihCQTMTYv-1VTtY-z_n_8n1qFqwAYRi1wjtdi5-UAQo6QSY0kMqIz0ohiUVC7H1jI23732TxjT-kuLycXS8_jlAEy9feQXHZtEys_zOO7Z9mAxSYLlFpqT9A3cYHQO1j9up_55wL16AYTAgpChQ0CzgcJv_ZIVAA8KQ9REoIDXQT7uvDO312CgTl-G6ebwPG7gSfbgNMgBOMNUbOfEV28fl3PyvDpTq82uSp-zAvVSa9uwUvVht5fkcKvU7IHBUeR8zU9X6p77Qc_7mBMcc6NVlcTMxbRiu0pBhxWOFUTqjmLFoUPpZxUh4whv6ea3k5IaOd6sMZme9N4OsKqWdpR1VO8u7caLsmmOTi5dj3LMi1J3XFFFIPEk9gN8SoL3NPc-sSe0FgJQrEkvyqzilcHyjAPaQeJC5YVs5xeUTOQ1WnnahkZF_dmJO5R_78GgHuUUor59YCq0k9QR4rqMTMIy7mW_zpMEhqDDE5EM4J26zb62tdXVo5t_b_AdFN7yyheCI4AAAAAElFTkSuQmCC".fromBase64Url().let { ByteString(it) },
                        "MIICRTCCAcugAwIBAgIQJGQ57Z_GIpsZ1bBj_H9w-TAKBggqhkjOPQQDAzA1MQswCQYDVQQGDAJVVDEmMCQGA1UEAwwdVXRvcGlhIEJyZXdlcnkgVEVTVCBSZWFkZXIgQ0EwHhcNMjUwNzI0MjAzMTUxWhcNMzAwNzI0MjAzMTUxWjA1MQswCQYDVQQGDAJVVDEmMCQGA1UEAwwdVXRvcGlhIEJyZXdlcnkgVEVTVCBSZWFkZXIgQ0EwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAATxQFn8bIEIaMONgvtN3ndBNB6piOwHo8XF1vj7Lpd77w-wmdWD60Ia8nHh7z4LmdxbxcgtODb5oDehnW8kR4lR0Pw0V5iUMJRiVb0AsZSOk-WKdfS847NlT0Ip5B608WqjgZ8wgZwwDgYDVR0PAQH_BAQDAgEGMBIGA1UdEwEB_wQIMAYBAf8CAQAwNgYDVR0fBC8wLTAroCmgJ4YlaHR0cHM6Ly9yZWFkZXItY2EuZXhhbXBsZS5jb20vY3JsLmNybDAdBgNVHQ4EFgQUddH-bvOvKZEFSkMWS8ncN1LvXdswHwYDVR0jBBgwFoAUddH-bvOvKZEFSkMWS8ncN1LvXdswCgYIKoZIzj0EAwMDaAAwZQIxAOCgXroeWZOkvMcZHn9hijZesYMTC-3yWZGS39ieBRupLjTalHoy6CDZlE_H9CYAbQIwZa-iyQpLzghYOCiXkhRtoe8V8XCP8JwxuQblWQYdNWGohOeLowR3punD3UcJTAPS".fromBase64Url().let { X509Cert(ByteString(it)) },
                    ),
                    Triple(
                        "Utopia Plumbing Company",
                        "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAAAXNSR0IB2cksfwAAAARnQU1BAACxjwv8YQUAAAAgY0hSTQAAeiYAAICEAAD6AAAAgOgAAHUwAADqYAAAOpgAABdwnLpRPAAAAAZiS0dEAAAAAAAA-UO7fwAAAAlwSFlzAAALEwAACxMBAJqcGAAAAAd0SU1FB-kHGBUjMFiPZdwAABswSURBVHjarZt7kGVXdd5_a59z7vv2-90z3TOjkeTR6C2BZISewRYvBygSoIxtqMJlIARSEFKOY8c25aSwYyCOsYmxDSmDTTAUtrEDoTACSQZDJCHQICHNaGY0PU91T3dPP-7znLP3yh_n3GffHinlXOnM7fO4Z--99tprfetba8v0Q6uqKOn_7SMCGgpRer39kfY_nY9K981_wke7vk3fNZgwMJ8Fzwin6pZ1FdDu3pl2L3r63L6ife0J_v4saDqA7kdUpD2cWJWmg5qFixaq2i-Q1sf1XtCuU-30Q9JWVJKb0hpEeo4qiusMRIQDPuQMbMTgizIZeOSs43yc_lRb7dN5l7be6XqF2dUv4evL2vOjlipIIs8MUPaEsi-UfUPGEzZDpeIcHrDhoGI1eXX6O1HpUg5NzlW7tEd2zO5Oibb6oYz7wrgv-CJkPUPTKSuRJWuEnBFONhwORRRUtWfwyYi0_d09VgH8Xg3UntlzQANoxMrFWBFRDhU8fKP4FozAlTmPulXONC0VBx29ac1uW9SoKiLSO9hWh3eojbSmlWHPEKDk_GSwRh0zGY9KrGzFyr6McLLp0u4Loq0JURCT9El1h5xVOwvtRX32-FCLHU_XHTWFrBHONSzLkWNP1sOY7oXUdWhySPfqTK8NNAPqUHXpbwWnSt4z4JQojlmNHT-uxRR9IQAsMOl1aY4IRgREOu_pXmIALtEK0-lIp6ODOjZsIOvBqaZjQpLzjcgx6gtjvmHLKpMmmeXkcF2HTb5Jz12cXMOh2OS8daTPtISwEEDRE043Lduxsp2Ox6lyohYxkTEsNy3DfmcuRZWFjGmPQ1UT9e8bl6p2LYEdhk27jAhMZ4SlpiMnwlggrETKRCCcaFgWcz4jnoDnsRbHxIPWtejOZdbW-HTNdtkfEPIoJd9wtG7ZmxUaTnuWawOhEjumA0PolJJARSErUA6Ea4yHdS7VICFjwBjBdHk8f8f6b3emc33IQOygqXAwK5xpOhQ43nQownZkiYGSEQ7mDc_U7C4ern_wOuCets8nA4_1piVSR-w8qrFDnGM2MKxZaKJsRo6cETatY9hLBDJsDKv1mA2r5AU84FKkbV_gC2QEPBF8cbqjp3kRYlWidDbGPGGt6RgWIVlSSkag7pL1umKhaIShrAfAlIEVqwPtiGi_RqTWue0SO8LIGFiJHKhyvhGzLxcw5gsVq0z5hoIn-EBghOVIGTVCVpURD47XHTY14gMhS9q4CQSCVCJZgSxQEphprSlVsgLbDsZ8YTm0zAeGulXEJa4HhYpTlhoxy3XLZMZDXDKYnqNbHbpspKTrVtq2KPlqWKXpFKNgFWqxJRDDROAhqhyvxyw3LaFT8gpDnrA38DjfsNhdMFZ_f_xbyobErkjLOGJViBWaqqynPl5VCVCqLuld5DpLRrWDJDdQZrOGolGq2nH_2mdaehDbAGXxgAuhZcwInioXnZITYSu25Iyh4BkyVhkODE2rDHnCWsNywbrBy68fHqbX_GPbyfptprDXpT40Y2DK89if9TCJu6Cl1eebbgB87fxVjRzjvqESul6Aq4OBb3-n9gZCIMJzoaPkG9ajZIl4AqFNvFHVOuZ8IXZKyTNkBZ4O7QBMsws8Ty_7a_HgtRpaOGsthMqVBR8vfWcOmAsMz9bj5CUDBL4ROeayXqJOl_vsBO0EQMkzHG24VB5K7BJjGztHbB1nIstcJsEdeRHqseNsMx4IK3rg74CP_4KxiQiRTWyCJzBkhIwnLGQNz4eOcMDPtp3iiwwa3wuoAEz4hq0o8c9xurRMujbrVimIsO4cpxrxznhjoN5fvgO-DFozPbMknK5FzGY9coHBGSUAYqfM-8Kphu2DsnRshjqiltntCRZ2b8sqeAILgWGpGScG0CbGdjWyLGY9xGmfMUnskAwY4AuJwe-fDNnhujVd95aVMEFcjVjJeULTaU8E1w6mEKwqRRE2BrjZzsynwujS3dXIsifjsRVZYpd4qGYiUUaNwZMBKt2P8F6EwrXG6SvKbtF8_3mswlpkyRlhwfd4rhn3AqfUjZU9IbKOghE22hrWweqd-KdPGCmMPtPU9uyEVvFQYlUmsgar4KPEAyJ-dvMusvu4_CT27g0WRYQbvEQVN6xywpFGccp1BgKNKfqGhidMimsF7e0353wQHFu-cD5KQ1R1vCJnOJw31KzycNVx1CpiOsTHQZNoDTgMECIcrTWZz_ucCRMsMCXKkA-rFpb6nNH1fmI7agpP2z700yUV7bJOwl-d0h5znKrkxVfOMZTxePC5Te7_0XYbvC3dN8V0KcMPlms8vdrkZw-PIh2KI4n4BJxTvvD0Om872eDtJcMHri1z9UQJ3yT3K82Yh5c2-bdH6xyNk5E8etso108X23PoVKmElofP1_m5H2_jx5bTr5mn6Ht87cQl_vlTlXbXX5kTvvSKOXwjrNUirntgmbUewDHYJJsdqyO1L74IgTF4pmPEVME3yXVfBFGX_G2EoHXdCB6Q8QwZA28vKL9_5zSHp8r40jGQxcDjNVdN8KXbRpnVRABB2mZgBE-EjGeYKGR5wxXDfHxvhpGMR87z8E1CjnRTWG9bKJD3PQJjmC5m-NeTQb9V3sUI6gDLp71RV3IuvetMhC8tRxz99nkA3nPDOHPlLKc26nzqmS08gRNNx6_fNE7BNziFB05u8uWlbUYyhrdePcqhyQKHJgr8lytL_MLxWnsazm81eN8_LjOTC_i1W8eZLmZ4xYFhPr6yilUHJOCsRXx4wMv3FBMX3IwoZwNeu6_Eh5bXd6563SEA7aXylC5gvAuESx_8dj3m77YdgvCLqRrXQstn1iIip7x6xOPgeAEBHjy5ziuPbKVvdnxu7SIP3zPFnuE89yyU0KPb7TatKn9VU6iGvOlijZlSlrwvPLfV7FPUxIi-e9RjbihHrMrnnlrlnTfPcs1UgTv8Nb4TSifg0C6nk56bnvgf7URpfdTADlZVlWIaaqr2wmFJtea6oUzbOnzjXD11Esm9U1Y5slIHYLQQMN_VbjYw_NZslo8v5LhhtgTA8lYDda6jh13EzRv3lQBl6VKdj55ush3G5DzDOxeLncinjQta58m33yEre8GT9i-BAWBHVMkDlT69cqo4TeKH1guDAWjEl05jtou3mypk-Q-3z7T5w8gpn392G0V6iU2nXOXBLfNlBOHxC1VOWnhqucrte4e5c6GEOVbBmd0xaSIA3YkWXApgyjk_GbyDg55Syph2pxTICVRcvxNJQtvHNkOcKkaE1x4Y4pNr60QuISYOB8LNswVQWK40CY1pCzm0jrV6hFNYrcd88fgWn75kGUv5BgAxBhHhPXMZSpkEz_3UFcOcXyxTCJLzPUNZfnFI-OOt3SGSvxtsOrfZYDQfcONcmc8erPPkWpN_cfUIpUyAqvLsRgOjycz2kCoKTZeEzt-vxTy5XOH6mTK3zJb46u3CgxdqjAaGn1ooM1HM4tTxzTNVRnzBpB5npRpy50MrIAkh2gqSciYlOwGMcrjs84orhtuqO5LL9IbURnjTFcP8yeMbCciSFwyGOtbh88c2-dB0GV-En71-Kp2c5A1rtYhPnqygCJkBL92KlelU53_j8XU-eVeGqVKWm6ZL3DRd6iElHzm7zb85uk0dwaWo0aXkSr8FL6trC8SGlgNRzFUTifX_xsl1PnemRhg5okj51RtHuX52iFvmSyw8vs6SSB9OTL6NdDGpoh0T-eGVmN_97nnObNSTDI4IkXP86Pkt3v8PyzwbC4LDmKRDW2HERiOkElliBYvSjJXvNBxv_eYFHj61QTWybVO6XGnyF0cu8qr_s0Y9FX4lsmw2QqqR3cEUtVzeZiNpp-ngZ-ZybDVCNhoRXzxe4YsrId-tO55Q4YGzVbaaEYrj56eCnnSMdKXyRD5_XAdGQ6nl91DuznvMZQxP1WJ-ECXRV94I83lDaB1nmornUhMlhhjIeUJBlKmcx-mapa7CJI7b8h4V6_h2M8k_dsMQH8WQqH0sg2O4INUAJwmiNNYlkyOd7NOIb5jL-2w3Y55vxFjj4XalJD73rA7KSg2KHEQ7sB_gmrLPRtOy3HT4niEjsG2ThyYzhvVYGQ-EiZxHLXLU4oRodSS4vuUtWkytl_5eL0OV7dDiQTnI9H178x6qyumGSwTQA42TH_k7YPAOCrWbve1tpdqivEQInTKZ9ajESZy2EVn25jyebzo2I8t4YCh6hthpOymqKomDUSV0ynbkegKVF5VEHnRNIFY4VYvZk_PZn_c5WYu6XHsXIYIdRAKQJP5I6FhJbUA_KlxpOvaVfDZiS906qrFjX87nVD0mVjjfsMxkDarCpRiq1raDKh0Ub6cC10HQvD9_2B1lt9RfU3hs0rSYwNl6zFzWY0_WcKZud4zTyI6UWHKIKn957RBH7pvmR_fN8Nhdk_ynPRlQx2d-oswP7plmTh2NyDERwCeuLPHwy6e4Oass5A0f2Zfj0bumuT2AX92b57t3TvDHVxbaQdV_ns_yxF1TfPG6YYZQ_uH2cY7cO82Re2d47OWT_O7eHDjl01eVeOLeGV7qKZ84UOBH90zzvrEAUeVnioYn7pnivy7mEIRbM4Yv3zTMifvneO6V83zlplGuN8r5eoQvwnRgEmDY5bYNXVa2-8A5rhjJcs1MmVwgHBjP88E75nnfRIYDo1kOz5YooJytRhR9j33DWQ5NF8nHllqkHBwvcO1MifGsx8JQwOGZId54eIIbczBlLG85PMa1s2X2DweECoemCiyO5RJeYKLAe2-f459lhH3DAYdnywwZZf9whsOzZT542xSHfWEiMFw3N8Ri2WfeWT5_3wyvPTxNPjDkfeH-q8b4pcU8KJyrxYxmPTItHiAdp2mrmPato5a1Be77-jk-9o8XCIzhZdP5rucVi7Bcjdt2KJsNWI-UqBkjImhk2-xwOePx7j0F3jaZY2E0n9SBiKEgya9XKk1-_bFVvn92E2OErNcbgWqa_98zUuDjLxlHXRLFGePxgX0F9o3m-eazaxz827Nc8TdL_Pu_P8X7jtfayHW9HjOb83rD_uQl3Sa-i2hMB_WJG8fYP5pJEWDI3pFsmsV2qBMuNWNcGCEiBL4hq67DMaVxuwLHViu8-upRVqsRS5dqzAzncc61hX1gvMgXX7MPI8JTKxVOYMBLoHc-5yNeAn-PLG9xx_4Rzmw3U-DkuHo8jxjhr49tcG0An71vHiPwlobl1m8tJyRPM-ZgNkteLDXnkJ76gF0MrwHuPjjKzHCev31ymQ8tVdsMrIgB53oKHwIbs1gMyOc8BEljiuTeV05sMVvOcd10ia8e22il8lmLkmBiaa3GLz9wmr95cpnDUyXeMe6hcSKgWi3G2SRX8AePrHBhs8GbrptuI8rNRgKeDo1maChc2AoZyWdYHM2B61jMzaZlPGPS0gO5TF4gHWSscPBzz7CM1wMLjAj_8fAwcezYipWTl5o4dbznhknuuFDlZQtDVMKYI6HyBj9R5e9txZzdalAMDJ9ZbvAOSczwFSUfBApZn-un88yP5pIlkw8QIz2EKyT1Sh_-zgU-dv8-8MD3fT59dI3XXjPG22-dZWFojY16TC4wNGLbqRMA1pqWA2W_HbT5OJem43eWqUROidJ1Jl21N04hdo7XXT-FIFzYavDSvz7JS-aL3LIwwpWTRSphzP949AKPbEZEoSV0js2tJu_6-zNkRXh0OyJ0jjh2nNiKiB0M533ecu0ksXX86PwWf3h0g9-7bYooZYtjl-QknXN8cj3mjiPLvOmmWSJRHg2V3374HO-5bZrXXDuNAhe360mStKsYyylEsWPETwquhE892aqs2ZEh2GuUPMoxJz0C2iOOktAmQ0NVTjpBjHBPFvbmPB7ZinnGJo3PiDIsynFnsF3A7UqjNBTOOOGAcSnPqDSBU2mbc6IMe1DPZQlrESV1LDloAhkRFsWxqcLwUJal7ZC8c9xTDtiKHUfqloIRzqi06q1AYDww5H04W3cdAfTm7xkYOr7Yz4vAcjtqBl6ovaIRhgLD8w27swGB0cCjGAhna7Z9c7c-ZEXYW_I4vh3j43pRlvansfozOvJCucQdjOIuWaGufAjSm0gV2VGxVrWOsp-wxfGAOqZLoWU8F2BI1Lw_KSZdYglVMWrw2nzAbtVafb2dFeWnRwIuNi1frSRRGAL7xHHnUMDZhuNbSR6LKVGuzBg2LDwVpW7Oh_lAOBcmhQ-LWcEIVKzjh2FHgNd4MOQpjzaTCrBAlVtyhlUHTQ-i0HJj3uP5GCY9pW4dP4wNcWS5q2S4WHc8GQ1O3XfDnLy0KLHL1Cq2LvzWYp53_uQc46Us1ilPntvkbQ-c4x37y7z9tjmKGQ-n8PjpDX7-wfO8bjLLb7_mIM-tVrjqy0sgwp-9fIrbD4zzZ4-cY60W84F7FxNSWpUjZ7d47TfOcVGFL71qLwcmS_zK_z7Jx87VuSVnePCthzixUuHl_-sUP10O-MKbD_HZ753hxj0lFseL3PeFZ_mF2SzvvXsff_Tt07z36PbO8t6umgHnlEBavGVLJInukBUY8w1TmeS4v2x4_90LWAf__eEl_u7I84RWublk-KWXzbO63eTjD53mgWcucuviCB-9ZQzPGDwR9o8X-eX5PK8rerxk_zgmNXQGxTeGv_z-eb7-4xVuXRzlvQsF_mVZODhZIowtr79qqJ2D8BCuni7zRzdP4FLzKyiffnyVUsbnV64b4Y03THN2vcpvPFsZUHvYiWoFqEWOkicdDRBgNGMYzno452jGSuwSFX_9Yplc4PGR75zlT881uNis0rSOP79pjIzv8aFvLvHnGxaObfH0eI5bF0d5-HQlBSghb7lujAsbDSrNkLFCrieXem47YrtpUVVyvsdbD41RC2O-_uOLvOraaW7KXsRZi1Ol2oh4_Q0zHFurpqvF8AfP13nzc-u87oYZfGP4nYdPc8le3gRnJGGkSxmTBL2BCHtLATlPOFuJWG0kcXnOT_C4TeGqbcSEVpkvBoxnvLbr7CkQRdqssIjwrWcvcc3sEHdfNck3nr5IO8eU4vp_d-8-3nXnIsdXtvn08Uvctn-EcxsNTm02KWR83nVFEaOJFjx0bJ3zGzXe_bK9mC6z9tHvryIIx1a2-cyFBnvzPmWvU4TtAyVPmM4YFgqGmZxQjSyV0GKyAnuLPpfqMbXIsbfoM5kziCq10NKIHF85U6URO971k3P82mKOjxwa4oH79_Dt57eJrOU3X7HIfzs0xNfumubgdJlHnltPOijwxLkK5y41CK3jfx7bTNPjHQ799x96jrd9_ilu__ISb5grMFHKcvXMEO-_9wBWHfccHGtnpptRxIcfPEMpZX815Qm_utkkdMpaJaQaxpythm0j7qtSMmBU2QhjzlRiTlctl9J9AP5s0We5GjGUMeR84UI1pqGdbI8ofC10_N6DS7zrjnnec_c-rCpPnL7EIxX41GMX-LkbZ_hXdy4Qq_K9k2t88LF1Xj-VIbIWp_Cb3zxN0YO6TWmwNH6wTjmxEfHZ9RgRePVPjLPdDLn3L55h08Hv3DzO62-a54YhQ-QcVoU_WY258_vnefOtc21HZVIm2VrFM4JD2E5TdTHKRryzQHMma4isQ6b-9IgqUMwYTlfjdsjZoWwSnCACC0a5fzzHJWN4aKPJauhYLGfINkLuLAc8V4v5Ri1xjxMoBwJYimAlfV0euCFruGATSLs3gOORsOYSv35zzqAi_KCZnM97hsWMcKZpmckIqxE8ZyEryk25pEbpVIqLXpoVth1sBh6eJDWGsWsnw6hESbFVy6iOBMJQ1keCP_yhLgwFLG2HSRncDhAhPRCxFQUulAM26jF155jJB5yuhD1IEu2tTejBQtJVS5Cea1cavzs92UKI8_mAamjZsA6T4iahp-C03d09eZ9GrDSdI3ZJ8NQD8FLgN5XzMCVfaEYO6zrVk6Zt3ropsk5O0anjfCVkLOcR20SVy570Dl5kQNq9-2_plCe30pOqPRWmrXtFI2SM4JmkXxMZL_FaviHXX_7ioB458oFh2yoN118uI-2K9pW6xc95QiOyaX1OX4H3QEibCCN2SSp8IuOx1YwZCgzbUdyVXdWemqDB-adWJWB3blHT_zoCHc37bYFLWrwhLln7IqBdMFo1YaSH8z4mBVk9dLB2dsWoaJKOsy9YzNefKJB2bF3IeFRjxfdM3_N62erQy1dydfSvlZ-P6GiJST1A5NKNFHTReiQ0XSNyjGVMymh33-8Nc3xrXVK64roKe7tzAi1v0OLy00BFBGKbMj4u9fuuO6nRaUVl9xIVFe3JP0g__Z5Sc-oU55QMnU0Z25FlrpiBRpx6rZZBcKzWIvYMZVhvxO1M984SfTCNWMn5prNzqxsadxc-pI2SgiJ16c4Ql5TOd3bC6C7TLoNDSe2ed2m_s_t9sVWmcj6BJxQ8Q5TSZN17fnr2KrUSLQ3LTN6_bAGhCa0SmC7JI20jlSQPpdN57TSWkBdpubB2R7CSmvWdG5WEbkFID3rslNlJVyImOVZqMdVmzIVKhG-SAmlfhKmsl5bzS2_WRxONuViPMO3nBqxQB2Ys61EPHZOt4oOutbRjDUuno2NZD5EkB68otkXu9qhiKp30aGtHPxWvXW21jHHXs6pJ5jhO6TAvDYQyXiJk01pirve96uDcdpOsb5jOmcRy9bSpGN83VCNHKetRMNIXDg_IGAHjWR9FmMr51EPLaMajFsa9OtZSD9klItf-LYSdaLS_Fql779J25MgFSei9FTp8X2hat6tVdQpnKyFKEu-U_V46yV-phMyWs6xUG0yXs1yshFRiN8BoJR3Ie4ZixqMZO7KecK4SspCWx_VwL9rHc3XXr-qADXw72CDZWe6ebuKwLgnIRJRG02Jt1xockOFWlJV6REaE8ZzHSM4ntEotsvj12LFeDZksZLlUi5guBhSbMRcbMa57AJqUyc8PJUmRWODsdsieUsClWphudO01etKbiO3TkN6SvF0rfwfUWp-vxhS85O9auv9P-6x7b9tpsZXC8zWLoBR9QyEw-KrKRjNJKowWAy7VI7KesH8oR2wdkXNphaghn_WI0gKmhlX2ljNUGxEboR08tj6Vb7vS3TralY_Qy5GtqtTiwX6lBbBU2VnZlmqIAtuxoxKnRVJKEirWYstMKYsRuFRPih1zJsmUV2PHSj0EDGM5j6lCwGolZDNyOzqnl9sSwy6l7fKCmzsGKcMAyvMFCjz7yiH87mebVjm91SDvCSNZj-Gc3y5hL4gwYkyyEcIznNtsUrO9KFH08nS4Xu7u_wuP_v_x838BRFRarEI8qToAAAAASUVORK5CYII".fromBase64Url().let { ByteString(it) },
                        "MIICRzCCAc2gAwIBAgIQZjjem0ED1YZfrJXIp0QagTAKBggqhkjOPQQDAzA2MQswCQYDVQQGDAJVVDEnMCUGA1UEAwweVXRvcGlhIFBsdW1iaW5nIFRFU1QgUmVhZGVyIENBMB4XDTI1MDcyNDIxMjcxMFoXDTMwMDcyNDIxMjcxMFowNjELMAkGA1UEBgwCVVQxJzAlBgNVBAMMHlV0b3BpYSBQbHVtYmluZyBURVNUIFJlYWRlciBDQTB2MBAGByqGSM49AgEGBSuBBAAiA2IABL6vQpn6zrHonK43hm_WED4i3W63IDDA0mtvIzvsBHSGl7YK0Tu7GiqDBNWXtDvxowB8upQv6Us4JVzqI5kzR4D142vmilOb-J9AhOCWxnqmEvqOTSVi_PX9r4DrDWVHsqOBnzCBnDAOBgNVHQ8BAf8EBAMCAQYwEgYDVR0TAQH_BAgwBgEB_wIBADA2BgNVHR8ELzAtMCugKaAnhiVodHRwczovL3JlYWRlci1jYS5leGFtcGxlLmNvbS9jcmwuY3JsMB0GA1UdDgQWBBQMJBLQ4z7QV6bb6Hg_NRlsprAzJTAfBgNVHSMEGDAWgBQMJBLQ4z7QV6bb6Hg_NRlsprAzJTAKBggqhkjOPQQDAwNoADBlAjEA4ZdSN9L3fLu2uuLbvctEhFap1myoYongcIlkFaiBnVftzc2U8Ziq9fk0bhzwUoYaAjBhZcjyGABTQYv2KH4-Nasqnjnw6PirUmutpPN15G4jzQ63hUp_X7xMfGSQ8Rd7ibU".fromBase64Url().let { X509Cert(ByteString(it)) },
                    ),
                    Triple(
                        "The Utopians",
                        null,
                        "MIIB4DCCAYagAwIBAgIQ6rXL1BAAeNzwRX2GH2BGqjAKBggqhkjOPQQDAjAhMR8wHQYDVQQDDBZUaGUgVXRvcGlhbnMgUmVhZGVyIENBMB4XDTI1MDcyNTE5NDQ1MloXDTMwMDcyNTE5NDQ1MlowITEfMB0GA1UEAwwWVGhlIFV0b3BpYW5zIFJlYWRlciBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLqZ3qQWauWFQo0tbTvhnViU2kBJ4jKPkXxZuFtwlPyF-mYZzygtx5tReifmY9vQXxqi_QVwAAsX6sVZK9p42C6jgZ8wgZwwDgYDVR0PAQH_BAQDAgEGMBIGA1UdEwEB_wQIMAYBAf8CAQAwNgYDVR0fBC8wLTAroCmgJ4YlaHR0cHM6Ly9yZWFkZXItY2EuZXhhbXBsZS5jb20vY3JsLmNybDAdBgNVHQ4EFgQUG2vN6fsoBdTeXaUMbiX9MxtpldkwHwYDVR0jBBgwFoAUG2vN6fsoBdTeXaUMbiX9MxtpldkwCgYIKoZIzj0EAwIDSAAwRQIgWA7vaJVZgg8CebwCTxDgPu8w_2GvLVAHMa_RprUUSScCIQClOLGmxZFQLnKqT7Jy_EHXWM3oJUhyVeehOWauMMJyzQ".fromBase64Url().let { X509Cert(ByteString(it)) },
                    ),
                )) {
                    add(TrustEntryX509Cert(
                        identifier = "${idCount++}",
                        metadata = TrustMetadata(
                            displayName = displayName,
                            displayIcon = displayIcon,
                            privacyPolicyUrl = "https://apps.multipaz.org"
                        ),
                        certificate = cert,
                    ))
                }
            }
        )
        userReaderTrustManager = TrustManager(
            storage = TestAppConfiguration.storage,
            identifier = "userReaderTrustManager"
        )
        readerTrustManager = CompositeTrustManager(
            trustManagers = listOf(builtInReaderTrustManager, userReaderTrustManager),
            identifier = "readers"
        )

        val coroutineScope = CoroutineScope(Dispatchers.Default)
        builtInReaderTrustManagerModel = TrustManagerModel(builtInReaderTrustManager, coroutineScope)
        userReaderTrustManagerModel = TrustManagerModel(userReaderTrustManager, coroutineScope)
        builtInIssuerTrustManagerModel = TrustManagerModel(builtInIssuerTrustManager, coroutineScope)
        userIssuerTrustManagerModel = TrustManagerModel(userIssuerTrustManager, coroutineScope)
    }

    private lateinit var builtInReaderTrustManagerModel: TrustManagerModel
    private lateinit var userReaderTrustManagerModel: TrustManagerModel
    private lateinit var builtInIssuerTrustManagerModel: TrustManagerModel
    private lateinit var userIssuerTrustManagerModel: TrustManagerModel

    var digitalCredentials: DigitalCredentials? = null

    /**
     * Starts exporting documents via the W3C Digital Credentials API on the platform, if available.
     *
     * This should be called when the main wallet application UI is running.
     */
    private suspend fun digitalCredentialsInit() {
        val dc = TestAppConfiguration.getDigitalCredentials()
        digitalCredentials = dc
        if (dc != null && dc.registerAvailable) {
            // Keep in sync with samples/testapp/iosApp/TestApp/TestApp.entitlements
            documentStore.setIosMdocDoctypes(
                listOf(
                    "eu.europa.ec.av.1",
                    "eu.europa.ec.eudi.pid.1",
                    "org.iso.18013.5.1.mDL",
                    "org.iso.23220.photoid.1",
                )
            )
            documentStore.setIosSdJwtVcTypes(
                listOf(
                    "urn:eudi:pid:1",
                )
            )
            try {
                dc.register(
                    documentStore = documentStore,
                    documentTypeRepository = documentTypeRepository,
                    selectedProtocols = settingsModel.dcApiProtocols.value
                )
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Logger.w(TAG, "Error registering with W3C DC API", e)
            }

            // Re-register if document store changes...
            CoroutineScope(Dispatchers.Default).launch {
                documentStore.eventFlow
                    .onEach { event ->
                        Logger.i(TAG, "DocumentStore event ${event::class.simpleName} ${event.documentId}")
                        if (event is DocumentCredentialUsageUpdated) {
                            return@onEach
                        }
                        try {
                            dc.register(
                                documentStore = documentStore,
                                documentTypeRepository = documentTypeRepository,
                                selectedProtocols = settingsModel.dcApiProtocols.value
                            )
                        } catch (e: Exception) {
                            if (e is CancellationException) throw e
                            Logger.w(TAG, "Error registering with W3C DC API", e)
                        }
                    }
                    .launchIn(this)
            }

            // Re-register if selected protocols change...
            CoroutineScope(Dispatchers.Default).launch {
                settingsModel.dcApiProtocols
                    .drop(1) // drop initial value, we just registered above.
                    .collect {
                        Logger.i(TAG, "DC protocols changed: $it")
                        try {
                            dc.register(
                                documentStore = documentStore,
                                documentTypeRepository = documentTypeRepository,
                                selectedProtocols = settingsModel.dcApiProtocols.value
                            )
                        } catch (e: Exception) {
                            if (e is CancellationException) throw e
                            Logger.w(TAG, "Error registering with W3C DC API", e)
                        }
                    }
            }
        }

        if (TestAppConfiguration.supportedCreateProtocols.isNotEmpty()) {
            try {
                TestAppConfiguration.registerForCredentialOffers(
                    protocols = settingsModel.dcApiCreateProtocols.value
                )
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Logger.w(TAG, "Error registering for credential offers with W3C DC API", e)
            }

            CoroutineScope(Dispatchers.Default).launch {
                settingsModel.dcApiCreateProtocols
                    .drop(1) // drop initial value, we just registered above.
                    .collect { protocols ->
                        Logger.i(TAG, "DC create protocols changed: $protocols")
                        try {
                            TestAppConfiguration.registerForCredentialOffers(
                                protocols = protocols
                            )
                        } catch (e: Exception) {
                            if (e is CancellationException) throw e
                            Logger.w(TAG, "Error registering for credential offers with W3C DC API", e)
                        }
                    }
            }
        }
    }
    
    lateinit var eventLogger: SimpleEventLogger
    lateinit var requesterHistory: SimpleRequesterHistory

    private suspend fun eventLoggerInit() {
        eventLogger = SimpleEventLogger(
            storage = TestAppConfiguration.storage,
            onAddEvent = { event ->
                emptyMap()
            }
        )
        requesterHistory = SimpleRequesterHistory(
            storage = TestAppConfiguration.storage,
        )
    }

    private suspend fun digitalCredentialsReregister() {
        try {
            digitalCredentials?.register(
                documentStore = documentStore,
                documentTypeRepository = documentTypeRepository,
                selectedProtocols = settingsModel.dcApiProtocols.value,
                forceRegistration = true
            )
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            Logger.w(TAG, "Error registering with W3C DC API", e)
        }
    }

    /**
     * Handle a link (either a app link, universal link or custom URL schema link).
     */
    fun handleUrl(url: String) {
        if (url.startsWith(OID4VCI_CREDENTIAL_OFFER_URL_SCHEME)
            || url.startsWith(HAIP_VCI_URL_SCHEME)) {
            val queryIndex = url.indexOf('?')
            if (queryIndex >= 0) {
                CoroutineScope(Dispatchers.Default).launch {
                    credentialOffers.send(url)
                }
            }
        } else if (
            url.startsWith(HAIP_VP_URL_SCHEME) ||
            url.startsWith(OPENID4VP_URL_SCHEME) ||
            url.startsWith(MDOC_URL_SCHEME)) {
            // On Android, URI schemes are handled by a dedicated activity, so this code is called only on iOS
            uriSchemePresentation(url)
        } else if (url.startsWith(ProvisioningSupport.APP_LINK_BASE_URL)) {
            CoroutineScope(Dispatchers.Default).launch {
                provisioningSupport.processAppLinkInvocation(url)
            }
        } else {
            Logger.e(TAG, "Unhandled URL: '$url'")
        }
    }

    fun cancelAllPendingAppLinks() {
        CoroutineScope(Dispatchers.Default).launch {
            provisioningSupport.cancelAllPendingAppLinks()
        }
    }

    fun importMpzPass(encodedMpzPass: ByteArray) {
        CoroutineScope(Dispatchers.Default).launch {
            mpzPassesToImport.send(ByteString(encodedMpzPass))
        }
    }

    private fun uriSchemePresentation(requestUrl: String) {
        CoroutineScope(Dispatchers.Main + promptModel).launch {
            val origin = Url(requestUrl).protocolWithAuthority
            try {
                val redirectUri = uriSchemePresentment(
                    source = getPresentmentSource(),
                    uri = requestUrl,
                    appId = null,
                    origin = origin,
                    httpClientEngineFactory = TestAppConfiguration.httpClientEngineFactory,
                )
                // Open the redirect URI in a browser...
                if (redirectUri != null) {
                    urlsToOpen.send(redirectUri)
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                Logger.i(TAG, "Error processing request", e)
            }
        }
    }

    companion object {
        private const val TAG = "App"

        // OID4VCI url scheme used for filtering OID4VCI Urls from all incoming URLs (deep links or QR)
        private const val OID4VCI_CREDENTIAL_OFFER_URL_SCHEME = "openid-credential-offer://"
        private const val HAIP_VCI_URL_SCHEME = "haip-vci://"
        private const val OPENID4VP_URL_SCHEME = "openid4vp://"
        private const val HAIP_VP_URL_SCHEME = "haip-vp://"
        private const val MDOC_URL_SCHEME = "mdoc://"

        private var app: App? = null
        fun getInstance(): App {
            if (app == null) {
                app = App(Platform.promptModel)
            }
            return app!!
        }

        fun existingApp(): App? = app?.let { if (it.initialized) it else null }
    }

    private suspend fun observeModeInit() {
        NfcObserveModeHelper.isEnabled = settingsModel.observeModeEnabled.value
        CoroutineScope(Dispatchers.Default).launch {
            settingsModel.observeModeEnabled.collect { isEnabled ->
                NfcObserveModeHelper.isEnabled = isEnabled
            }
        }
    }

    private lateinit var snackbarHostState: SnackbarHostState

    @Composable
    fun Content(navController: NavHostController = rememberNavController()) {
        val coroutineScope = rememberCoroutineScope()
        val isInitialized = remember { mutableStateOf<Boolean>(false) }
        if (!isInitialized.value) {
            CoroutineScope(Dispatchers.Main).launch {
                initialize()
                isInitialized.value = true
            }
            Column(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(text = "Initializing...")
            }
            return
        }

        val context = LocalPlatformContext.current
        val imageLoader = remember {
            val engineFactory = TestAppConfiguration.httpClientEngineFactory
            val httpClient = HttpClient(engineFactory.create()) {
            }
            ImageLoader.Builder(context)
                .components {
                    add(KtorNetworkFetcherFactory(httpClient))
                }
                .build()
        }

        LaunchedEffect(true) {
            while (true) {
                val credentialOffer = credentialOffers.receive()
                if (provisioningModel.isActive) {
                    Logger.e(TAG, "Provisioning is already in progress")
                } else {
                    provisioningModel.launchOpenID4VCIProvisioning(
                        offerUri = credentialOffer,
                        clientPreferences = provisioningSupport.getOpenID4VCIClientPreferences(),
                        backend = provisioningSupport.getOpenID4VCIBackend()
                    )
                }
            }
        }

        LaunchedEffect(true) {
            while (true) {
                val mpzPassToImport = mpzPassesToImport.receive()
                try {
                    val mpzPass = MpzPass.fromDataItem(Cbor.decode(mpzPassToImport.toByteArray()))
                    val document = documentStore.importMpzPass(
                        mpzPass = mpzPass,
                        isoMdocDomain = TestAppUtils.CREDENTIAL_DOMAIN_MDOC_SOFTWARE,
                        sdJwtVcDomain = TestAppUtils.CREDENTIAL_DOMAIN_SDJWT_SOFTWARE,
                        keylessSdJwtVcDomain = TestAppUtils.CREDENTIAL_DOMAIN_SDJWT_KEYLESS,
                        keylessIsoMdocDomain = TestAppUtils.CREDENTIAL_DOMAIN_MDOC_KEYLESS
                    )
                    navController.navigate(DocumentViewerDestination(document.identifier))
                    showToast("MpzPass file successfully imported")
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    e.printStackTrace()
                    showToast("Error importing mpzpass: ${e.message}")
                }
            }
        }

        val uriHandler = LocalUriHandler.current
        LaunchedEffect(true) {
            while (true) {
                uriHandler.openUri(urlsToOpen.receive())
            }
        }

        LaunchedEffect(true) {
            while (true) {
                navController.navigate(DocumentViewerDestination(
                    documentId = documentsToView.receive()
                ))
            }
        }

        snackbarHostState = remember { SnackbarHostState() }
        val verticalCardListState = rememberVerticalCardListState()

        val provisioningIssuerUrl = remember { mutableStateOf<String?>(null) }

        val currentBranding = Branding.Current.collectAsState().value
        currentBranding.theme {
            PromptDialogs(
                promptModel = promptModel,
                imageLoader = imageLoader
            )
            ProvisioningBottomSheet(
                provisioningModel = provisioningModel,
                waitForRedirectLinkInvocation = { state ->
                    provisioningSupport.waitForAppLinkInvocation(state)
                },
                onFinishedProvisioning = { document, isNewlyIssued ->
                    provisioningIssuerUrl.value = null
                    if (document != null && isNewlyIssued) {
                        navController.navigate(DocumentViewerDestination(document.identifier))
                    }
                },
                issuerUrl = provisioningIssuerUrl.value,
                clientPreferences = CompletableDeferred(provisioningSupport.getOpenID4VCIClientPreferences()),
                backend = CompletableDeferred(provisioningSupport.getOpenID4VCIBackend())
            )
            val capturedPortraitsForApproval = remember { mutableStateOf<Map<FacePose, ByteString>>(emptyMap()) }
            NavHost(
                navController = navController,
                startDestination = StartDestination,
                modifier = Modifier
                    .fillMaxSize()
            ) {
                composable<StartDestination> { backStackEntry ->
                    WithAppBar(navController) {
                        StartScreen(
                            documentModel = documentModel,
                            digitalCredentials = digitalCredentials,
                            onDigitalCredentialsReregister = { digitalCredentialsReregister() },
                            onClickAbout = { navController.navigate(AboutDestination) },
                            onClickDocumentStore = { navController.navigate(DocumentStoreDestination) },
                            onClickVerticalCardListScreen = {
                                navController.navigate(
                                    VerticalCardListDestination()
                                )
                            },
                            onClickTrustedIssuers = {
                                navController.navigate(
                                    TrustedIssuersDestination
                                )
                            },
                            onClickTrustedVerifiers = {
                                navController.navigate(
                                    TrustedVerifiersDestination
                                )
                            },
                            onClickSoftwareSecureArea = {
                                navController.navigate(
                                    SoftwareSecureAreaDestination
                                )
                            },
                            onClickAndroidKeystoreSecureArea = {
                                navController.navigate(
                                    AndroidKeystoreSecureAreaDestination
                                )
                            },
                            onClickCloudSecureArea = {
                                navController.navigate(
                                    CloudSecureAreaDestination
                                )
                            },
                            onClickSecureEnclaveSecureArea = {
                                navController.navigate(
                                    SecureEnclaveSecureAreaDestination
                                )
                            },
                            onClickPassphraseEntryField = {
                                navController.navigate(
                                    PassphraseEntryFieldDestination
                                )
                            },
                            onClickPassphrasePrompt = {
                                navController.navigate(
                                    PassphrasePromptDestination
                                )
                            },
                            onClickConsentSheetList = {
                                navController.navigate(
                                    ConsentPromptDestination
                                )
                            },
                            onClickFaceMatcherPrompt = {
                                navController.navigate(
                                    FaceMatcherPromptDestination
                                )
                            },
                            onClickQrCodes = { navController.navigate(QrCodesDestination) },
                            onClickNfc = { navController.navigate(NfcDestination) },
                            onClickNfcObserveMode = { navController.navigate(NfcObserveModeDestination) },
                            onClickIsoMdocProximitySharing = {
                                navController.navigate(IsoMdocProximitySharingDestination)
                            },
                            onClickIsoMdocProximityReading = {
                                navController.navigate(
                                    IsoMdocProximityReadingDestination
                                )
                            },
                            onClickDcRequest = { navController.navigate(DcRequestDestination) },
                            onClickMdocTransportMultiDeviceTesting = {
                                navController.navigate(
                                    IsoMdocMultiDeviceTestingDestination
                                )
                            },
                            onClickCertificatesViewerExamples = {
                                navController.navigate(
                                    CertificatesViewerExamplesDestination
                                )
                            },
                            onClickRichText = { navController.navigate(RichTextDestination) },
                            onClickNotifications = { navController.navigate(NotificationsDestination) },
                            onClickScreenLock = { navController.navigate(ScreenLockDestination) },
                            onClickPickersScreen = { navController.navigate(PickersDestination) },
                            onClickNfcReadersScreen = { navController.navigate(NfcReadersDestination) },
                            onClickQuickAccessWallet = {
                                coroutineScope.launch {
                                    try {
                                        TestAppConfiguration.launchQuickAccessWallet(
                                            source = getPresentmentSource(),
                                            initiallySelectedDocumentId = null
                                        )
                                    } catch (e: Exception) {
                                        if (e is CancellationException) throw e
                                        showToast("Error launching QuickAccessWallet: ${e.message}")
                                    }
                                }
                            },
                            onClickEventLog = { navController.navigate(EventLogDestination) },
                            onClickShareSheet = { navController.navigate(ShareSheetDestination) },
                            onClickGenerateMpzPass = { navController.navigate(GenerateMpzPassDestination) },
                            onClickSegmentedItemList = { navController.navigate(SegmentedItemListDestination) },
                            onClickDeviceCheck = { navController.navigate(DeviceCheckDestination) },
                        )
                    }
                }
                composable<SettingsDestination> { backStackEntry ->
                    WithAppBar(navController, "Settings", false) {
                        SettingsScreen(
                            app = this@App,
                            showToast = { message: String -> showToast(message) }
                        )
                    }
                }
                composable<AboutDestination> { backStackEntry ->
                    WithAppBar(navController, "About") {
                        AboutScreen()
                    }
                }
                composable<DocumentStoreDestination> { backStackEntry ->
                    WithAppBar(navController, "Document Store") {
                        DocumentStoreScreen(
                            documentStore = documentStore,
                            documentModel = documentModel,
                            softwareSecureArea = softwareSecureArea,
                            settingsModel = settingsModel,
                            iacaKey = iacaKey,
                            iacaKeyPq = iacaKeyPq,
                            iacaKeyPqt = iacaKeyPqt,
                            showToast = { message: String -> showToast(message) },
                            onViewDocument = { documentId ->
                                navController.navigate(DocumentViewerDestination(documentId))
                            },
                            onIssuerSelected = { issuerUrl ->
                                provisioningIssuerUrl.value = issuerUrl
                            }
                        )
                    }
                }
                composable<DocumentViewerDestination> { backStackEntry ->
                    WithAppBar(navController, "Document Viewer") {
                        val destination = backStackEntry.toRoute<DocumentViewerDestination>()
                        DocumentViewerScreen(
                            documentModel = documentModel,
                            documentStore = documentStore,
                            documentId = destination.documentId,
                            showToast = ::showToast,
                            onViewCredential = { documentId, credentialId ->
                                navController.navigate(
                                    CredentialViewerDestination(
                                        documentId = documentId,
                                        credentialId = credentialId
                                    )
                                )
                            },
                            onProvisionMore = { document, authorizationData ->
                                coroutineScope.launch {
                                    val tStart = Clock.System.now()
                                    try {
                                        val numNewCredentials =
                                            provisioningModel.openID4VCIRefreshCredentials(
                                                document = document,
                                                authorizationData = authorizationData,
                                                clientPreferences = provisioningSupport.getOpenID4VCIClientPreferences(),
                                                backend = provisioningSupport.getOpenID4VCIBackend()
                                            )
                                        val duration = Clock.System.now() - tStart
                                        showToast("Refreshed $numNewCredentials credentials in $duration")
                                    } catch (e: Throwable) {
                                        if (e is CancellationException) throw e
                                        showToast("Error refreshing credentials: $e")
                                    }
                                }
                            },
                            onDeleteAllCredentials = { document ->
                                coroutineScope.launch {
                                    document.getCredentials().map { it.identifier }.forEach { identifier ->
                                        document.deleteCredential(identifier)
                                    }
                                }
                            },
                            onDocumentDeleted = {
                                navController.navigateUp()
                            },
                            onOpenInVerticalCardList = { documentId ->
                                navController.navigate(
                                    VerticalCardListDestination(
                                        focusedDocumentId = documentId,
                                    )
                                )
                            }
                        )
                    }
                }
                composable<CredentialViewerDestination> { backStackEntry ->
                    WithAppBar(navController, "Credential") {
                        val destination = backStackEntry.toRoute<CredentialViewerDestination>()
                        CredentialViewerScreen(
                            documentModel = documentModel,
                            revocationChecker = revocationChecker,
                            issuerTrustManager = issuerTrustManager,
                            documentId = destination.documentId,
                            credentialId = destination.credentialId,
                            showToast = ::showToast,
                            onViewCertificateChain = { encodedCertificateData: String ->
                                navController.navigate(
                                    CertificateViewerDestination(
                                        encodedCertificateData
                                    )
                                )
                            },
                            onViewCredentialClaims = { documentId, credentialId ->
                                navController.navigate(
                                    CredentialClaimsViewerDestination(
                                        documentId = documentId,
                                        credentialId = credentialId
                                    )
                                )
                            },
                            onCredentialDelete = { documentId, credentialId ->
                                coroutineScope.launch {
                                    documentStore.lookupDocument(documentId)?.deleteCredential(credentialId)
                                }
                                navController.navigateUp()
                            }
                        )
                    }
                }
                composable<CredentialClaimsViewerDestination> { backStackEntry ->
                    WithAppBar(navController, "Credential Claims") {
                        val destination =
                            backStackEntry.toRoute<CredentialClaimsViewerDestination>()
                        CredentialClaimsViewerScreen(
                            documentModel = documentModel,
                            documentTypeRepository = documentTypeRepository,
                            documentId = destination.documentId,
                            credentialId = destination.credentialId,
                            showToast = ::showToast,
                        )
                    }
                }
                composable<TrustedIssuersDestination> { backStackEntry ->
                    WithAppBar(navController, "Trusted Issuers") {
                        TrustManagerScreen(
                            builtIn = builtInIssuerTrustManagerModel,
                            user = userIssuerTrustManagerModel,
                            isVical = true,
                            imageLoader = imageLoader,
                            onTrustEntryClicked = { trustManagerId, trustEntryId ->
                                navController.navigate(
                                    TrustEntryDestination(
                                        trustManagerId = trustManagerId,
                                        trustEntryId = trustEntryId
                                    )
                                )
                            },
                            onTrustEntryAdded = { trustManagerId, trustEntryId ->
                                navController.navigate(
                                    TrustEntryDestination(
                                        trustManagerId = trustManagerId,
                                        trustEntryId = trustEntryId,
                                        justImported = true
                                    )
                                )
                            },
                            showToast = ::showToast
                        )
                    }
                }
                composable<TrustedVerifiersDestination> { backStackEntry ->
                    WithAppBar(navController, "Trusted Verifiers") {
                        TrustManagerScreen(
                            builtIn = builtInReaderTrustManagerModel,
                            user = userReaderTrustManagerModel,
                            isVical = false,
                            imageLoader = imageLoader,
                            onTrustEntryClicked = { trustManagerId, trustEntryId ->
                                navController.navigate(
                                    TrustEntryDestination(
                                        trustManagerId = trustManagerId,
                                        trustEntryId = trustEntryId
                                    )
                                )
                            },
                            onTrustEntryAdded = { trustManagerId, trustEntryId ->
                                navController.navigate(
                                    TrustEntryDestination(
                                        trustManagerId = trustManagerId,
                                        trustEntryId = trustEntryId,
                                        justImported = true
                                    )
                                )
                            },
                            showToast = ::showToast
                        )
                    }
                }
                composable<TrustEntryDestination> { backStackEntry ->
                    // TrustEntryScreen has its own AppBar
                    val destination = backStackEntry.toRoute<TrustEntryDestination>()
                    TrustEntryScreen(
                        trustManagerModel = getTrustManagerModelFromId(destination.trustManagerId),
                        trustEntryId = destination.trustEntryId,
                        justImported = destination.justImported,
                        imageLoader = imageLoader,
                        onViewSignerCertificateChain = { certificateChain ->
                            navController.navigate(CertificateViewerDestination(
                                certificateData = Cbor.encode(certificateChain.toDataItem()).toBase64Url()
                            ))
                        },
                        onViewVicalEntry = { certNum ->
                            navController.navigate(TrustEntryVicalEntryDestination(
                                trustManagerId = destination.trustManagerId,
                                trustEntryId = destination.trustEntryId,
                                vicalCertNumber = certNum
                            ))
                        },
                        onViewRicalEntry = { certNum ->
                            navController.navigate(TrustEntryRicalEntryDestination(
                                trustManagerId = destination.trustManagerId,
                                trustEntryId = destination.trustEntryId,
                                ricalCertNumber = certNum
                            ))
                        },
                        onEdit = {
                            navController.navigate(TrustEntryEditDestination(
                                trustManagerId = destination.trustManagerId,
                                trustEntryId = destination.trustEntryId,
                            ))
                        },
                        onBack = { navController.navigateUp() },
                        showToast = ::showToast,
                    )
                }
                composable<TrustEntryEditDestination> { backStackEntry ->
                    // TrustEntryEditScreen has its own AppBar
                    val destination = backStackEntry.toRoute<TrustEntryDestination>()
                    TrustEntryEditScreen(
                        trustManagerModel = getTrustManagerModelFromId(destination.trustManagerId),
                        trustEntryId = destination.trustEntryId,
                        imageLoader = imageLoader,
                        onBack = { navController.navigateUp() },
                        showToast = ::showToast,
                    )
                }
                composable<TrustEntryVicalEntryDestination> { backStackEntry ->
                    WithAppBar(navController, "VICAL Entry") {
                        val destination = backStackEntry.toRoute<TrustEntryVicalEntryDestination>()
                        TrustEntryVicalEntryScreen(
                            trustManagerModel = getTrustManagerModelFromId(destination.trustManagerId),
                            vicalTrustEntryId = destination.trustEntryId,
                            certNum = destination.vicalCertNumber
                        )
                    }
                }
                composable<TrustEntryRicalEntryDestination> { backStackEntry ->
                    WithAppBar(navController, "RICAL Entry") {
                        val destination = backStackEntry.toRoute<TrustEntryRicalEntryDestination>()
                        TrustEntryRicalEntryScreen(
                            trustManagerModel = getTrustManagerModelFromId(destination.trustManagerId),
                            ricalTrustEntryId = destination.trustEntryId,
                            certNum = destination.ricalCertNumber
                        )
                    }
                }
                composable<SoftwareSecureAreaDestination> { backStackEntry ->
                    WithAppBar(navController, "Software Secure Area") {
                        SoftwareSecureAreaScreen(
                            softwareSecureArea = softwareSecureArea,
                            promptModel = promptModel,
                            showToast = { message -> showToast(message) }
                        )
                    }
                }
                composable<AndroidKeystoreSecureAreaDestination> { backStackEntry ->
                    WithAppBar(navController, "Android Keystore Secure Area") {
                        AndroidKeystoreSecureAreaScreen(
                            promptModel = promptModel,
                            showToast = { message -> showToast(message) },
                            onViewCertificate = { encodedCertificateData ->
                                navController.navigate(
                                    CertificateViewerDestination(
                                        encodedCertificateData
                                    )
                                )
                            }
                        )
                    }
                }
                composable<SecureEnclaveSecureAreaDestination> { backStackEntry ->
                    WithAppBar(navController, "Secure Enclave Secure Area") {
                        SecureEnclaveSecureAreaScreen(
                            promptModel = promptModel,
                            showToast = { message -> showToast(message) }
                        )
                    }
                }
                composable<CloudSecureAreaDestination> { backStackEntry ->
                    WithAppBar(navController, "Cloud Secure Area") {
                        CloudSecureAreaScreen(
                            app = this@App,
                            showToast = { message -> showToast(message) },
                            onViewCertificate = { encodedCertificateData ->
                                navController.navigate(
                                    CertificateViewerDestination(
                                        encodedCertificateData
                                    )
                                )
                            }
                        )
                    }
                }
                composable<PassphraseEntryFieldDestination> { backStackEntry ->
                    WithAppBar(navController, "PassphraseEntryField use-cases") {
                        PassphraseEntryFieldScreen(showToast = { message -> showToast(message) })
                    }
                }
                composable<PassphrasePromptDestination> { backStackEntry ->
                    WithAppBar(navController, "PassphrasePrompt use-cases") {
                        PassphrasePromptScreen(showToast = { message -> showToast(message) })
                    }
                }
                composable<ConsentPromptDestination> { backStackEntry ->
                    WithAppBar(navController, "Consent Prompt use-cases") {
                        val showRequestInDetails =
                            settingsModel.presentmentShowRequestInDetails.collectAsState().value
                        ConsentPromptScreen(
                            secureAreaRepository = secureAreaRepository,
                            faceMatcherRepository = faceMatcherRepository,
                            promptModel = promptModel,
                            showToast = { message -> showToast(message) },
                            transactionDataRendererRepository = getTransactionDataRendererRepository(),
                            initialShowRequestInDetails = showRequestInDetails,
                        )
                    }
                }
                composable<FaceMatcherPromptDestination> { backStackEntry ->
                    WithAppBar(navController, "Face Matcher Prompt use-cases") {
                        FaceMatcherPromptScreen(
                            promptModel = promptModel,
                            faceMatcherRepository = faceMatcherRepository,
                            showToast = { message -> showToast(message) },
                            storage = TestAppConfiguration.storage,
                            onPortraitsCaptured = { portraits ->
                                capturedPortraitsForApproval.value = portraits
                                navController.navigate(FakeIssuerApprovalDestination)
                            }
                        )
                    }
                }
                composable<FakeIssuerApprovalDestination> { backStackEntry ->
                    WithAppBar(navController, "Approve Portrait for Issuer") {
                        FakeIssuerApprovalScreen(
                            capturedImages = capturedPortraitsForApproval.value,
                            onExit = {
                                capturedPortraitsForApproval.value = emptyMap()
                                navController.popBackStack<FaceMatcherPromptDestination>(inclusive = false)
                            },
                            onExitAndSetFrontAsReference = { frontPortrait ->
                                coroutineScope.launch {
                                    try {
                                        saveFaceMatcherReferencePortrait(
                                            storage = TestAppConfiguration.storage,
                                            bytes = frontPortrait
                                        )
                                        showToast("Reference portrait updated from FRONT capture")
                                    } catch (e: Throwable) {
                                        showToast("Failed to save reference portrait: ${e.message}")
                                    }
                                    capturedPortraitsForApproval.value = emptyMap()
                                    navController.popBackStack<FaceMatcherPromptDestination>(inclusive = false)
                                }
                            }
                        )
                    }
                }
                composable<QrCodesDestination> { backStackEntry ->
                    WithAppBar(navController, "QR Codes") {
                        QrCodesScreen(
                            showToast = { message -> showToast(message) }
                        )
                    }
                }
                composable<NfcDestination> { backStackEntry ->
                    WithAppBar(navController, "NFC use-cases") {
                        NfcScreen(
                            externalNfcReaderStore = externalNfcReaderStore,
                            promptModel = promptModel,
                            showToast = { message -> showToast(message) }
                        )
                    }
                }
                composable<NfcObserveModeDestination> { backStackEntry ->
                    WithAppBar(navController, "NFC Observe Mode") {
                        NfcObserveModeScreen(
                            showToast = { message -> showToast(message) }
                        )
                    }
                }
                composable<IsoMdocProximitySharingDestination> { backStackEntry ->
                    WithAppBar(navController, "ISO mdoc Proximity Presentment") {
                        IsoMdocProximitySharingScreen(
                            presentmentSource = getPresentmentSource(),
                            settingsModel = settingsModel,
                            promptModel = promptModel,
                            faceMatcherRepository = faceMatcherRepository,
                            showToast = { message -> showToast(message) },
                        )
                    }
                }
                composable<IsoMdocProximityReadingDestination> { backStackEntry ->
                    WithAppBar(navController, "ISO mdoc Proximity Reading") {
                        IsoMdocProximityReadingScreen(
                            app = this@App,
                            showToast = { message -> showToast(message) },
                            showResponse = { vpToken: JsonObject?,
                                             deviceResponse: DataItem?,
                                             session: VerificationSession,
                                             eReaderKey: EcPrivateKey?,
                                             metadata: ShowResponseMetadata ->
                                navController.navigate(
                                    ShowResponseDestination(
                                        vpResponse = vpToken?.let { Json.encodeToString(it) }
                                            ?.encodeToByteArray()?.toBase64Url(),
                                        deviceResponse = deviceResponse?.let {
                                            Cbor.encode(it).toBase64Url()
                                        },
                                        serializedSession = session.serializeToString(),
                                        eReaderKey = eReaderKey?.let {
                                            Cbor.encode(
                                                eReaderKey.toCoseKey().toDataItem()
                                            ).toBase64Url()
                                        },
                                        metadata = Cbor.encode(metadata.toDataItem()).toBase64Url()
                                    )
                                )
                            }
                        )
                    }
                }
                composable<DcRequestDestination> { backStackEntry ->
                    WithAppBar(navController, "W3C DC Requests") {
                        DcRequestScreen(
                            app = this@App,
                            showToast = { message -> showToast(message) },
                            showResponse = { vpToken: JsonObject?,
                                             deviceResponse: DataItem?,
                                             session: VerificationSession,
                                             eReaderKey: EcPrivateKey?,
                                             metadata: ShowResponseMetadata ->
                                navController.navigate(
                                    ShowResponseDestination(
                                        vpResponse = vpToken?.let { Json.encodeToString(it) }
                                            ?.encodeToByteArray()?.toBase64Url(),
                                        deviceResponse = deviceResponse?.let {
                                            Cbor.encode(it).toBase64Url()
                                        },
                                        serializedSession = session.serializeToString(),
                                        eReaderKey = eReaderKey?.let {
                                            Cbor.encode(
                                                eReaderKey.toCoseKey().toDataItem()
                                            ).toBase64Url()
                                        },
                                        metadata = Cbor.encode(metadata.toDataItem()).toBase64Url()
                                    )
                                )
                            }
                        )
                    }
                }
                composable<ShowResponseDestination> { backStackEntry ->
                    WithAppBar(navController, "Received Credentials") {
                        val destination = backStackEntry.toRoute<ShowResponseDestination>()
                        val vpToken = destination.vpResponse?.let {
                            Json.decodeFromString<JsonObject>(
                                it.fromBase64Url().decodeToString()
                            )
                        }
                        val deviceResponse =
                            destination.deviceResponse?.let { Cbor.decode(it.fromBase64Url()) }
                        val eReaderKey = destination.eReaderKey?.let {
                            Cbor.decode(it.fromBase64Url()).asCoseKey.ecPrivateKey
                        }
                        val metadata =
                            ShowResponseMetadata.fromDataItem(Cbor.decode(destination.metadata.fromBase64Url()))
                        ShowResponseScreen(
                            vpToken = vpToken,
                            deviceResponse = deviceResponse,
                            session = VerificationSession.deserializeFromString(destination.serializedSession),
                            eReaderKey = eReaderKey,
                            metadata = metadata,
                            issuerTrustManager = issuerTrustManager,
                            documentTypeRepository = documentTypeRepository,
                            zkSystemRepository = zkSystemRepository,
                            onViewCertChain = { certChain ->
                                val encodedCertificateData =
                                    Cbor.encode(certChain.toDataItem()).toBase64Url()
                                navController.navigate(
                                    CertificateViewerDestination(
                                        encodedCertificateData
                                    )
                                )
                            }
                        )
                    }
                }
                composable<IsoMdocMultiDeviceTestingDestination> { backStackEntry ->
                    WithAppBar(navController, "ISO mdoc Multi-device Testing") {
                        IsoMdocMultiDeviceTestingScreen(
                            showToast = { message -> showToast(message) }
                        )
                    }
                }
                composable<CertificatesViewerExamplesDestination> { backStackEntry ->
                    WithAppBar(navController, "CertificateViewer examples") {
                        CertificateViewerExamplesScreen(
                            onViewCertificate = { encodedCertificateData ->
                                navController.navigate(
                                    CertificateViewerDestination(
                                        encodedCertificateData
                                    )
                                )
                            }
                        )
                    }
                }
                composable<CertificateViewerDestination> { backStackEntry ->
                    WithAppBar(navController, "Certificate") {
                        val destination = backStackEntry.toRoute<CertificateViewerDestination>()
                        CertificateScreen(destination.certificateData)
                    }
                }
                composable<RichTextDestination> { backStackEntry ->
                    WithAppBar(navController, "Rich Text") {
                        RichTextScreen()
                    }
                }
                composable<NotificationsDestination> { backStackEntry ->
                    WithAppBar(navController, "Notifications") {
                        NotificationsScreen(
                            showToast = { message -> showToast(message) }
                        )
                    }
                }
                composable<ScreenLockDestination> { backStackEntry ->
                    WithAppBar(navController, "Screenlock") {
                        ScreenLockScreen(
                            showToast = { message -> showToast(message) }
                        )
                    }
                }
                composable<PickersDestination> { backStackEntry ->
                    WithAppBar(navController, "Picker use-cases") {
                        PickersScreen()
                    }
                }
                composable<NfcReadersDestination> { backStackEntry ->
                    WithAppBar(navController, "External NFC Readers") {
                        NfcReadersScreen(
                            externalNfcReaderStore = externalNfcReaderStore,
                            showToast = { message -> showToast(message) },
                            onReaderClicked = { readerId ->
                                navController.navigate(NfcReaderDestination(readerId))
                            }
                        )
                    }
                }
                composable<NfcReaderDestination> { backStackEntry ->
                    val destination = backStackEntry.toRoute<NfcReaderDestination>()
                    WithAppBar(navController, "External NFC Reader") {
                        NfcReaderScreen(
                            externalNfcReaderStore = externalNfcReaderStore,
                            readerId = destination.readerId,
                            showToast = { message -> showToast(message) },
                            onReaderRemoved = {
                                navController.navigateUp()
                            }
                        )
                    }
                }
                composable<VerticalCardListDestination>(
                    enterTransition = {
                        if (initialState.destination.route?.contains("VerticalCardListDestination") == true) EnterTransition.None else null
                    },
                    exitTransition = {
                        if (targetState.destination.route?.contains("VerticalCardListDestination") == true) ExitTransition.None else null
                    },
                    popEnterTransition = {
                        if (initialState.destination.route?.contains("VerticalCardListDestination") == true) EnterTransition.None else null
                    },
                    popExitTransition = {
                        if (targetState.destination.route?.contains("VerticalCardListDestination") == true) ExitTransition.None else null
                    }
                ) { backStackEntry ->
                    val destination = backStackEntry.toRoute<VerticalCardListDestination>()
                    val isPreviousScreenCardList = navController.previousBackStackEntry?.destination?.hasRoute<VerticalCardListDestination>() == true

                    // Note: VerticalCardListScreen has its own AppBar
                    VerticalCardListScreen(
                        documentStore = documentStore,
                        documentModel = documentModel,
                        settingsModel = settingsModel,
                        focusedDocumentId = destination.focusedDocumentId,
                        animateListTransitions = destination.animateListTransitions,
                        isPreviousScreenCardList = isPreviousScreenCardList,
                        state = verticalCardListState,
                        onDocumentFocused = { documentId ->
                            navController.navigate(VerticalCardListDestination(documentId, animateListTransitions = true))
                        },
                        onNavigateBack = {
                            navController.navigateUp()
                        },
                        onViewDocument = { documentId ->
                            navController.navigate(DocumentViewerDestination(documentId))
                        },
                        onFocusDocumentFollowing = { documentId ->
                            coroutineScope.launch {
                                val documents = documentStore.listDocuments()
                                var nextDocument = documents.first()
                                documents.forEachIndexed { index, document ->
                                    if (document.identifier == documentId) {
                                        if (index < documents.size - 1) {
                                            nextDocument = documents[index + 1]
                                            return@forEachIndexed
                                        }
                                    }
                                }
                                navController.navigateUp()
                                navController.navigate(VerticalCardListDestination(
                                    focusedDocumentId = nextDocument.identifier,
                                    animateListTransitions = false
                                ))
                            }
                        }
                    )
                }
                composable<EventLogDestination> { backStackEntry ->
                    // Note: EventLogScreen has its own AppBar
                    EventLoggerScreen(
                        eventLogger = eventLogger,
                        imageLoader = imageLoader,
                        documentModel = documentModel,
                        onEventClicked = { event ->
                            navController.navigate(EventViewerDestination(event.identifier))
                        },
                        onBack = { navController.navigateUp() },
                        showToast = { message -> showToast(message) },
                    )
                }
                composable<EventViewerDestination> { backStackEntry ->
                    val destination = backStackEntry.toRoute<EventViewerDestination>()
                    // Note: EventViewerScreen has its own AppBar
                    EventViewerScreen(
                        eventLogger = eventLogger,
                        eventId = destination.eventId,
                        documentTypeRepository = documentTypeRepository,
                        documentModel = documentModel,
                        imageLoader = imageLoader,
                        onViewCertificateChain = { certChain ->
                            val encodedCertificateData =
                                Cbor.encode(certChain.toDataItem()).toBase64Url()
                            navController.navigate(
                                CertificateViewerDestination(
                                    encodedCertificateData
                                )
                            )
                        },
                        onBack = { navController.navigateUp() },
                        promptModel = promptModel,
                        showToast = { message -> showToast(message) },
                    )
                }
                composable<ShareSheetDestination> { backStackEntry ->
                    WithAppBar(navController, "Share sheet") {
                        ShareSheetScreen(
                            onBack = { navController.navigateUp() },
                            promptModel = promptModel,
                            showToast = { message -> showToast(message) },
                        )
                    }
                }
                composable<GenerateMpzPassDestination> { backStackEntry ->
                    WithAppBar(navController, "MpzPass generation") {
                        GenerateMpzPassScreen(
                            promptModel = promptModel,
                            documentTypeRepository = documentTypeRepository,
                            showToast = { message -> showToast(message) },
                        )
                    }
                }
                composable<SegmentedItemListDestination> { backstackEntry ->
                    WithAppBar(navController, "SegmentedItemList examples") {
                        SegmentedItemListScreen(
                            showToast = { message -> showToast(message) },
                            onNavigateToLazySegmentedItemList = {
                                navController.navigate(LazySegmentedItemListDestination)
                            }
                        )
                    }
                }
                composable<LazySegmentedItemListDestination> { backstackEntry ->
                    WithAppBar(navController, "LazySegmentedItemList example") {
                        LazySegmentedItemListScreen(
                            showToast = { message -> showToast(message) },
                        )
                    }
                }
                composable<DeviceCheckDestination> { backstackEntry ->
                    WithAppBar(navController, "DeviceCheck") {
                        DeviceCheckScreen(
                            showToast = { message -> showToast(message) },
                        )
                    }
                }
            }
        }
    }

    suspend fun viewDocument(documentId: String) {
        documentsToView.send(documentId)
    }

    private fun showToast(message: String) {
        CoroutineScope(Dispatchers.Main).launch {
            when (snackbarHostState.showSnackbar(
                message = message,
                actionLabel = "OK",
                duration = SnackbarDuration.Short,
            )) {
                SnackbarResult.Dismissed -> {
                }

                SnackbarResult.ActionPerformed -> {
                }
            }
        }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    fun WithAppBar(
        navController: NavController,
        title: String? = null,
        includeSettingsIcon: Boolean = true,
        content: @Composable () -> Unit,
    ) {
        val canGoBack = navController.previousBackStackEntry != null
        Scaffold(
            topBar = {
                TopAppBar(
                    title = { Text(text = title ?: TestAppConfiguration.appName) },
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer
                    ),
                    navigationIcon = {
                        if (canGoBack) {
                            IconButton(onClick = { navController.navigateUp() }) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                                    contentDescription = "Back"
                                )
                            }
                        }
                    },
                    actions = {
                        if (includeSettingsIcon) {
                            IconButton(onClick = { navController.navigate(SettingsDestination) }) {
                                Icon(
                                    imageVector = Icons.Filled.Settings,
                                    contentDescription = null
                                )
                            }
                        }
                    },
                )
            },
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                content()
            }
        }
    }
}
