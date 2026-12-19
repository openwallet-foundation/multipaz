package org.multipaz.testapp

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put
import multipazproject.samples.testapp.generated.resources.Res
import multipazproject.samples.testapp.generated.resources.av18_card_art
import multipazproject.samples.testapp.generated.resources.card_utopia_wholesale
import multipazproject.samples.testapp.generated.resources.driving_license_card_art
import multipazproject.samples.testapp.generated.resources.movie_ticket_cart_art
import multipazproject.samples.testapp.generated.resources.payment_card_art
import multipazproject.samples.testapp.generated.resources.photo_id_card_art
import multipazproject.samples.testapp.generated.resources.pid_card_art
import org.jetbrains.compose.resources.DrawableResource
import org.jetbrains.compose.resources.ExperimentalResourceApi
import org.jetbrains.compose.resources.getDrawableResourceBytes
import org.jetbrains.compose.resources.getSystemResourceEnvironment
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.credential.SecureAreaBoundCredential
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.document.Document
import org.multipaz.document.DocumentStore
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.DocumentCannedRequest
import org.multipaz.documenttype.DocumentType
import org.multipaz.documenttype.MultiDocumentCannedRequest
import org.multipaz.documenttype.SingleDocumentCannedRequest
import org.multipaz.documenttype.knowntypes.Aadhaar
import org.multipaz.documenttype.knowntypes.AgeVerification
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.utopia.knowntypes.Loyalty
import org.multipaz.utopia.knowntypes.DigitalPaymentCredential
import org.multipaz.utopia.knowntypes.DigitalPaymentCredentialSdJwt
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.documenttype.knowntypes.IDPass
import org.multipaz.documenttype.knowntypes.PhotoID
import org.multipaz.utopia.knowntypes.UtopiaMovieTicket
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.KeylessMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.sdjwt.credential.KeylessSdJwtVcCredential
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureArea
import org.multipaz.testapp.ui.DocumentCreationMode
import org.multipaz.util.Logger
import org.multipaz.util.truncateToWholeSeconds
import org.multipaz.verification.VerificationSession
import org.multipaz.verification.VerificationUtil
import org.multipaz.verification.VerifierIdentity
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant

object TestAppUtils {
    private const val TAG = "TestAppUtils"

    // The Longfellow ZK circuits can only hash a Mobile Security Object (MSO) up to roughly 2 KB,
    // and the MSO contains a digest for *every* issuer-signed element (not just the disclosed
    // ones). A full sample mdoc has too many elements, so its MSO overflows the circuit and proof
    // generation fails with MDOC_PROVER_TAGGED_MSO_TOO_BIG. To keep the in-app credentials usable
    // with ZK (matching how the issuer-server mints leaner credentials), we only provision the
    // mandatory elements plus the handful of attributes typically proven in ZK.
    private val ZK_FRIENDLY_NON_MANDATORY_ELEMENTS = setOf(
        "age_over_18",
        "age_over_21",
        "portrait",
        "given_name",
        "family_name",
        "birth_date",
    )

    // This domain is for MdocCredential using mdoc ECDSA/EdDSA authentication and requiring user authentication.
    const val CREDENTIAL_DOMAIN_MDOC_USER_AUTH = "mdoc_user_auth"

    // This domain is for MdocCredential using post-quantum ML-DSA authentication and requiring user authentication.
    const val CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ = "mdoc_user_auth_pq"

    // This domain is for MdocCredential using PQ/T hybrid composite authentication and requiring user authentication.
    const val CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT = "mdoc_user_auth_pqt"

    // This domain is for MdocCredential using mdoc ECDSA/EdDSA authentication and not requiring user authentication.
    const val CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH = "mdoc_no_user_auth"

    // This domain is for MdocCredential using post-quantum ML-DSA authentication and not requiring user authentication.
    const val CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQ = "mdoc_no_user_auth_pq"

    // This domain is for MdocCredential using PQ/T hybrid composite authentication and not requiring user authentication.
    const val CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQT = "mdoc_no_user_auth_pqt"

    // This domain is for MdocCredential using mdoc MAC authentication and requiring user authentication.
    const val CREDENTIAL_DOMAIN_MDOC_MAC_USER_AUTH = "mdoc_mac_user_auth"

    // This domain is for MdocCredential using mdoc MAC authentication and not requiring user authentication.
    const val CREDENTIAL_DOMAIN_MDOC_MAC_NO_USER_AUTH = "mdoc_mac_no_user_auth"

    // This domain is for KeyBoundMdocCredential with software-backed keys (no auth)
    const val CREDENTIAL_DOMAIN_MDOC_SOFTWARE = "mdoc_software"

    // This domain is for KeylessMdocCredential
    const val CREDENTIAL_DOMAIN_MDOC_KEYLESS = "mdoc_keyless"

    // This domain is for KeyBoundSdJwtVcCredential and requiring user authentication.
    const val CREDENTIAL_DOMAIN_SDJWT_USER_AUTH = "sdjwt_user_auth"

    // This domain is for KeyBoundSdJwtVcCredential and not requiring user authentication.
    const val CREDENTIAL_DOMAIN_SDJWT_NO_USER_AUTH = "sdjwt_no_user_auth"

    // This domain is for KeyBoundSdJwtVcCredential with software-backed keys (no auth)
    const val CREDENTIAL_DOMAIN_SDJWT_SOFTWARE = "sdjwt_software"

    // This domain is for KeylessSdJwtVcCredential
    const val CREDENTIAL_DOMAIN_SDJWT_KEYLESS = "sdjwt_keyless"

    suspend fun createProximityVerificationSession(
        app: App,
        request: DocumentCannedRequest,
        requestSdJwtVc: Boolean,
        deviceEngagement: ByteString,
        eReaderKey: EcPrivateKey,
        handover: DataItem,
        signRequest: Boolean = true,
        issuerIdentifiers: List<ByteString> = emptyList(),
        uniqueDocSetRequired: Boolean = true,
        forceVersion10: Boolean = false,
    ): VerificationSession {
        val requestDefinition = when (request) {
            is SingleDocumentCannedRequest -> if (requestSdJwtVc) {
                DcqlRequestDefinition(
                    dcql = request.jsonRequest!!.toDcql().toString(),
                    transactionData = request.toJsonTransactionData("cred1")
                )
            } else {
                DcqlRequestDefinition(
                    dcql = request.mdocRequest!!
                        .toDcql(app.zkSystemRepository.getAllZkSystemSpecs()).toString(),
                    transactionData = request.toJsonTransactionData("cred1")
                )
            }
            is MultiDocumentCannedRequest ->
                DcqlRequestDefinition(
                    dcql = request.dcqlString,
                    transactionData = request.transactionData?.let { text ->
                        Json.parseToJsonElement(text).jsonArray.map { it.toString() }
                    } ?: emptyList()
                )
        }
        val dcqlToUse = if (issuerIdentifiers.isNotEmpty()) {
            VerificationUtil.injectIssuerIdentifiersIntoDcql(
                Json.parseToJsonElement(requestDefinition.dcql).jsonObject,
                issuerIdentifiers
            ).toString()
        } else {
            requestDefinition.dcql
        }
        return VerificationUtil.generateVerificationSessionForDcql(
            requestTypes = setOf(VerificationSession.RequestType.ISO_18013_PROXIMITY),
            dcql = dcqlToUse,
            transactionData = requestDefinition.transactionData,
            verifierIdentities = buildList {
                if (signRequest) {
                    add(VerifierIdentity(app.readerKey))
                }
            },
            deviceEngagement = deviceEngagement,
            eReaderKey = eReaderKey,
            handover = handover,
            documentTypeRepository = app.documentTypeRepository,
            uniqueDocSetRequired = uniqueDocSetRequired,
            deviceRequestVersion = if (forceVersion10) "1.0" else null,
        )
    }

    fun generateEncodedSessionTranscript(
        encodedDeviceEngagement: ByteArray,
        handover: DataItem,
        eReaderKey: EcPublicKey
    ): ByteArray {
        val encodedEReaderKey = Cbor.encode(eReaderKey.toCoseKey().toDataItem())
        return Cbor.encode(
            buildCborArray {
                add(Tagged(24, Bstr(ByteString(encodedDeviceEngagement))))
                add(Tagged(24, Bstr(encodedEReaderKey)))
                add(handover)
            }
        ).toByteArray()
    }


    val provisionedDocumentTypes = listOf(
        DrivingLicense.getDocumentType(),
        PhotoID.getDocumentType(),
        EUPersonalID.getDocumentType(),
        UtopiaMovieTicket.getDocumentType(),
        AgeVerification.getDocumentType(),
        Loyalty.getDocumentType(),
        DigitalPaymentCredential.getDocumentType(),
    )

    internal fun isGivenNameElement(name: String, type: DocumentAttributeType): Boolean =
        name.startsWith("given_name") && type == DocumentAttributeType.String

    internal fun hybridPqComponent(algorithm: Algorithm): Algorithm? = when (algorithm) {
        Algorithm.ML_DSA_44_ES256, Algorithm.ML_DSA_44_ED25519 -> Algorithm.ML_DSA_44
        Algorithm.ML_DSA_65_ES256, Algorithm.ML_DSA_65_ES384 -> Algorithm.ML_DSA_65
        Algorithm.ML_DSA_87_ES384 -> Algorithm.ML_DSA_87
        else -> null
    }

    internal fun hybridTraditionalComponent(algorithm: Algorithm): Algorithm? = when (algorithm) {
        Algorithm.ML_DSA_44_ES256, Algorithm.ML_DSA_65_ES256 -> Algorithm.ESP256
        Algorithm.ML_DSA_65_ES384, Algorithm.ML_DSA_87_ES384 -> Algorithm.ESP384
        Algorithm.ML_DSA_44_ED25519 -> Algorithm.ED25519
        else -> null
    }

    internal fun resolveDeviceKeyAlgorithm(
        preferredAlgorithm: Algorithm,
        fallbackAlgorithm: Algorithm,
        supportedAlgorithms: Collection<Algorithm>,
    ): Algorithm {
        if (preferredAlgorithm in supportedAlgorithms) {
            return preferredAlgorithm
        }
        if (preferredAlgorithm.isHybridSigning) {
            hybridPqComponent(preferredAlgorithm)?.let { pqAlg ->
                if (pqAlg in supportedAlgorithms) {
                    return pqAlg
                }
            }
            hybridTraditionalComponent(preferredAlgorithm)?.let { tradAlg ->
                if (tradAlg in supportedAlgorithms) {
                    return tradAlg
                }
            }
        }
        return fallbackAlgorithm
    }

    internal fun mdocSignatureDomainsFor(
        useAuth: Boolean,
        preference: String,
    ): List<String> {
        val trad = if (useAuth) CREDENTIAL_DOMAIN_MDOC_USER_AUTH else CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH
        val pq = if (useAuth) CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ else CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQ
        val pqt = if (useAuth) CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT else CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQT
        return when (preference) {
            TestAppSettingsModel.MDOC_SIGNATURE_PREFERENCE_PQT ->
                listOf(pqt, pq, trad, CREDENTIAL_DOMAIN_MDOC_SOFTWARE)
            TestAppSettingsModel.MDOC_SIGNATURE_PREFERENCE_PQ ->
                listOf(pq, pqt, trad, CREDENTIAL_DOMAIN_MDOC_SOFTWARE)
            else ->
                listOf(trad, pqt, pq, CREDENTIAL_DOMAIN_MDOC_SOFTWARE)
        }
    }

    suspend fun provisionTestDocuments(
        documentCreationMode: DocumentCreationMode,
        documentStore: DocumentStore,
        secureArea: SecureArea,
        secureAreaCreateKeySettingsFunc: (
            challenge: ByteString,
            algorithm: Algorithm,
            userAuthenticationRequired: Boolean,
            validFrom: Instant,
            validUntil: Instant
        ) -> CreateKeySettings,
        dsKey: AsymmetricKey.X509Certified,
        deviceKeyAlgorithm: Algorithm,
        deviceKeyMacAlgorithm: Algorithm,
        numCredentialsPerDomain: Int,
        dsKeyPq: AsymmetricKey.X509Certified? = null,
        dsKeyPqt: AsymmetricKey.X509Certified? = null,
    ): String? {
        require(deviceKeyAlgorithm.isSigning)
        require(deviceKeyMacAlgorithm == Algorithm.UNSET || deviceKeyMacAlgorithm.isKeyAgreement)
        require(dsKeyPq == null || dsKeyPq.algorithm.isMlDsa)
        require(dsKeyPqt == null || dsKeyPqt.algorithm.isHybridSigning)
        when (documentCreationMode) {
            DocumentCreationMode.EUPID_WITH_10_CREDENTIALS,
            DocumentCreationMode.EUPID_WITH_10_CREDENTIALS_BATCH -> {
                return provisionCsaEuPid(
                    documentCreationMode == DocumentCreationMode.EUPID_WITH_10_CREDENTIALS_BATCH,
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    EUPersonalID.getDocumentType(),
                    "Erika",
                    "Erika's EU PID in CSA",
                    Res.drawable.pid_card_art
                )
            }
            DocumentCreationMode.DCQL_TEST_DOCUMENTS -> {
                dcqlTestProvisionSdJwtVc(
                    displayName = "Erika's PID",
                    typeDisplayName = "Freedonia PID",
                    cardArtResource = Res.drawable.pid_card_art,
                    vct = "https://credentials.example.com/identity_credential",
                    data = listOf(
                        "given_name" to JsonPrimitive("Erika"),
                        "family_name" to JsonPrimitive("Mustermann"),
                        "address" to buildJsonObject {
                            put("street_address", JsonPrimitive("Sample Street 123"))
                        }
                    ),
                    documentStore = documentStore,
                    secureArea = secureArea,
                    secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
                    dsKey = dsKey
                )
                dcqlTestProvisionSdJwtVc(
                    displayName = "Max's PID",
                    typeDisplayName = "Freedonia PID",
                    cardArtResource = Res.drawable.pid_card_art,
                    vct = "https://credentials.example.com/identity_credential",
                    data = listOf(
                        "given_name" to JsonPrimitive("Max"),
                        "family_name" to JsonPrimitive("Mustermann"),
                        "address" to buildJsonObject {
                            put("street_address", JsonPrimitive("Sample Street 456"))
                        }
                    ),
                    documentStore = documentStore,
                    secureArea = secureArea,
                    secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
                    dsKey = dsKey
                )
                dcqlTestProvisionSdJwtVc(
                    displayName = "Erika's PID",
                    typeDisplayName = "Elbonia PID",
                    cardArtResource = Res.drawable.photo_id_card_art,
                    vct = "https://othercredentials.example/pid",
                    data = listOf(
                        "given_name" to JsonPrimitive("Erika"),
                        "family_name" to JsonPrimitive("Mustermann"),
                        "address" to buildJsonObject {
                            put("street_address", JsonPrimitive("Sample Street 123"))
                        }
                    ),
                    documentStore = documentStore,
                    secureArea = secureArea,
                    secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
                    dsKey = dsKey
                )
                dcqlTestProvisionSdJwtVc(
                    displayName = "Erika's ID Card",
                    typeDisplayName = "Gotham City ID Card",
                    cardArtResource = Res.drawable.driving_license_card_art,
                    vct = "https://credentials.example.com/reduced_identity_credential",
                    data = listOf(
                        "given_name" to JsonPrimitive("Erika"),
                        "family_name" to JsonPrimitive("Mustermann"),
                    ),
                    documentStore = documentStore,
                    secureArea = secureArea,
                    secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
                    dsKey = dsKey
                )
                dcqlTestProvisionSdJwtVc(
                    displayName = "Erika's Residence Card",
                    typeDisplayName = "Gotham City Residence Card",
                    cardArtResource = Res.drawable.driving_license_card_art,
                    vct = "https://cred.example/residence_credential",
                    data = listOf(
                        "postal_code" to JsonPrimitive(90210),
                        "locality" to JsonPrimitive("Beverly Hills"),
                        "region" to JsonPrimitive("Los Angeles Basin"),
                    ),
                    documentStore = documentStore,
                    secureArea = secureArea,
                    secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
                    dsKey = dsKey
                )
                dcqlTestProvisionSdJwtVc(
                    displayName = "Erika's Reward Card",
                    typeDisplayName = "Earl's Market Sav4You",
                    cardArtResource = Res.drawable.movie_ticket_cart_art,
                    vct = "https://company.example/company_rewards",
                    data = listOf(
                        "rewards_number" to JsonPrimitive(24601),
                    ),
                    documentStore = documentStore,
                    secureArea = secureArea,
                    secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
                    dsKey = dsKey
                )
                return null
            }
            DocumentCreationMode.NORMAL -> {
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    DrivingLicense.getDocumentType(),
                    "Erika",
                    "Erika's Driving License",
                    Res.drawable.driving_license_card_art,
                    deviceKeyAuthorizedNamespaces = listOf(
                        PingTransaction.openId4VpMdocResponseNamespace,
                        TextAcceptanceTransaction.openId4VpMdocResponseNamespace,
                    ),
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                // A second, leaner mDL whose MSO is small enough for the Longfellow ZK circuits.
                // The full mDL above overflows the circuit (MDOC_PROVER_TAGGED_MSO_TOO_BIG), so we
                // also provision this ZK-friendly variant for proof-generation demos.
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    DrivingLicense.getDocumentType(),
                    "Erika",
                    "Erika's Driving License (ZKP-friendly)",
                    Res.drawable.driving_license_card_art,
                    zkFriendly = true,
                    deviceKeyAuthorizedNamespaces = listOf(
                        PingTransaction.openId4VpMdocResponseNamespace,
                        TextAcceptanceTransaction.openId4VpMdocResponseNamespace,
                    ),
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    PhotoID.getDocumentType(),
                    "Erika",
                    "Erika's Photo ID",
                    Res.drawable.photo_id_card_art,
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    PhotoID.getDocumentType(),
                    "Erika #2",
                    "Erika's Photo ID #2",
                    Res.drawable.photo_id_card_art,
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    PhotoID.getDocumentType(),
                    "Erika",
                    "Erika's Photo ID (ZKP-friendly)",
                    Res.drawable.photo_id_card_art,
                    zkFriendly = true,
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    EUPersonalID.getDocumentType(),
                    "Erika",
                    "Erika's EU PID",
                    Res.drawable.pid_card_art,
                    deviceKeyAuthorizedNamespaces = listOf(
                        PingTransaction.openId4VpMdocResponseNamespace,
                        TextAcceptanceTransaction.openId4VpMdocResponseNamespace,
                    ),
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    UtopiaMovieTicket.getDocumentType(),
                    "Erika",
                    "The Last Utopian",
                    Res.drawable.movie_ticket_cart_art,
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    UtopiaMovieTicket.getDocumentType(),
                    "Erika",
                    "One flew over the Utopian Nest",
                    Res.drawable.movie_ticket_cart_art,
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    UtopiaMovieTicket.getDocumentType(),
                    "Erika",
                    "Utopia! Utopia! Utopia!",
                    Res.drawable.movie_ticket_cart_art,
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    AgeVerification.getDocumentType(),
                    "Erika",
                    "Erika's Age Verification Credential",
                    Res.drawable.av18_card_art,
                    zkFriendly = true,
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    Loyalty.getDocumentType(),
                    "Erika",
                    "Erika's Loyalty ID",
                    Res.drawable.card_utopia_wholesale,
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                provisionDocument(
                    documentStore,
                    secureArea,
                    secureAreaCreateKeySettingsFunc,
                    dsKey,
                    deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm,
                    numCredentialsPerDomain,
                    DigitalPaymentCredential.getDocumentType(),
                    "Erika",
                    "Erika's Payment Card Credential",
                    Res.drawable.payment_card_art,
                    deviceKeyAuthorizedNamespaces = listOf(
                        PaymentTransaction.openId4VpMdocResponseNamespace,
                        PingTransaction.openId4VpMdocResponseNamespace,
                    ),
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                // Key-bound, so it can sign an AP2 delegation (DelegateTransaction).
                provisionDocument(
                    documentStore = documentStore,
                    secureArea = secureArea,
                    secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
                    dsKey = dsKey,
                    deviceKeyAlgorithm = deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm = deviceKeyMacAlgorithm,
                    numCredentialsPerDomain = numCredentialsPerDomain,
                    documentType = DigitalPaymentCredentialSdJwt.getDocumentType(),
                    givenNameOverride = "Erika",
                    displayName = "Erika's Payment Card (SD-JWT)",
                    cardArtResource = Res.drawable.payment_card_art
                )
                provisionDocument(
                    documentStore = documentStore,
                    secureArea = secureArea,
                    secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
                    dsKey = dsKey,
                    deviceKeyAlgorithm = deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm = deviceKeyMacAlgorithm,
                    numCredentialsPerDomain = numCredentialsPerDomain,
                    documentType = Aadhaar.getDocumentType(),
                    givenNameOverride = "Erika",
                    displayName = "Erika's Aadhaar",
                    cardArtResource = Res.drawable.pid_card_art,
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                provisionDocument(
                    documentStore = documentStore,
                    secureArea = secureArea,
                    secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
                    dsKey = dsKey,
                    deviceKeyAlgorithm = deviceKeyAlgorithm,
                    deviceKeyMacAlgorithm = deviceKeyMacAlgorithm,
                    numCredentialsPerDomain = numCredentialsPerDomain,
                    documentType = IDPass.getDocumentType(),
                    givenNameOverride = "Erika",
                    displayName = "Erika's ID pass",
                    cardArtResource = Res.drawable.pid_card_art,
                    dsKeyPq = dsKeyPq,
                    dsKeyPqt = dsKeyPqt,
                )
                return null
            }
        }
    }

    private suspend fun dcqlTestProvisionSdJwtVc(
        displayName: String,
        typeDisplayName: String,
        cardArtResource: DrawableResource,
        vct: String,
        data: List<Pair<String, JsonElement>>,
        documentStore: DocumentStore,
        secureArea: SecureArea,
        secureAreaCreateKeySettingsFunc: (
            challenge: ByteString,
            algorithm: Algorithm,
            userAuthenticationRequired: Boolean,
            validFrom: Instant,
            validUntil: Instant
        ) -> CreateKeySettings,
        dsKey: AsymmetricKey
    ): Document {
        val cardArt = getDrawableResourceBytes(
            getSystemResourceEnvironment(),
            cardArtResource,
        )

        val now = Clock.System.now().truncateToWholeSeconds()
        val signedAt = now - 1.hours
        val validFrom =  now - 1.hours
        val validUntil = now + 365.days
        val document = documentStore.createDocument(
            displayName = displayName,
            typeDisplayName = typeDisplayName,
            cardArt = ByteString(cardArt)
        )
        val identityAttributes = buildJsonObject {
            for ((claimName, claimValue) in data) {
                put(claimName, claimValue)
            }
        }
        addSdJwtVcCredentialWithData(
            document = document,
            vct = vct,
            identityAttributes = identityAttributes,
            signedAt = signedAt,
            validFrom = validFrom,
            validUntil = validUntil,
            secureArea = secureArea,
            secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
            dsKey = dsKey,
        )
        return document
    }

    private suspend fun addSdJwtVcCredentialWithData(
        document: Document,
        vct: String,
        identityAttributes: JsonObject,
        signedAt: Instant,
        validFrom: Instant,
        validUntil: Instant,
        secureArea: SecureArea,
        secureAreaCreateKeySettingsFunc: (
            challenge: ByteString,
            algorithm: Algorithm,
            userAuthenticationRequired: Boolean,
            validFrom: Instant,
            validUntil: Instant
        ) -> CreateKeySettings,
        dsKey: AsymmetricKey,
    ) {
        for (domain in listOf(CREDENTIAL_DOMAIN_SDJWT_NO_USER_AUTH, CREDENTIAL_DOMAIN_SDJWT_USER_AUTH)) {
            val credential = KeyBoundSdJwtVcCredential.create(
                document = document,
                asReplacementForIdentifier = null,
                domain = domain,
                secureArea = secureArea,
                vct = vct,
                createKeySettings = secureAreaCreateKeySettingsFunc(
                    ByteString(),
                    Algorithm.ESP256,
                    if (domain == CREDENTIAL_DOMAIN_SDJWT_USER_AUTH) true else false,
                    validFrom,
                    validUntil,
                )
            )

            val sdJwt = SdJwt.create(
                issuerKey = dsKey,
                kbKey = (credential as? SecureAreaBoundCredential)?.let {
                    it.secureArea.getKeyInfo(
                        it.alias
                    ).publicKey
                },
                claims = identityAttributes,
                nonSdClaims = buildJsonObject {
                    put("iss", "https://example-issuer.com")
                    put("vct", credential.vct)
                    put("iat", signedAt.epochSeconds)
                    put("nbf", validFrom.epochSeconds)
                    put("exp", validUntil.epochSeconds)
                },
            )
            credential.certify(sdJwt.compactSerialization.encodeToByteString())
        }
    }

    @OptIn(ExperimentalResourceApi::class)
    private suspend fun provisionCsaEuPid(
        useBatching: Boolean,
        documentStore: DocumentStore,
        secureArea: SecureArea,
        secureAreaCreateKeySettingsFunc: (
            challenge: ByteString,
            algorithm: Algorithm,
            userAuthenticationRequired: Boolean,
            validFrom: Instant,
            validUntil: Instant
        ) -> CreateKeySettings,
        dsKey: AsymmetricKey.X509Certified,
        deviceKeyAlgorithm: Algorithm,
        deviceKeyMacAlgorithm: Algorithm,
        documentType: DocumentType,
        givenNameOverride: String,
        displayName: String,
        cardArtResource: DrawableResource,
    ): String? {
        val cardArt = getDrawableResourceBytes(
            getSystemResourceEnvironment(),
            cardArtResource,
        )

        val document = documentStore.createDocument(
            displayName = displayName,
            typeDisplayName = documentType.displayName,
            cardArt = ByteString(cardArt),
        )

        val now = Clock.System.now().truncateToWholeSeconds()
        val signedAt = now - 1.hours
        val validFrom =  now - 1.hours
        val validUntil = now + 365.days

        return addMdocCredentialsSameType(
            useBatching = useBatching,
            document = document,
            documentType = documentType,
            secureArea = secureArea,
            secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
            deviceKeyAlgorithm = deviceKeyAlgorithm,
            deviceKeyMacAlgorithm = deviceKeyMacAlgorithm,
            signedAt = signedAt,
            validFrom = validFrom,
            validUntil = validUntil,
            dsKey = dsKey,
            numCredentialsPerDomain = 10,
            givenNameOverride = givenNameOverride
        )
    }

    @OptIn(ExperimentalResourceApi::class)
    private suspend fun provisionDocument(
        documentStore: DocumentStore,
        secureArea: SecureArea,
        secureAreaCreateKeySettingsFunc: (
            challenge: ByteString,
            algorithm: Algorithm,
            userAuthenticationRequired: Boolean,
            validFrom: Instant,
            validUntil: Instant
        ) -> CreateKeySettings,
        dsKey: AsymmetricKey.X509Certified,
        deviceKeyAlgorithm: Algorithm,
        deviceKeyMacAlgorithm: Algorithm,
        numCredentialsPerDomain: Int,
        documentType: DocumentType,
        givenNameOverride: String,
        displayName: String,
        cardArtResource: DrawableResource,
        zkFriendly: Boolean = false,
        deviceKeyAuthorizedNamespaces: List<String> = emptyList(),
        deviceKeyAuthorizedDataElements: Map<String, List<String>> = emptyMap(),
        dsKeyPq: AsymmetricKey.X509Certified? = null,
        dsKeyPqt: AsymmetricKey.X509Certified? = null,
    ) {
        val cardArt = getDrawableResourceBytes(
            getSystemResourceEnvironment(),
            cardArtResource,
        )

        val document = documentStore.createDocument(
            displayName = displayName,
            typeDisplayName = documentType.displayName,
            cardArt = ByteString(cardArt),
        )

        val now = Clock.System.now().truncateToWholeSeconds()
        val signedAt = now - 1.hours
        val validFrom =  now - 1.hours
        val validUntil = now + 365.days

        if (documentType.mdocDocumentType != null) {
            addMdocCredentials(
                document = document,
                documentType = documentType,
                secureArea = secureArea,
                secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
                deviceKeyAlgorithm = deviceKeyAlgorithm,
                deviceKeyMacAlgorithm = deviceKeyMacAlgorithm,
                signedAt = signedAt,
                validFrom = validFrom,
                validUntil = validUntil,
                dsKey = dsKey,
                numCredentialsPerDomain = numCredentialsPerDomain,
                givenNameOverride = givenNameOverride,
                displayName = displayName,
                zkFriendly = zkFriendly,
                deviceKeyAuthorizedNamespaces = deviceKeyAuthorizedNamespaces,
                deviceKeyAuthorizedDataElements = deviceKeyAuthorizedDataElements,
                dsKeyPq = dsKeyPq,
                dsKeyPqt = dsKeyPqt,
            )
        }

        if (documentType.jsonDocumentType != null) {
            addSdJwtVcCredentials(
                document = document,
                documentType = documentType,
                secureArea = secureArea,
                secureAreaCreateKeySettingsFunc = secureAreaCreateKeySettingsFunc,
                deviceKeyAlgorithm = deviceKeyAlgorithm,
                signedAt = signedAt,
                validFrom = validFrom,
                validUntil = validUntil,
                dsKey = dsKey,
                numCredentialsPerDomain = numCredentialsPerDomain,
                givenNameOverride = givenNameOverride,
                displayName = displayName,
            )
        }
    }

    private fun computeDeviceKeyAuthorizedNamespaces(
        deviceKeyAuthorizedNamespaces: List<String>,
    ): List<String> = if (ISO_18013_TRANSACTION_DATA_NAMESPACE in deviceKeyAuthorizedNamespaces) {
        deviceKeyAuthorizedNamespaces
    } else {
        deviceKeyAuthorizedNamespaces + ISO_18013_TRANSACTION_DATA_NAMESPACE
    }

    private fun computeDeviceKeyAuthorizedDataElements(
        documentType: DocumentType,
        deviceKeyAuthorizedDataElements: Map<String, List<String>>,
        authorizedNamespaces: List<String>,
    ): Map<String, List<String>> {
        // ISO/IEC 18013-5 §9.1.2.4 forbids listing a namespace in both AuthorizedNameSpaces
        // and AuthorizedDataElements.
        val filtered = deviceKeyAuthorizedDataElements.filterKeys { it !in authorizedNamespaces }
        if (documentType.mdocDocumentType?.supportsPortraitImageEquivalence == null ||
            ISO_23220_5_CHV_1_NAMESPACE in authorizedNamespaces
        ) {
            return filtered
        }
        val existing = filtered[ISO_23220_5_CHV_1_NAMESPACE] ?: emptyList()
        return if (!existing.contains(ISO_23220_5_CHV_1_DATA_ELEMENT)) {
            filtered + (
                ISO_23220_5_CHV_1_NAMESPACE to (existing + ISO_23220_5_CHV_1_DATA_ELEMENT)
            )
        } else {
            filtered
        }
    }

    internal suspend fun addMdocCredentials(
        document: Document,
        documentType: DocumentType,
        secureArea: SecureArea,
        secureAreaCreateKeySettingsFunc: (
            challenge: ByteString,
            algorithm: Algorithm,
            userAuthenticationRequired: Boolean,
            validFrom: Instant,
            validUntil: Instant
        ) -> CreateKeySettings,
        deviceKeyAlgorithm: Algorithm,
        deviceKeyMacAlgorithm: Algorithm,
        signedAt: Instant,
        validFrom: Instant,
        validUntil: Instant,
        dsKey: AsymmetricKey.X509Certified,
        numCredentialsPerDomain: Int,
        givenNameOverride: String,
        displayName: String,
        zkFriendly: Boolean = false,
        deviceKeyAuthorizedNamespaces: List<String> = emptyList(),
        deviceKeyAuthorizedDataElements: Map<String, List<String>> = emptyMap(),
        dsKeyPq: AsymmetricKey.X509Certified? = null,
        dsKeyPqt: AsymmetricKey.X509Certified? = null,
    ) {
        require(dsKeyPq == null || dsKeyPq.algorithm.isMlDsa) {
            "dsKeyPq must use an ML-DSA algorithm, got ${dsKeyPq?.algorithm}"
        }
        require(dsKeyPqt == null || dsKeyPqt.algorithm.isHybridSigning) {
            "dsKeyPqt must use a PQ/T hybrid signing algorithm, got ${dsKeyPqt?.algorithm}"
        }
        val isMovieTicket = documentType.mdocDocumentType?.docType == UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE
        // AgeVerification already curates 13 sample elements (~764-byte MSO) specifically to stay
        // within Longfellow's [256, ~2200]-byte MSO bounds; filtering it down to only age_over_18
        // and age_over_21 would shrink its MSO below the 256-byte minimum.
        val filterElementsForZk = zkFriendly &&
            documentType.mdocDocumentType?.docType != AgeVerification.AV_DOCTYPE
        val issuerNamespaces = buildIssuerNamespaces {
            for ((nsName, ns) in documentType.mdocDocumentType?.namespaces!!) {
                addNamespace(nsName) {
                    for ((deName, de) in ns.dataElements) {
                        if (filterElementsForZk &&
                            !de.mandatory &&
                            de.attribute.identifier !in ZK_FRIENDLY_NON_MANDATORY_ELEMENTS) {
                            continue
                        }
                        val sampleValue = de.attribute.sampleValueMdoc
                        if (sampleValue != null) {
                            val value = if (isGivenNameElement(deName, de.attribute.type)) {
                                Tstr(givenNameOverride)
                            } else if (isMovieTicket && deName == "movie") {
                                Tstr(displayName)
                            } else {
                                sampleValue
                            }
                            addDataElement(deName, value)
                        } else {
                            Logger.w(TAG, "No sample value for data element $deName")
                        }
                    }
                }
            }
        }

        // TEMPORARY: the Longfellow ZK circuit requires deviceKeyInfo to hold only "deviceKey",
        // so a keyAuthorizations entry makes proof generation fail
        // (MDOC_PROVER_GENERAL_FAILURE). Until that is fixed in Longfellow
        // (https://github.com/longfellow-zk/longfellow-zk/issues/220), a ZKP-friendly
        // document is issued without any key authorizations. Remove this once it is fixed.
        val effectiveAuthorizedNamespaces =
            if (zkFriendly) emptyList() else computeDeviceKeyAuthorizedNamespaces(deviceKeyAuthorizedNamespaces)
        val effectiveAuthorizedDataElements = if (zkFriendly) {
            emptyMap()
        } else {
            computeDeviceKeyAuthorizedDataElements(
                documentType,
                deviceKeyAuthorizedDataElements,
                effectiveAuthorizedNamespaces,
            )
        }

        if (!documentType.mdocDocumentType!!.keyBound) {
            val signatureAlgorithm = dsKey.algorithm.curve?.defaultSigningAlgorithm ?: dsKey.algorithm
            val mdocCredential = KeylessMdocCredential.create(
                document = document,
                asReplacementForIdentifier = null,
                domain = CREDENTIAL_DOMAIN_MDOC_KEYLESS,
                docType = documentType.mdocDocumentType!!.docType,
            )
            val mso = MobileSecurityObject(
                version = "1.0",
                docType = documentType.mdocDocumentType!!.docType,
                signedAt = signedAt,
                validFrom = validFrom,
                validUntil = validUntil,
                expectedUpdate = null,
                digestAlgorithm = Algorithm.SHA256,
                valueDigests = issuerNamespaces.getValueDigests(Algorithm.SHA256),
                deviceKey = null,
            )
            val taggedEncodedMso = Cbor.encode(
                Tagged(
                    Tagged.ENCODED_CBOR,
                    Bstr(Cbor.encode(mso.toDataItem()))
                )
            )
            val protectedHeaders = mapOf<CoseLabel, DataItem>(
                Pair(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG),
                    signatureAlgorithm.coseAlgorithmIdentifier!!.toDataItem()
                ),
                Pair(
                    CoseNumberLabel(Cose.COSE_LABEL_X5T),
                    dsKey.certChain.toCoseX5t()
                )
            )
            val unprotectedHeaders = mapOf<CoseLabel, DataItem>(
                Pair(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN),
                    dsKey.certChain.toCoseX5Chain()
                )
            )
            val encodedIssuerAuth = Cbor.encode(
                Cose.coseSign1Sign(
                    dsKey,
                    taggedEncodedMso,
                    true,
                    protectedHeaders,
                    unprotectedHeaders
                ).toDataItem()
            )
            val issuerProvidedAuthenticationData = Cbor.encode(
                buildCborMap {
                    put("nameSpaces", issuerNamespaces.toDataItem())
                    put("issuerAuth", RawCbor(encodedIssuerAuth))
                }
            )
            mdocCredential.certify(issuerProvidedAuthenticationData)
            return
        }

        // Create authentication keys...
        data class MdocDomainSpec(
            val domain: String,
            val userAuthRequired: Boolean,
            val signingKey: AsymmetricKey.X509Certified,
            val deviceAlgorithm: Algorithm,
        )
        val domainSpecs = buildList {
            add(MdocDomainSpec(CREDENTIAL_DOMAIN_MDOC_USER_AUTH, true, dsKey, deviceKeyAlgorithm))
            add(MdocDomainSpec(CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH, false, dsKey, deviceKeyAlgorithm))
            if (deviceKeyMacAlgorithm != Algorithm.UNSET) {
                add(MdocDomainSpec(CREDENTIAL_DOMAIN_MDOC_MAC_USER_AUTH, true, dsKey, deviceKeyMacAlgorithm))
                add(MdocDomainSpec(CREDENTIAL_DOMAIN_MDOC_MAC_NO_USER_AUTH, false, dsKey, deviceKeyMacAlgorithm))
            }
            if (dsKeyPq != null) {
                val pqDeviceAlg = resolveDeviceKeyAlgorithm(
                    preferredAlgorithm = dsKeyPq.algorithm,
                    fallbackAlgorithm = deviceKeyAlgorithm,
                    supportedAlgorithms = secureArea.supportedAlgorithms,
                )
                add(MdocDomainSpec(CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ, true, dsKeyPq, pqDeviceAlg))
                add(MdocDomainSpec(CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQ, false, dsKeyPq, pqDeviceAlg))
            }
            if (dsKeyPqt != null) {
                val pqtDeviceAlg = resolveDeviceKeyAlgorithm(
                    preferredAlgorithm = dsKeyPqt.algorithm,
                    fallbackAlgorithm = deviceKeyAlgorithm,
                    supportedAlgorithms = secureArea.supportedAlgorithms,
                )
                add(MdocDomainSpec(CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT, true, dsKeyPqt, pqtDeviceAlg))
                add(MdocDomainSpec(CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQT, false, dsKeyPqt, pqtDeviceAlg))
            }
        }

        for (spec in domainSpecs) {
            val sigAlg = spec.signingKey.algorithm.curve?.defaultSigningAlgorithm ?: spec.signingKey.algorithm

            for (n in 1..numCredentialsPerDomain) {
                val mdocCredential = KeyBoundMdocCredential.create(
                    document = document,
                    asReplacementForIdentifier = null,
                    domain = spec.domain,
                    secureArea = secureArea,
                    docType = documentType.mdocDocumentType!!.docType,
                    createKeySettings = secureAreaCreateKeySettingsFunc(
                        "Challenge".encodeToByteString(),
                        spec.deviceAlgorithm,
                        spec.userAuthRequired,
                        validFrom,
                        validUntil
                    )
                )

                // Generate an MSO and issuer-signed data for this authentication key.
                val mso = MobileSecurityObject(
                    version = "1.0",
                    docType = documentType.mdocDocumentType!!.docType,
                    signedAt = signedAt,
                    validFrom = validFrom,
                    validUntil = validUntil,
                    expectedUpdate = null,
                    digestAlgorithm = Algorithm.SHA256,
                    valueDigests = issuerNamespaces.getValueDigests(Algorithm.SHA256),
                    deviceKey = mdocCredential.getAttestation().publicKey,
                    deviceKeyAuthorizedNamespaces = effectiveAuthorizedNamespaces,
                    deviceKeyAuthorizedDataElements = effectiveAuthorizedDataElements,
                )
                val taggedEncodedMso = Cbor.encode(Tagged(
                    Tagged.ENCODED_CBOR,
                    Bstr(Cbor.encode(mso.toDataItem())))
                )

                // IssuerAuth is a COSE_Sign1 where payload is MobileSecurityObjectBytes
                //
                // MobileSecurityObjectBytes = #6.24(bstr .cbor MobileSecurityObject)
                //
                // Longfellow ZK v6/v7 circuits hardcode the COSE_Sign1 protected headers as
                // {1: -7} (alg = ES256 only), so adding x5t (label 34) changes the signed MSO
                // digest and causes proof generation to fail with MDOC_PROVER_GENERAL_FAILURE.
                val protectedHeaders = buildMap<CoseLabel, DataItem> {
                    put(
                        CoseNumberLabel(Cose.COSE_LABEL_ALG),
                        sigAlg.coseAlgorithmIdentifier!!.toDataItem()
                    )
                    if (!(zkFriendly && sigAlg == Algorithm.ES256)) {
                        put(
                            CoseNumberLabel(Cose.COSE_LABEL_X5T),
                            spec.signingKey.certChain.toCoseX5t()
                        )
                    }
                }
                val unprotectedHeaders = mapOf<CoseLabel, DataItem>(
                    Pair(
                        CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN),
                        spec.signingKey.certChain.toCoseX5Chain()
                    )
                )
                val encodedIssuerAuth = Cbor.encode(
                    Cose.coseSign1Sign(
                        spec.signingKey,
                        taggedEncodedMso,
                        true,
                        protectedHeaders,
                        unprotectedHeaders
                    ).toDataItem()
                )
                val issuerProvidedAuthenticationData = Cbor.encode(
                    buildCborMap {
                        put("nameSpaces", issuerNamespaces.toDataItem())
                        put("issuerAuth", RawCbor(encodedIssuerAuth))
                    }
                )

                // Now that we have issuer-provided authentication data we certify the authentication key.
                mdocCredential.certify(issuerProvidedAuthenticationData)
            }
        }

    }

    private suspend fun addMdocCredentialsSameType(
        useBatching: Boolean,
        document: Document,
        documentType: DocumentType,
        secureArea: SecureArea,
        secureAreaCreateKeySettingsFunc: (
            challenge: ByteString,
            algorithm: Algorithm,
            userAuthenticationRequired: Boolean,
            validFrom: Instant,
            validUntil: Instant
        ) -> CreateKeySettings,
        deviceKeyAlgorithm: Algorithm,
        deviceKeyMacAlgorithm: Algorithm,
        signedAt: Instant,
        validFrom: Instant,
        validUntil: Instant,
        dsKey: AsymmetricKey.X509Certified,
        numCredentialsPerDomain: Int,
        givenNameOverride: String,
        deviceKeyAuthorizedNamespaces: List<String> = emptyList(),
        deviceKeyAuthorizedDataElements: Map<String, List<String>> = emptyMap(),
    ): String? {
        val issuerNamespaces = buildIssuerNamespaces {
            for ((nsName, ns) in documentType.mdocDocumentType?.namespaces!!) {
                addNamespace(nsName) {
                    for ((deName, de) in ns.dataElements) {
                        val sampleValue = de.attribute.sampleValueMdoc
                        if (sampleValue != null) {
                            val value = if (isGivenNameElement(deName, de.attribute.type)) {
                                Tstr(givenNameOverride)
                            } else {
                                sampleValue
                            }
                            addDataElement(deName, value)
                        }
                    }
                }
            }
        }

        val domain = CREDENTIAL_DOMAIN_MDOC_USER_AUTH
        val algorithm = deviceKeyAlgorithm

        val (credentials, openid4vciAttestationCompactSerialization) = if (useBatching) {
            KeyBoundMdocCredential.createBatch(
                numberOfCredentials = 10,
                document = document,
                domain = CREDENTIAL_DOMAIN_MDOC_USER_AUTH,
                secureArea = secureArea,
                docType = documentType.mdocDocumentType!!.docType,
                createKeySettings = secureAreaCreateKeySettingsFunc(
                    "Challenge".encodeToByteString(),
                    deviceKeyAlgorithm,
                    true,
                    validFrom,
                    validUntil
                )
            )
        } else {
            val creds = mutableListOf<KeyBoundMdocCredential>()
            for (n in 1..numCredentialsPerDomain) {
                val mdocCredential = KeyBoundMdocCredential.create(
                    document = document,
                    asReplacementForIdentifier = null,
                    domain = CREDENTIAL_DOMAIN_MDOC_USER_AUTH,
                    secureArea = secureArea,
                    docType = documentType.mdocDocumentType!!.docType,
                    createKeySettings = secureAreaCreateKeySettingsFunc(
                        "Challenge".encodeToByteString(),
                        deviceKeyAlgorithm,
                        true,
                        validFrom,
                        validUntil
                    )
                )
                creds.add(mdocCredential)
            }
            Pair(creds, null)
        }

        val effectiveAuthorizedNamespaces = computeDeviceKeyAuthorizedNamespaces(
            deviceKeyAuthorizedNamespaces
        )
        val effectiveAuthorizedDataElements = computeDeviceKeyAuthorizedDataElements(
            documentType,
            deviceKeyAuthorizedDataElements,
            effectiveAuthorizedNamespaces,
        )

        val signatureAlgorithm = dsKey.algorithm.curve?.defaultSigningAlgorithm ?: dsKey.algorithm
        for (mdocCredential in credentials) {
            // Generate an MSO and issuer-signed data for this authentication key.
            val mso = MobileSecurityObject(
                version = "1.0",
                docType = documentType.mdocDocumentType!!.docType,
                signedAt = signedAt,
                validFrom = validFrom,
                validUntil = validUntil,
                expectedUpdate = null,
                digestAlgorithm = Algorithm.SHA256,
                valueDigests = issuerNamespaces.getValueDigests(Algorithm.SHA256),
                deviceKey = mdocCredential.getAttestation().publicKey,
                deviceKeyAuthorizedNamespaces = effectiveAuthorizedNamespaces,
                deviceKeyAuthorizedDataElements = effectiveAuthorizedDataElements,
            )
            val taggedEncodedMso = Cbor.encode(Tagged(
                Tagged.ENCODED_CBOR,
                Bstr(Cbor.encode(mso.toDataItem())))
            )

            // IssuerAuth is a COSE_Sign1 where payload is MobileSecurityObjectBytes
            //
            // MobileSecurityObjectBytes = #6.24(bstr .cbor MobileSecurityObject)
            //
            val protectedHeaders = mapOf<CoseLabel, DataItem>(
                Pair(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG),
                    signatureAlgorithm.coseAlgorithmIdentifier!!.toDataItem()
                ),
                Pair(
                    CoseNumberLabel(Cose.COSE_LABEL_X5T),
                    dsKey.certChain.toCoseX5t()
                )
            )
            val unprotectedHeaders = mapOf<CoseLabel, DataItem>(
                Pair(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN),
                    dsKey.certChain.toCoseX5Chain()
                )
            )
            val encodedIssuerAuth = Cbor.encode(
                Cose.coseSign1Sign(
                    dsKey,
                    taggedEncodedMso,
                    true,
                    protectedHeaders,
                    unprotectedHeaders
                ).toDataItem()
            )
            val issuerProvidedAuthenticationData = Cbor.encode(
                buildCborMap {
                    put("nameSpaces", issuerNamespaces.toDataItem())
                    put("issuerAuth", RawCbor(encodedIssuerAuth))
                }
            )

            // Now that we have issuer-provided authentication data we certify the authentication key.
            mdocCredential.certify(issuerProvidedAuthenticationData)
        }
        return openid4vciAttestationCompactSerialization
    }

    // Technically - according to RFC 7800 at least - SD-JWT could do MACing too but it would
    // need to be specced out in e.g. SD-JWT VC profile where to get the public key from the
    // recipient. So for now, we only support signing.
    //
    private suspend fun addSdJwtVcCredentials(
        document: Document,
        documentType: DocumentType,
        secureArea: SecureArea,
        secureAreaCreateKeySettingsFunc: (
            challenge: ByteString,
            algorithm: Algorithm,
            userAuthenticationRequired: Boolean,
            validFrom: Instant,
            validUntil: Instant
        ) -> CreateKeySettings,
        deviceKeyAlgorithm: Algorithm,
        signedAt: Instant,
        validFrom: Instant,
        validUntil: Instant,
        dsKey: AsymmetricKey,
        numCredentialsPerDomain: Int,
        givenNameOverride: String,
        displayName: String,
    ) {
        if (documentType.jsonDocumentType == null) {
            return
        }

        val isMovieTicket = documentType.jsonDocumentType?.vct == UtopiaMovieTicket.MOVIE_TICKET_VCT
        val identityAttributes = buildJsonObject {
            for ((claimName, attribute) in documentType.jsonDocumentType!!.claims) {
                // Skip sub-claims.
                if (claimName.contains('.')) {
                    continue
                }
                val sampleValue = attribute.sampleValueJson
                if (sampleValue != null) {
                    val value = if (isGivenNameElement(claimName, attribute.type)) {
                        JsonPrimitive(givenNameOverride)
                    } else if (isMovieTicket && claimName == "movie") {
                        JsonPrimitive(displayName)
                    } else {
                        sampleValue
                    }
                    put(claimName, value)
                }
            }
        }

        val (domains, numCredentialsPerDomainAdj) = if (documentType.jsonDocumentType!!.keyBound) {
            Pair(listOf(CREDENTIAL_DOMAIN_SDJWT_USER_AUTH, CREDENTIAL_DOMAIN_SDJWT_NO_USER_AUTH), numCredentialsPerDomain)
        } else {
            // No point in having multiple credentials for keyless credentials..
            Pair(listOf(CREDENTIAL_DOMAIN_SDJWT_KEYLESS), 1)
        }
        for (domain in domains) {
            for (n in 1..numCredentialsPerDomainAdj) {
                val credential = if (documentType.jsonDocumentType!!.keyBound) {
                    val userAuthenticationRequired = (domain == CREDENTIAL_DOMAIN_SDJWT_USER_AUTH)
                    KeyBoundSdJwtVcCredential.create(
                        document = document,
                        asReplacementForIdentifier = null,
                        domain = domain,
                        secureArea = secureArea,
                        vct = documentType.jsonDocumentType!!.vct,
                        createKeySettings = secureAreaCreateKeySettingsFunc(
                            "Challenge".encodeToByteString(),
                            deviceKeyAlgorithm,
                            userAuthenticationRequired,
                            validFrom,
                            validUntil
                        )
                    )
                } else {
                    KeylessSdJwtVcCredential.create(
                        document = document,
                        asReplacementForIdentifier = null,
                        domain = domain,
                        vct = documentType.jsonDocumentType!!.vct,
                    )
                }

                val kbKey = (credential as? SecureAreaBoundCredential)?.getAttestation()?.publicKey
                val sdJwt = SdJwt.create(
                    issuerKey = dsKey,
                    kbKey = kbKey,
                    claims = identityAttributes,
                    nonSdClaims = buildJsonObject {
                        put("iss", "https://example-issuer.com")
                        put("vct", credential.vct)
                        put("iat", signedAt.epochSeconds)
                        put("nbf", validFrom.epochSeconds)
                        put("exp", validUntil.epochSeconds)
                    },
                )
                credential.certify(sdJwt.compactSerialization.encodeToByteString())
            }
        }
    }

}
