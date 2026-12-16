package org.multipaz.mdoc

import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlinx.coroutines.test.runTest
import kotlinx.datetime.LocalDate
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cbor.toDataItemFullDate
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.credential.Credential
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPrivateKeyDoubleCoordinate
import org.multipaz.crypto.EcPrivateKeyOkp
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.Hkdf
import org.multipaz.crypto.X509Cert
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.TransactionType
import org.multipaz.documenttype.TransactionUserInput
import org.multipaz.mdoc.TestVectorsSecondEdition as TV
import org.multipaz.mdoc.connectionmethod.MdocConnectionMethod
import org.multipaz.mdoc.connectionmethod.MdocEngagementType
import org.multipaz.mdoc.devicesigned.DeviceAuth
import org.multipaz.mdoc.engagement.Capability
import org.multipaz.mdoc.engagement.DeviceEngagement
import org.multipaz.mdoc.engagement.ReaderEngagement
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.nfc.MdocHandoverType
import org.multipaz.mdoc.nfc.MdocNfcCceEngagementHelper
import org.multipaz.mdoc.nfc.MdocNfcEngagementHelper
import org.multipaz.mdoc.nfc.MdocReaderNfcEngagementType
import org.multipaz.mdoc.nfc.MdocReaderNfcHandoverOptions
import org.multipaz.mdoc.nfc.mdocReaderNfcHandover
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocuments
import org.multipaz.mdoc.response.EncryptedDocumentsPlaintext
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.rical.SignedRical
import org.multipaz.mdoc.role.MdocRole
import org.multipaz.mdoc.sessionencryption.SessionEncryption
import org.multipaz.mdoc.transport.deriveBleIdent
import org.multipaz.mdoc.transport.encapsulateInDo53
import org.multipaz.mdoc.transport.extractFromDo53
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.mdoc.zkp.ProofVerificationFailureException
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.nfc.AlternativeCarrierRecord
import org.multipaz.nfc.CollisionResolutionRecord
import org.multipaz.nfc.CommandApdu
import org.multipaz.nfc.HandoverRequestRecord
import org.multipaz.nfc.HandoverSelectRecord
import org.multipaz.nfc.NdefMessage
import org.multipaz.nfc.Nfc
import org.multipaz.nfc.NfcIsoTag
import org.multipaz.nfc.ResponseApdu
import org.multipaz.nfc.ServiceParameterRecord
import org.multipaz.nfc.ServiceSelectRecord
import org.multipaz.nfc.TnepStatusRecord
import org.multipaz.presentment.DocumentStoreTestHarness
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.mdocPresentmentGenerateResponse
import org.multipaz.presentment.mdocPresentmentObtainConsent
import org.multipaz.request.RequestedClaim
import org.multipaz.revocation.CachingRevocationChecker
import org.multipaz.revocation.IdentifierList
import org.multipaz.revocation.RevocationCheckState
import org.multipaz.revocation.RevocationStatus
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.testUtilSetupCryptoProvider
import org.multipaz.trustmanagement.RicalTrustManager
import org.multipaz.trustmanagement.VicalTrustManager
import org.multipaz.util.appendUInt16
import org.multipaz.util.fromBase64Url
import org.multipaz.util.fromHex
import org.multipaz.util.fromHexByteString
import org.multipaz.util.getUInt16
import org.multipaz.util.truncateToWholeSeconds
import org.multipaz.verification.JsonVerifiedPresentation
import org.multipaz.verification.MdocVerifiedPresentation
import org.multipaz.verification.VerificationUtil
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Verifies ISO/IEC 18013-5 Second Edition FDIS Annex D test vectors (Clauses D.2 through D.7).
 */
class AnnexDSecondEditionTest {

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    private class AnnexDPaymentTransactionType(
        private val expectedAmountOverride: String? = null
    ) : TransactionType<AnnexDPaymentTransactionType.Payload>(
        displayName = "Payment",
        identifier = "com.example.payment"
    ) {
        data class Payload(
            val amount: String,
            val currency: String,
            val merchant: String,
        )

        override fun parseIso18013Request(dataItem: DataItem): Payload = Payload(
            amount = dataItem["amount"].asTstr,
            currency = dataItem["currency"].asTstr,
            merchant = dataItem["merchant"].asTstr,
        )

        override fun serializeIso18013Request(payload: Payload): DataItem = buildCborMap {
            put("amount", payload.amount)
            put("currency", payload.currency)
            put("merchant", payload.merchant)
        }

        override suspend fun generateMdocResponseElements(
            transactionData: TransactionData<Payload>,
            credential: Credential,
            userInput: TransactionUserInput?,
            docRequestId: Int?
        ): Map<String, DataItem> = buildMap {
            putAll(
                super.generateMdocResponseElements(
                    transactionData = transactionData,
                    credential = credential,
                    userInput = userInput,
                    docRequestId = docRequestId
                )
            )
            put("amount", transactionData.payload.amount.toDataItem())
            put("currency", transactionData.payload.currency.toDataItem())
            put("merchant", transactionData.payload.merchant.toDataItem())
        }

        override suspend fun verifyMdocResponse(
            transactionData: TransactionData<Payload>,
            responseElements: Map<String, DataItem>
        ) {
            super.verifyMdocResponse(transactionData, responseElements)
            val expectedAmount = expectedAmountOverride ?: transactionData.payload.amount
            val amount = responseElements["amount"]?.asTstr
                ?: throw IllegalStateException("Missing 'amount'")
            val currency = responseElements["currency"]?.asTstr
                ?: throw IllegalStateException("Missing 'currency'")
            val merchant = responseElements["merchant"]?.asTstr
                ?: throw IllegalStateException("Missing 'merchant'")
            if (amount != expectedAmount ||
                currency != transactionData.payload.currency ||
                merchant != transactionData.payload.merchant
            ) {
                throw IllegalStateException("Payment transaction response mismatch")
            }
        }
    }

    private class AnnexDZkSystem(
        private val expectedProof: ByteString,
        private val shouldFail: Boolean = false
    ) : ZkSystem {
        override val name: String = "com.example.zk"
        override val systemSpecs: List<ZkSystemSpec> = listOf(
            ZkSystemSpec(id = "zk1", system = "com.example.zk")
        )
        var verifyCalls: Int = 0
            private set

        override fun generateProof(
            zkSystemSpec: ZkSystemSpec,
            document: MdocDocument,
            sessionTranscript: DataItem,
            timestamp: Instant
        ): ZkDocument = throw UnsupportedOperationException("Not used in Annex D test")

        override fun getMatchingSystemSpec(
            zkSystemSpecs: List<ZkSystemSpec>,
            requestedClaims: List<RequestedClaim>
        ): ZkSystemSpec? = zkSystemSpecs.firstOrNull { it.id == "zk1" && it.system == name }

        override fun verifyProof(
            zkDocument: ZkDocument,
            zkSystemSpec: ZkSystemSpec,
            sessionTranscript: DataItem,
            atTime: Instant,
            maxTimestampDrift: Duration
        ) {
            verifyCalls++
            if (shouldFail ||
                zkSystemSpec.id != "zk1" ||
                zkDocument.documentData.zkSystemSpecId != "zk1" ||
                zkDocument.proof != expectedProof
            ) {
                throw ProofVerificationFailureException("Annex D stub proof mismatch")
            }
        }
    }

    private fun p256Key(dHex: String, xHex: String, yHex: String): EcPrivateKey =
        EcPrivateKeyDoubleCoordinate(EcCurve.P256, dHex.fromHex(), ByteString(xHex.fromHex()), ByteString(yHex.fromHex()))

    private fun okpKey(curve: EcCurve, dHex: String, xHex: String): EcPrivateKey =
        EcPrivateKeyOkp(curve, dHex.fromHex(), ByteString(xHex.fromHex()))

    private fun keyBySpec(curve: String, dHex: String, xHex: String, yHex: String?): EcPrivateKey =
        when (curve) {
            "P256" -> p256Key(dHex, xHex, yHex!!)
            "X25519" -> okpKey(EcCurve.X25519, dHex, xHex)
            "ED25519" -> okpKey(EcCurve.ED25519, dHex, xHex)
            else -> error("Unknown curve $curve")
        }

    private suspend fun parseAndVerifyIssuerAuth(encodedHex: String): MobileSecurityObject {
        val sign1 = CoseSign1.fromDataItem(Cbor.decode(encodedHex.fromHexByteString()))
        val chain = sign1.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]?.asX509CertChain
        assertNotNull(chain)
        val leafKey = chain.certificates.first().publicKey
        Cose.coseSign1Check(leafKey, null, sign1, Algorithm.ES256)
        val payload = assertNotNull(sign1.payload)
        val msoDataItem = Cbor.decode(payload).asTaggedEncodedCbor
        val rawValidation = MobileSecurityObject.validate(msoDataItem, now = ANNEX_D_TIME)
        assertFalse(rawValidation.hasErrors, "Raw MSO validation errors: ${rawValidation.errors}")
        val mso = MobileSecurityObject.fromDataItem(msoDataItem)
        val msoValidation = mso.validate(now = ANNEX_D_TIME)
        assertFalse(msoValidation.hasErrors, "MSO validation errors: ${msoValidation.errors}")
        return mso
    }

    private suspend fun assertValidIssuerNamespaces(doc: MdocDocument) {
        val nsResult = doc.issuerNamespaces.validate()
        assertFalse(nsResult.hasErrors, "IssuerNamespaces errors for ${doc.docType}: ${nsResult.errors}")
        val digestResult = doc.issuerNamespaces.validateAgainstMso(doc.mso)
        assertFalse(digestResult.hasErrors, "IssuerNamespaces/MSO errors for ${doc.docType}: ${digestResult.errors}")
    }

    /**
     * Annex D.2 & D.3: verifies loading all 30 private keys with [EcPrivateKeyDoubleCoordinate] (P-256)
     * and [EcPrivateKeyOkp] (X25519/Ed25519), [Crypto.sign]/[Crypto.checkSignature] round-trips (guarding
     * Ed25519 on [Crypto.supportedCurves]), and [CoseSign1.fromDataItem], [Cose.coseSign1Check],
     * [MobileSecurityObject.fromDataItem], and [MobileSecurityObject.validate] (raw CBOR, parsed MSO, and
     * expired-window rejection) for `C-MDL-A`, `C-MDL-A-REV`, `C-PHOTOID-A`, `C-DPC`, and `C-NKB`.
     */
    @Test
    fun testD3CredentialsAndD2Keys() = runTest {
        val allD2Keys = listOf(
            keyBySpec(TV.D2_K_IACA_CURVE, TV.D2_K_IACA_D, TV.D2_K_IACA_X, TV.D2_K_IACA_Y),
            keyBySpec(TV.D2_K_DS_CURVE, TV.D2_K_DS_D, TV.D2_K_DS_X, TV.D2_K_DS_Y),
            keyBySpec(TV.D2_K_ROOT_NONMDL_CURVE, TV.D2_K_ROOT_NONMDL_D, TV.D2_K_ROOT_NONMDL_X, TV.D2_K_ROOT_NONMDL_Y),
            keyBySpec(TV.D2_K_PHOTOID_CA_CURVE, TV.D2_K_PHOTOID_CA_D, TV.D2_K_PHOTOID_CA_X, TV.D2_K_PHOTOID_CA_Y),
            keyBySpec(TV.D2_K_DS_PHOTOID_CURVE, TV.D2_K_DS_PHOTOID_D, TV.D2_K_DS_PHOTOID_X, TV.D2_K_DS_PHOTOID_Y),
            keyBySpec(TV.D2_K_PAYMENT_CA_CURVE, TV.D2_K_PAYMENT_CA_D, TV.D2_K_PAYMENT_CA_X, TV.D2_K_PAYMENT_CA_Y),
            keyBySpec(TV.D2_K_DS_PAYMENT_CURVE, TV.D2_K_DS_PAYMENT_D, TV.D2_K_DS_PAYMENT_X, TV.D2_K_DS_PAYMENT_Y),
            keyBySpec(
                TV.D2_K_EVENTTICKET_CA_CURVE,
                TV.D2_K_EVENTTICKET_CA_D,
                TV.D2_K_EVENTTICKET_CA_X,
                TV.D2_K_EVENTTICKET_CA_Y
            ),
            keyBySpec(
                TV.D2_K_DS_EVENTTICKET_CURVE,
                TV.D2_K_DS_EVENTTICKET_D,
                TV.D2_K_DS_EVENTTICKET_X,
                TV.D2_K_DS_EVENTTICKET_Y
            ),
            keyBySpec(TV.D2_K_REV_CA_CURVE, TV.D2_K_REV_CA_D, TV.D2_K_REV_CA_X, TV.D2_K_REV_CA_Y),
            keyBySpec(TV.D2_K_REV_CURVE, TV.D2_K_REV_D, TV.D2_K_REV_X, TV.D2_K_REV_Y),
            keyBySpec(TV.D2_K_READER_CA_CURVE, TV.D2_K_READER_CA_D, TV.D2_K_READER_CA_X, TV.D2_K_READER_CA_Y),
            keyBySpec(TV.D2_K_READER_CURVE, TV.D2_K_READER_D, TV.D2_K_READER_X, TV.D2_K_READER_Y),
            keyBySpec(TV.D2_K_VICAL_CA_CURVE, TV.D2_K_VICAL_CA_D, TV.D2_K_VICAL_CA_X, TV.D2_K_VICAL_CA_Y),
            keyBySpec(TV.D2_K_VICAL_CURVE, TV.D2_K_VICAL_D, TV.D2_K_VICAL_X, TV.D2_K_VICAL_Y),
            keyBySpec(TV.D2_K_RICAL_CA_CURVE, TV.D2_K_RICAL_CA_D, TV.D2_K_RICAL_CA_X, TV.D2_K_RICAL_CA_Y),
            keyBySpec(TV.D2_K_RICAL_CURVE, TV.D2_K_RICAL_D, TV.D2_K_RICAL_X, TV.D2_K_RICAL_Y),
            keyBySpec(TV.D2_K_HPKE_R_CURVE, TV.D2_K_HPKE_R_D, TV.D2_K_HPKE_R_X, TV.D2_K_HPKE_R_Y),
            keyBySpec(TV.D2_K_DEV_MDL_A_CURVE, TV.D2_K_DEV_MDL_A_D, TV.D2_K_DEV_MDL_A_X, TV.D2_K_DEV_MDL_A_Y),
            keyBySpec(
                TV.D2_K_DEV_MDL_A_MAC_CURVE,
                TV.D2_K_DEV_MDL_A_MAC_D,
                TV.D2_K_DEV_MDL_A_MAC_X,
                TV.D2_K_DEV_MDL_A_MAC_Y
            ),
            keyBySpec(TV.D2_K_DEV_MDL_A_ED_CURVE, TV.D2_K_DEV_MDL_A_ED_D, TV.D2_K_DEV_MDL_A_ED_X, null),
            keyBySpec(
                TV.D2_K_DEV_PHOTOID_A_CURVE,
                TV.D2_K_DEV_PHOTOID_A_D,
                TV.D2_K_DEV_PHOTOID_A_X,
                TV.D2_K_DEV_PHOTOID_A_Y
            ),
            keyBySpec(
                TV.D2_K_DEV_PHOTOID_B_CURVE,
                TV.D2_K_DEV_PHOTOID_B_D,
                TV.D2_K_DEV_PHOTOID_B_X,
                TV.D2_K_DEV_PHOTOID_B_Y
            ),
            keyBySpec(TV.D2_K_DEV_DPC_CURVE, TV.D2_K_DEV_DPC_D, TV.D2_K_DEV_DPC_X, TV.D2_K_DEV_DPC_Y),
            keyBySpec(TV.D2_K_DEV_SDJWT_A_CURVE, TV.D2_K_DEV_SDJWT_A_D, TV.D2_K_DEV_SDJWT_A_X, TV.D2_K_DEV_SDJWT_A_Y),
            keyBySpec(TV.D2_K_ED_CURVE, TV.D2_K_ED_D, TV.D2_K_ED_X, TV.D2_K_ED_Y),
            keyBySpec(TV.D2_K_ER_CURVE, TV.D2_K_ER_D, TV.D2_K_ER_X, TV.D2_K_ER_Y),
            keyBySpec(TV.D2_K_ED_X_CURVE, TV.D2_K_ED_X_D, TV.D2_K_ED_X_X, null),
            keyBySpec(TV.D2_K_ER_X_CURVE, TV.D2_K_ER_X_D, TV.D2_K_ER_X_X, null),
            keyBySpec(TV.D2_K_NAN_R_CURVE, TV.D2_K_NAN_R_D, TV.D2_K_NAN_R_X, TV.D2_K_NAN_R_Y),
        )
        assertEquals(30, allD2Keys.size)
        // Verify P-256 signing round-trip using K-IACA and K-DEV-MDL-A
        val samplePayload = "annex-d-key-check".encodeToByteArray()
        for (p256 in listOf(allD2Keys[0], allD2Keys[18])) {
            val sig = Crypto.sign(p256, Algorithm.ES256, samplePayload)
            Crypto.checkSignature(p256.publicKey, samplePayload, Algorithm.ES256, sig)
        }
        if (EcCurve.ED25519 in Crypto.supportedCurves) {
            val edKey = allD2Keys[20]
            val sig = Crypto.sign(edKey, Algorithm.EDDSA, samplePayload)
            Crypto.checkSignature(edKey.publicKey, samplePayload, Algorithm.EDDSA, sig)
        }

        val expectedValidFrom = Instant.parse("2027-01-15T00:00:00Z")
        val expectedValidUntil = Instant.parse("2027-04-15T00:00:00Z")

        val mdlMso = parseAndVerifyIssuerAuth(TV.D3_C_MDL_A_ISSUER_AUTH)
        assertEquals("org.iso.18013.5.1.mDL", mdlMso.docType)
        assertEquals(expectedValidFrom, mdlMso.validFrom)
        assertEquals(expectedValidUntil, mdlMso.validUntil)
        assertEquals(allD2Keys[18].publicKey, mdlMso.deviceKey)

        val mdlRevMso = parseAndVerifyIssuerAuth(TV.D3_C_MDL_A_REV_ISSUER_AUTH)
        assertEquals("org.iso.18013.5.1.mDL", mdlRevMso.docType)
        val revStatus = assertIs<RevocationStatus.IdentifierList>(mdlRevMso.revocationStatus)
        assertEquals("https://example.org/utopia/identifierlists/1", revStatus.uri)
        assertNotNull(revStatus.certificate)

        val photoIdMso = parseAndVerifyIssuerAuth(TV.D3_C_PHOTOID_A_ISSUER_AUTH)
        assertEquals("org.iso.23220.photoid.1", photoIdMso.docType)
        assertEquals(allD2Keys[21].publicKey, photoIdMso.deviceKey)

        val dpcMso = parseAndVerifyIssuerAuth(TV.D3_C_DPC_ISSUER_AUTH)
        assertEquals("com.example.paymentcredential", dpcMso.docType)
        assertEquals(allD2Keys[23].publicKey, dpcMso.deviceKey)
        assertEquals(listOf("org.iso.transactiondata"), dpcMso.deviceKeyAuthorizedNamespaces)

        val nkbMso = parseAndVerifyIssuerAuth(TV.D3_C_NKB_ISSUER_AUTH)
        assertEquals("com.example.eventticket", nkbMso.docType)
        assertNull(nkbMso.deviceKey)

        val expiredResult = mdlMso.validate(now = Instant.parse("2027-04-16T00:00:00Z"))
        assertTrue(expiredResult.hasErrors)
    }

    /**
     * Annex D.4 (Golden CCE transaction): verifies [ReaderEngagement.fromDataItem] (`CCE_REQUEST`),
     * [DeviceEngagement.fromDataItem] (`CCE_SELECT` and v1.1 [Capability] flags), [SessionEncryption] with
     * `insertSequenceNumbers = true` ([SessionEncryption.encryptMessage] / `decryptMessage` on `SessionMessage` 1
     * and 3), [Crypto.keyAgreement] + [Hkdf.deriveKey] (`SKReader`/`SKDevice`), [DeviceRequest.fromDataItem],
     * `DeviceAuthenticationBytes` + [Cose.coseSign1Check], `IssuerNamespaces.validate`/`validateAgainstMso`,
     * [DeviceResponse.verify], and [VerificationUtil.verifyMdocDeviceResponse].
     */
    @Test
    fun testD4GoldenTransaction() = runTest {
        val kEr = p256Key(
            TV.D2_K_ER_D,
            TV.D2_K_ER_X,
            TV.D2_K_ER_Y
        )
        val kEd = p256Key(
            TV.D2_K_ED_D,
            TV.D2_K_ED_X,
            TV.D2_K_ED_Y
        )

        val readerEngagement = ReaderEngagement.fromDataItem(
            dataItem = Cbor.decode(TV.D4_READER_ENGAGEMENT.fromHexByteString()),
            engagementType = MdocEngagementType.CCE_REQUEST
        )
        assertEquals("1.1", readerEngagement.version)
        assertEquals(kEr.publicKey, readerEngagement.eReaderKey)

        val cceReq = Cbor.decode(TV.D4_CCE_HANDOVER_REQUEST.fromHexByteString())
        assertEquals(
            TV.D4_READER_ENGAGEMENT.fromHexByteString(),
            Cbor.encode(cceReq[0])
        )

        val deviceEngagement = DeviceEngagement.fromDataItem(
            dataItem = Cbor.decode(TV.D4_DEVICE_ENGAGEMENT.fromHexByteString()),
            engagementType = MdocEngagementType.CCE_SELECT
        )
        assertEquals("1.1", deviceEngagement.version)
        assertEquals(kEd.publicKey, deviceEngagement.eDeviceKey)
        assertTrue(deviceEngagement.capabilities.containsKey(Capability.READER_AUTH_ALL_SUPPORT))
        assertTrue(deviceEngagement.capabilities.containsKey(Capability.EXTENDED_REQUEST_SUPPORT))

        val sessionTranscriptBytes = TV.D4_SESSION_TRANSCRIPT.fromHexByteString()
        val sessionTranscript = Cbor.decode(sessionTranscriptBytes)

        val readerSession = SessionEncryption(
            role = MdocRole.MDOC_READER,
            eSelfKey = kEr,
            remotePublicKey = kEd.publicKey,
            encodedSessionTranscript = sessionTranscriptBytes.toByteArray(),
            insertSequenceNumbers = true
        )
        readerSession.setSendSessionEstablishment(false)
        val encryptedSm1 = Cbor.decode(
            ByteString(readerSession.encryptMessage(TV.D4_DEVICE_REQUEST.fromHex(), null))
        )
        val expectedSm1 = Cbor.decode(TV.D4_SESSION_MESSAGE_1.fromHexByteString())
        assertEquals(0L, encryptedSm1["seq"].asNumber)
        assertFalse(encryptedSm1.hasKey("eReaderKey"))
        assertFalse(encryptedSm1.hasKey("status"))
        assertEquals(expectedSm1["data"].asBstr, encryptedSm1["data"].asBstr)

        val mdocSession = SessionEncryption(
            role = MdocRole.MDOC,
            eSelfKey = kEd,
            remotePublicKey = kEr.publicKey,
            encodedSessionTranscript = sessionTranscriptBytes.toByteArray(),
            insertSequenceNumbers = true
        )
        // Verify SessionMessage 1 decrypts to exact D.4 DeviceRequest
        val (decryptedReqBytes, status1) = mdocSession.decryptMessage(
            TV.D4_SESSION_MESSAGE_1.fromHex()
        )
        assertNull(status1)
        assertContentEquals(TV.D4_DEVICE_REQUEST.fromHex(), decryptedReqBytes)

        val deviceRequest = DeviceRequest.fromDataItem(Cbor.decode(ByteString(decryptedReqBytes!!)))
        assertEquals("1.1", deviceRequest.version)

        val rspItem = Cbor.decode(TV.D4_DEVICE_RESPONSE.fromHexByteString())
        val deviceResponse = DeviceResponse.fromDataItem(rspItem)
        assertEquals("1.1", deviceResponse.version)
        deviceResponse.verify(
            sessionTranscript = sessionTranscript,
            eReaderKey = AsymmetricKey.AnonymousExplicit(kEr),
            deviceRequest = deviceRequest,
            atTime = ANNEX_D_TIME
        )
        val doc = deviceResponse.documents.single()
        assertEquals(listOf(0), doc.docRequestIds)
        assertValidIssuerNamespaces(doc)

        // Verify DeviceAuthenticationBytes structure and COSE_Sign1 signature
        val reconstructedDab = Tagged(
            Tagged.ENCODED_CBOR,
            Bstr(
                Cbor.encode(
                    buildCborArray {
                        add("DeviceAuthentication")
                        add(sessionTranscript)
                        add(doc.docType)
                        add(
                            Tagged(
                                Tagged.ENCODED_CBOR,
                                Bstr(Cbor.encode(doc.deviceNamespaces.toDataItem()))
                            )
                        )
                    }
                )
            )
        )
        assertEquals(TV.D4_DEVICE_AUTHENTICATION_BYTES.fromHexByteString(), Cbor.encode(reconstructedDab))
        val deviceAuthSig = assertIs<DeviceAuth.Signature>(doc.deviceAuth)
        Cose.coseSign1Check(
            doc.mso.deviceKey!!,
            TV.D4_DEVICE_AUTHENTICATION_BYTES.fromHex(),
            deviceAuthSig.signature,
            Algorithm.ES256
        )

        val mdlNs = doc.issuerNamespaces.data["org.iso.18013.5.1"]!!
        assertEquals("Sample", mdlNs["family_name"]!!.dataElementValue.asTstr)
        assertEquals("Alex", mdlNs["given_name"]!!.dataElementValue.asTstr)
        assertEquals("XU", mdlNs["issuing_country"]!!.dataElementValue.asTstr)
        assertEquals("D1234567", mdlNs["document_number"]!!.dataElementValue.asTstr)
        assertTrue(mdlNs.containsKey("portrait"))
        assertTrue(mdlNs.containsKey("driving_privileges"))
        assertTrue(mdlNs.containsKey("expiry_date"))

        val verified = VerificationUtil.verifyMdocDeviceResponse(
            now = ANNEX_D_TIME,
            deviceResponse = rspItem,
            sessionTranscript = sessionTranscript,
            eReaderKey = AsymmetricKey.AnonymousExplicit(kEr),
            documentTypeRepository = null,
            zkSystemRepository = null,
            request = deviceRequest,
        )
        val vp = assertIs<MdocVerifiedPresentation>(verified.single())
        assertEquals("org.iso.18013.5.1.mDL", vp.docType)
        assertEquals(listOf(0), vp.docRequestIds)
        assertTrue(vp.keyBound)
        assertFalse(vp.zkpUsed)
        val verifiedClaims = vp.issuerSignedClaims.associate { it.dataElementName to it.value }
        assertEquals("Sample", verifiedClaims["family_name"]!!.asTstr)
        assertEquals("Alex", verifiedClaims["given_name"]!!.asTstr)

        // Verify SessionTranscript + Handover match CCEHandoverSelect / CCEHandoverRequest
        val reconstructedTranscript = buildCborArray {
            add(Tagged(Tagged.ENCODED_CBOR, Bstr(TV.D4_DEVICE_ENGAGEMENT.fromHexByteString())))
            add(Cbor.decode(readerEngagement.eReaderKeyBytes!!))
            add(
                buildCborArray {
                    add(Tagged(Tagged.ENCODED_CBOR, Bstr(TV.D4_CCE_HANDOVER_SELECT.fromHexByteString())))
                    add(Tagged(Tagged.ENCODED_CBOR, Bstr(TV.D4_CCE_HANDOVER_REQUEST.fromHexByteString())))
                }
            )
        }
        assertEquals(sessionTranscriptBytes, Cbor.encode(reconstructedTranscript))

        // Verify derived SKReader / SKDevice keys match D.4 constants
        val salt = Crypto.digest(
            Algorithm.SHA256,
            Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(sessionTranscriptBytes))).toByteArray()
        )
        val zab = Crypto.keyAgreement(kEr, kEd.publicKey)
        try {
            Hkdf.deriveKey(Algorithm.HMAC_SHA256, zab, salt, "SKReader".encodeToByteArray(), 32).use { skReader ->
                assertContentEquals(TV.D4_SK_READER.fromHex(), skReader.encoded)
            }
            Hkdf.deriveKey(Algorithm.HMAC_SHA256, zab, salt, "SKDevice".encodeToByteArray(), 32).use { skDevice ->
                assertContentEquals(TV.D4_SK_DEVICE.fromHex(), skDevice.encoded)
            }
        } finally {
            zab.close()
        }

        // Verify SessionMessage 3 termination (seq = 2, status = 20) in both encrypt and decrypt directions
        mdocSession.setEncryptionCounters(decryptedCounter = 2, encryptedCounter = 2, nextSequenceNumber = 2)
        val encryptedSm3 = Cbor.decode(ByteString(mdocSession.encryptMessage(null, 20L)))
        assertEquals(2L, encryptedSm3["seq"].asNumber)
        assertEquals(20L, encryptedSm3["status"].asNumber)
        assertFalse(encryptedSm3.hasKey("data"))

        val sm3 = Cbor.decode(TV.D4_SESSION_MESSAGE_3.fromHexByteString())
        assertEquals(2L, sm3["seq"].asNumber)
        assertEquals(20L, sm3["status"].asNumber)
        readerSession.setEncryptionCounters(decryptedCounter = 2, encryptedCounter = 2, nextSequenceNumber = 2)
        val (sm3Data, sm3Status) = readerSession.decryptMessage(TV.D4_SESSION_MESSAGE_3.fromHex())
        assertNull(sm3Data)
        assertEquals(20L, sm3Status)
    }

    /**
     * Annex D.5.1 (First Edition Device QR engagement): verifies Base64URL QR decoding,
     * [DeviceEngagement.fromDataItem] (`DEVICE_QR`, v1.0), Multipaz's [deriveBleIdent] from `eDeviceKeyBytes`,
     * [SessionEncryption.getEReaderKey], and [SessionEncryption.encryptMessage] / `decryptMessage`
     * (`insertSequenceNumbers = false`) against `SessionMessage` 1 and `SessionMessage` 3.
     */
    @Test
    fun testD51DeviceQrFirstEdition() = runTest {
        val kEr = p256Key(
            TV.D2_K_ER_D,
            TV.D2_K_ER_X,
            TV.D2_K_ER_Y
        )
        val kEd = p256Key(
            TV.D2_K_ED_D,
            TV.D2_K_ED_X,
            TV.D2_K_ED_Y
        )

        val qr = TV.D5_1_QR_CODE_CONTENT
        assertTrue(qr.startsWith("mdoc:"))
        val deBytes = qr.removePrefix("mdoc:").fromBase64Url()
        assertContentEquals(TV.D5_1_DEVICE_ENGAGEMENT.fromHex(), deBytes)

        val de = DeviceEngagement.fromDataItem(Cbor.decode(ByteString(deBytes)), MdocEngagementType.DEVICE_QR)
        assertEquals("1.0", de.version)
        assertContentEquals(
            TV.D5_1_BLE_IDENT.fromHex(),
            deriveBleIdent(de.eDeviceKeyBytes)
        )

        val stBytes = TV.D5_1_SESSION_TRANSCRIPT.fromHex()
        val extractedEReaderKey = SessionEncryption.getEReaderKey(TV.D5_1_SESSION_MESSAGE_1.fromHex())
        assertEquals(kEr.publicKey, extractedEReaderKey.publicKey)

        val readerSession = SessionEncryption(
            role = MdocRole.MDOC_READER,
            eSelfKey = kEr,
            remotePublicKey = kEd.publicKey,
            encodedSessionTranscript = stBytes,
            insertSequenceNumbers = false
        )
        val encryptedSm1Bytes = readerSession.encryptMessage(TV.D5_1_DEVICE_REQUEST.fromHex(), null)
        val encryptedSm1 = Cbor.decode(ByteString(encryptedSm1Bytes))
        val expectedSm1 = Cbor.decode(TV.D5_1_SESSION_MESSAGE_1.fromHexByteString())
        assertEquals(kEr.publicKey, SessionEncryption.getEReaderKey(encryptedSm1Bytes).publicKey)
        assertEquals(expectedSm1["data"].asBstr, encryptedSm1["data"].asBstr)

        val mdocSession = SessionEncryption(
            role = MdocRole.MDOC,
            eSelfKey = kEd,
            remotePublicKey = kEr.publicKey,
            encodedSessionTranscript = stBytes,
            insertSequenceNumbers = false
        )
        val (decryptedReqBytes, status1) = mdocSession.decryptMessage(
            TV.D5_1_SESSION_MESSAGE_1.fromHex()
        )
        assertNull(status1)
        assertContentEquals(TV.D5_1_DEVICE_REQUEST.fromHex(), decryptedReqBytes)
        val req = DeviceRequest.fromDataItem(Cbor.decode(ByteString(decryptedReqBytes!!)))
        assertEquals("1.0", req.version)

        val encryptedSm3 = readerSession.encryptMessage(null, 20L)
        assertContentEquals(TV.D5_1_SESSION_MESSAGE_3.fromHex(), encryptedSm3)
        val sm3 = Cbor.decode(TV.D5_1_SESSION_MESSAGE_3.fromHexByteString())
        assertEquals(20L, sm3["status"].asNumber)
        assertFalse(sm3.hasKey("seq"))
    }

    /**
     * Annex D.5.2 (Reader QR with X25519 and EdDSA): verifies [ReaderEngagement.fromDataItem] (`READER_QR`,
     * X25519, [MdocConnectionMethod.Ble.DirectL2capCentral] PSM 133), [ReaderEngagement.computeHandover],
     * Multipaz's [deriveBleIdent] from `eReaderKeyBytes`, [SessionEncryption.encodeDeviceEngagementMessage] /
     * [SessionEncryption.getDeviceEngagementBytes] + [DeviceEngagement.fromDataItem], and — when supported by
     * [Crypto.supportedCurves] — X25519 [SessionEncryption] (`SessionMessage` 4) and Ed25519 signing.
     */
    @Test
    fun testD52ReaderQrX25519AndEdDsa() = runTest {
        val qr = TV.D5_2_QR_CODE_CONTENT
        assertTrue(qr.startsWith("mdocreader:"))
        val reBytes = qr.removePrefix("mdocreader:").fromBase64Url()
        assertContentEquals(TV.D5_2_READER_ENGAGEMENT.fromHex(), reBytes)

        val re = ReaderEngagement.fromDataItem(Cbor.decode(ByteString(reBytes)), MdocEngagementType.READER_QR)
        assertEquals("1.1", re.version)
        assertEquals(EcCurve.X25519, re.eReaderKey!!.curve)
        val l2capMethod = re.connectionMethods.filterIsInstance<MdocConnectionMethod.Ble.DirectL2capCentral>().single()
        assertEquals(133, l2capMethod.psm)

        val handover = ReaderEngagement.computeHandover(reBytes)
        val stBytes = TV.D5_2_SESSION_TRANSCRIPT.fromHex()
        val st = Cbor.decode(ByteString(stBytes))
        assertEquals(handover.asBstr, st[2].asBstr)

        assertContentEquals(
            TV.D5_2_BLE_IDENT.fromHex(),
            deriveBleIdent(re.eReaderKeyBytes!!)
        )

        val deBytes = SessionEncryption.getDeviceEngagementBytes(
            TV.D5_2_SESSION_MESSAGE_1.fromHex()
        )
        assertContentEquals(TV.D5_2_DEVICE_ENGAGEMENT.fromHex(), deBytes)
        assertContentEquals(
            TV.D5_2_SESSION_MESSAGE_1.fromHex(),
            SessionEncryption.encodeDeviceEngagementMessage(deBytes)
        )
        val de = DeviceEngagement.fromDataItem(Cbor.decode(ByteString(deBytes)), MdocEngagementType.READER_QR)
        assertEquals("1.1", de.version)
        assertEquals(EcCurve.X25519, de.eDeviceKey.curve)

        val sm4 = Cbor.decode(TV.D5_2_SESSION_MESSAGE_4.fromHexByteString())
        assertEquals(20L, sm4["status"].asNumber)

        if (EcCurve.X25519 in Crypto.supportedCurves) {
            val kErX = okpKey(
                EcCurve.X25519,
                TV.D2_K_ER_X_D,
                TV.D2_K_ER_X_X
            )
            val kEdX = okpKey(
                EcCurve.X25519,
                TV.D2_K_ED_X_D,
                TV.D2_K_ED_X_X
            )
            val readerSession = SessionEncryption(
                role = MdocRole.MDOC_READER,
                eSelfKey = kErX,
                remotePublicKey = kEdX.publicKey,
                encodedSessionTranscript = stBytes,
                insertSequenceNumbers = false
            )
            readerSession.setSendSessionEstablishment(false)
            val mdocSession = SessionEncryption(
                role = MdocRole.MDOC,
                eSelfKey = kEdX,
                remotePublicKey = kErX.publicKey,
                encodedSessionTranscript = stBytes,
                insertSequenceNumbers = false
            )
            val ct = readerSession.encryptMessage(TV.D4_DEVICE_REQUEST.fromHex(), null)
            val (pt, _) = mdocSession.decryptMessage(ct)
            assertContentEquals(TV.D4_DEVICE_REQUEST.fromHex(), pt)
            val encodedSm4 = readerSession.encryptMessage(null, 20L)
            assertContentEquals(TV.D5_2_SESSION_MESSAGE_4.fromHex(), encodedSm4)
        }

        if (EcCurve.ED25519 in Crypto.supportedCurves) {
            val kDevEd = okpKey(
                EcCurve.ED25519,
                TV.D2_K_DEV_MDL_A_ED_D,
                TV.D2_K_DEV_MDL_A_ED_X
            )
            val dab = TV.D5_2_DEVICE_AUTHENTICATION_BYTES.fromHex()
            val sign1 = Cose.coseSign1Sign(
                signingKey = AsymmetricKey.AnonymousExplicit(kDevEd),
                message = dab,
                includeMessageInPayload = false,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.EDDSA.coseAlgorithmIdentifier!!.toDataItem()
                ),
                unprotectedHeaders = emptyMap<CoseLabel, DataItem>()
            )
            Cose.coseSign1Check(kDevEd.publicKey, dab, sign1, Algorithm.EDDSA)
        }
    }

    /**
     * Annex D.5.3 (NFC static handover): verifies [ResponseApdu.decode] on read-only Type 4 Tag CC file,
     * [NdefMessage.fromEncoded] + [HandoverSelectRecord.fromNdefRecord] + [AlternativeCarrierRecord.fromNdefRecord],
     * [MdocConnectionMethod.decodeNdefHandoverCarrier] decoding [MdocConnectionMethod.Ble.GattPeripheral] and
     * [MdocConnectionMethod.Ble.DirectL2capPeripheral] (PSM 131), [DeviceEngagement.fromDataItem], and
     * `[DE, EReaderKey, [HS, null]]` session transcript reconstruction.
     */
    @Test
    fun testD53NfcStaticHandover() = runTest {
        val ccApdu = ResponseApdu.decode(TV.D5_3_CC_FILE_RESPONSE_APDU.fromHex())
        assertEquals(Nfc.RESPONSE_STATUS_SUCCESS, ccApdu.status)
        assertEquals(15, ccApdu.payload.size)
        // Mapping version 2.0 (0x20), write=FF (read-only)
        assertEquals(0x20.toByte(), ccApdu.payload[2])
        assertEquals(0xff.toByte(), ccApdu.payload[14])

        val hsBytes = TV.D5_3_HANDOVER_SELECT.fromHex()
        val hsMsg = NdefMessage.fromEncoded(hsBytes)
        val hsRec = assertNotNull(HandoverSelectRecord.fromNdefRecord(hsMsg.records[0]))
        assertEquals(0x15, hsRec.version)
        val ac = assertNotNull(
            AlternativeCarrierRecord.fromNdefRecord(hsRec.embeddedMessage.records.single())
        )
        assertEquals(AlternativeCarrierRecord.CPS_ACTIVE, ac.cps)
        assertEquals("0", ac.carrierDataReference)
        assertEquals(listOf("chble", "mdoc"), ac.auxiliaryDataReferences)

        val decodedMethods = hsMsg.records.flatMap { rec ->
            MdocConnectionMethod.decodeNdefHandoverCarrier(
                record = rec,
                senderRole = MdocRole.MDOC,
                fallbackUuid = null,
                auxiliaryRecords = hsMsg.records
            )
        }
        assertTrue(decodedMethods.any { it is MdocConnectionMethod.Ble.GattPeripheral })
        val l2cap = decodedMethods.filterIsInstance<MdocConnectionMethod.Ble.DirectL2capPeripheral>().single()
        assertEquals(131, l2cap.psm)

        val deRecord = hsMsg.records.single { it.type.decodeToString() == "iso.org:18013:deviceengagement" }
        val de = DeviceEngagement.fromDataItem(Cbor.decode(deRecord.payload))
        assertEquals("1.0", de.version)

        val d4Re = ReaderEngagement.fromDataItem(
            Cbor.decode(TV.D4_READER_ENGAGEMENT.fromHexByteString())
        )
        val reconstructedTranscript = buildCborArray {
            add(Tagged(Tagged.ENCODED_CBOR, Bstr(deRecord.payload)))
            add(Cbor.decode(d4Re.eReaderKeyBytes!!))
            add(
                buildCborArray {
                    add(Bstr(ByteString(hsBytes)))
                    add(Simple.NULL)
                }
            )
        }
        assertEquals(
            TV.D5_3_SESSION_TRANSCRIPT.fromHexByteString(),
            Cbor.encode(reconstructedTranscript)
        )
    }

    /**
     * Annex D.5.4 (NFC negotiated handover): verifies [ResponseApdu.decode], [ServiceParameterRecord.fromNdefRecord],
     * [HandoverRequestRecord.fromNdefRecord] + [CollisionResolutionRecord.fromNdefRecord],
     * [HandoverSelectRecord.fromNdefRecord] + [AlternativeCarrierRecord.fromNdefRecord],
     * [MdocConnectionMethod.decodeNdefHandoverCarrier] for [MdocRole.MDOC_READER] and [MdocRole.MDOC],
     * [ReaderEngagement.fromDataItem], `application/vnd.wfa.nan`, and `[DE, EReaderKey, [HS, HR]]`.
     */
    @Test
    fun testD54NfcNegotiatedHandover() = runTest {
        val ccApdu = ResponseApdu.decode(TV.D5_4_CC_FILE_RESPONSE_APDU.fromHex())
        assertEquals(Nfc.RESPONSE_STATUS_SUCCESS, ccApdu.status)
        assertEquals(15, ccApdu.payload.size)
        assertEquals(0x00.toByte(), ccApdu.payload[14]) // writable

        val tnepMsg = NdefMessage.fromEncoded(TV.D5_4_TNEP_SERVICE_PARAMETER.fromHex())
        val sp = assertNotNull(ServiceParameterRecord.fromNdefRecord(tnepMsg.records.single()))
        assertEquals(0x10, sp.tnepVersion)
        assertEquals("urn:nfc:sn:handover", sp.serviceNameUri)
        assertEquals(0, sp.tnepCommunicationMode)
        assertEquals(0, sp.wtInt)
        assertEquals(15, sp.nWait)
        assertEquals(1024, sp.maxNdefSize)

        val hrBytes = TV.D5_4_HANDOVER_REQUEST.fromHex()
        val hsBytes = TV.D5_4_HANDOVER_SELECT.fromHex()
        val hrMsg = NdefMessage.fromEncoded(hrBytes)
        val hsMsg = NdefMessage.fromEncoded(hsBytes)

        val hrRec = assertNotNull(HandoverRequestRecord.fromNdefRecord(hrMsg.records[0]))
        assertEquals(0x15, hrRec.version)
        val crRec = assertNotNull(
            CollisionResolutionRecord.fromNdefRecord(hrRec.embeddedMessage.records[0])
        )
        assertEquals(0x272b, crRec.randomNumber)
        val hrCarriers = hrRec.embeddedMessage.records.drop(1).mapNotNull {
            AlternativeCarrierRecord.fromNdefRecord(it)
        }
        assertEquals(2, hrCarriers.size)
        assertEquals("0", hrCarriers[0].carrierDataReference)
        assertEquals(listOf("chble", "mdocreader"), hrCarriers[0].auxiliaryDataReferences)
        assertEquals("W", hrCarriers[1].carrierDataReference)
        assertEquals(listOf("mdocreader"), hrCarriers[1].auxiliaryDataReferences)

        val hsRec = assertNotNull(HandoverSelectRecord.fromNdefRecord(hsMsg.records[0]))
        assertEquals(0x15, hsRec.version)
        val hsAc = assertNotNull(
            AlternativeCarrierRecord.fromNdefRecord(hsRec.embeddedMessage.records.single())
        )
        assertEquals(AlternativeCarrierRecord.CPS_ACTIVE, hsAc.cps)
        assertEquals("0", hsAc.carrierDataReference)
        assertEquals(listOf("chble", "mdoc"), hsAc.auxiliaryDataReferences)

        val readerMethods = hrMsg.records.flatMap { rec ->
            MdocConnectionMethod.decodeNdefHandoverCarrier(
                record = rec,
                senderRole = MdocRole.MDOC_READER,
                fallbackUuid = null,
                auxiliaryRecords = hrMsg.records
            )
        }
        val bleUuid = readerMethods.filterIsInstance<MdocConnectionMethod.Ble>().first().uuid
        assertNotNull(bleUuid)
        assertTrue(hrMsg.records.any { it.type.decodeToString() == "application/vnd.wfa.nan" })

        val mdocMethods = hsMsg.records.flatMap { rec ->
            MdocConnectionMethod.decodeNdefHandoverCarrier(
                record = rec,
                senderRole = MdocRole.MDOC,
                fallbackUuid = bleUuid,
                auxiliaryRecords = hsMsg.records
            )
        }
        assertTrue(mdocMethods.any { it is MdocConnectionMethod.Ble.GattCentral })

        val reRecord = hrMsg.records.single { it.type.decodeToString() == "iso.org:18013:readerengagement" }
        val deRecord = hsMsg.records.single { it.type.decodeToString() == "iso.org:18013:deviceengagement" }
        val re = ReaderEngagement.fromDataItem(Cbor.decode(reRecord.payload))
        val reconstructedTranscript = buildCborArray {
            add(Tagged(Tagged.ENCODED_CBOR, Bstr(deRecord.payload)))
            add(Cbor.decode(re.eReaderKeyBytes!!))
            add(
                buildCborArray {
                    add(Bstr(ByteString(hsBytes)))
                    add(Bstr(ByteString(hrBytes)))
                }
            )
        }
        assertEquals(
            TV.D5_4_SESSION_TRANSCRIPT.fromHexByteString(),
            Cbor.encode(reconstructedTranscript)
        )
    }

    /**
     * Annex D.5.5 (CCE over NFC without secondary channel): verifies [CommandApdu.decode] / [ResponseApdu.decode],
     * [extractFromDo53] / [encapsulateInDo53] BER-TLV DO'53' round-trip across chained ENVELOPE APDUs,
     * [SessionEncryption.encryptMessage] / `decryptMessage` (`insertSequenceNumbers = true`) for `SessionMessage` 1
     * and 3, `CCESelectResponse`, `SessionMessage` 2 SW `6100`, and `GET RESPONSE`.
     */
    @Test
    fun testD55CceWithoutSecondaryChannel() = runTest {
        val cceSelect = Cbor.decode(TV.D5_5_CCE_SELECT_RESPONSE.fromHexByteString())
        assertEquals(255L, cceSelect[0].asNumber)
        assertEquals(256L, cceSelect[1].asNumber)

        val stBytes = TV.D5_5_SESSION_TRANSCRIPT.fromHex()
        val cmd1 = CommandApdu.decode(TV.D5_5_SM1_COMMAND_APDU_1.fromHex())
        assertEquals(Nfc.CLA_CHAIN_NOT_LAST, cmd1.cla)
        assertEquals(Nfc.INS_ENVELOPE, cmd1.ins)
        assertEquals(255, cmd1.payload.size)
        assertEquals(0, cmd1.le)

        val rsp1 = ResponseApdu.decode(TV.D5_5_SM1_RESPONSE_APDU_1.fromHex())
        assertEquals(Nfc.RESPONSE_STATUS_SUCCESS, rsp1.status)
        assertEquals(0, rsp1.payload.size)

        val cmd2 = CommandApdu.decode(TV.D5_5_SM1_COMMAND_APDU_2.fromHex())
        assertEquals(Nfc.CLA_CHAIN_LAST, cmd2.cla)
        assertEquals(Nfc.INS_ENVELOPE, cmd2.ins)
        assertEquals(81, cmd2.payload.size)
        assertEquals(0x100, cmd2.le)

        val reassembledDo53 = cmd1.payload.toByteArray() + cmd2.payload.toByteArray()
        val extractedSm1 = extractFromDo53(ByteString(reassembledDo53)).toByteArray()
        assertContentEquals(TV.D5_5_SESSION_MESSAGE_1.fromHex(), extractedSm1)
        assertContentEquals(
            reassembledDo53,
            encapsulateInDo53(ByteString(extractedSm1)).toByteArray()
        )

        val kEr = p256Key(
            TV.D2_K_ER_D,
            TV.D2_K_ER_X,
            TV.D2_K_ER_Y
        )
        val kEd = p256Key(
            TV.D2_K_ED_D,
            TV.D2_K_ED_X,
            TV.D2_K_ED_Y
        )
        val mdocSession = SessionEncryption(
            role = MdocRole.MDOC,
            eSelfKey = kEd,
            remotePublicKey = kEr.publicKey,
            encodedSessionTranscript = stBytes,
            insertSequenceNumbers = true
        )
        val (decryptedReqBytes, _) = mdocSession.decryptMessage(extractedSm1)
        assertNotNull(decryptedReqBytes)
        val req = DeviceRequest.fromDataItem(Cbor.decode(ByteString(decryptedReqBytes)))
        assertEquals("org.iso.18013.5.1.mDL", req.docRequests.single().docType)

        val readerSession = SessionEncryption(
            role = MdocRole.MDOC_READER,
            eSelfKey = kEr,
            remotePublicKey = kEd.publicKey,
            encodedSessionTranscript = stBytes,
            insertSequenceNumbers = true
        )
        readerSession.setSendSessionEstablishment(false)
        val encryptedSm1 = Cbor.decode(ByteString(readerSession.encryptMessage(decryptedReqBytes, null)))
        val expectedSm1 = Cbor.decode(TV.D5_5_SESSION_MESSAGE_1.fromHexByteString())
        assertEquals(0L, encryptedSm1["seq"].asNumber)
        assertEquals(expectedSm1["data"].asBstr, encryptedSm1["data"].asBstr)

        val sm2Rsp1 = ResponseApdu.decode(TV.D5_5_SM2_RESPONSE_APDU_1.fromHex())
        assertEquals(Nfc.RESPONSE_STATUS_CHAINING_RESPONSE_BYTES_STILL_AVAILABLE, sm2Rsp1.status)
        assertEquals(256, sm2Rsp1.payload.size)
        assertEquals(0x53.toByte(), sm2Rsp1.payload[0])

        val sm2Cmd1 = CommandApdu.decode(TV.D5_5_SM2_COMMAND_APDU_1.fromHex())
        assertEquals(Nfc.CLA_CHAIN_LAST, sm2Cmd1.cla)
        assertEquals(Nfc.INS_GET_RESPONSE, sm2Cmd1.ins)
        assertEquals(0, sm2Cmd1.payload.size)
        assertEquals(0x100, sm2Cmd1.le)

        readerSession.setEncryptionCounters(decryptedCounter = 2, encryptedCounter = 2, nextSequenceNumber = 2)
        val encryptedSm3 = Cbor.decode(ByteString(readerSession.encryptMessage(null, 20L)))
        assertEquals(2L, encryptedSm3["seq"].asNumber)
        assertEquals(20L, encryptedSm3["status"].asNumber)

        mdocSession.setEncryptionCounters(decryptedCounter = 2, encryptedCounter = 2, nextSequenceNumber = 2)
        val (sm3Data, sm3Status) = mdocSession.decryptMessage(TV.D5_5_SESSION_MESSAGE_3.fromHex())
        assertNull(sm3Data)
        assertEquals(20L, sm3Status)
    }

    /**
     * Annex D.6.1 (Identity and age verification): verifies [DeviceRequest.fromDataItem] parsing of v1.1
     * `alternativeDataElements` (`age_over_18`), `IssuerNamespaces.validate`/`validateAgainstMso`,
     * [DeviceResponse.verify], and [VerificationUtil.verifyMdocDeviceResponse] returning [MdocVerifiedPresentation]
     * with `docRequestIds = [0]`.
     */
    @Test
    fun testD61IdentityAndAgeVerification() = runTest {
        val sessionTranscript = Cbor.decode(TV.D4_SESSION_TRANSCRIPT.fromHexByteString())
        val req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_1_DEVICE_REQUEST.fromHexByteString()))
        assertEquals(2, req.docRequests.size)
        val alts0 = req.docRequests[0].docRequestInfo!!.alternativeDataElements
        assertEquals(1, alts0.size)
        assertEquals("age_over_18", alts0.single().requestedElement.dataElement)

        val rspItem = Cbor.decode(TV.D6_1_DEVICE_RESPONSE.fromHexByteString())
        val rsp = DeviceResponse.fromDataItem(rspItem)
        rsp.verify(
            sessionTranscript = sessionTranscript,
            deviceRequest = req,
            atTime = ANNEX_D_TIME
        )
        val doc = rsp.documents.single()
        assertEquals(listOf(0), doc.docRequestIds)
        assertValidIssuerNamespaces(doc)
        assertTrue(doc.issuerNamespaces.data["org.iso.18013.5.1"]!!["age_over_18"]!!.dataElementValue.asBoolean)

        val verified = VerificationUtil.verifyMdocDeviceResponse(
            now = ANNEX_D_TIME,
            deviceResponse = rspItem,
            sessionTranscript = sessionTranscript,
            eReaderKey = null,
            documentTypeRepository = null,
            zkSystemRepository = null,
            request = req,
        )
        val vp = assertIs<MdocVerifiedPresentation>(verified.single())
        assertEquals("org.iso.18013.5.1.mDL", vp.docType)
        assertEquals(listOf(0), vp.docRequestIds)
    }

    /**
     * Annex D.6.2 (Per-request reader authentication): verifies [DeviceRequest.fromDataItem],
     * [DeviceRequest.verifyReaderAuthentication] on per-`DocRequest` `readerAuth` signatures, `itemsRequestBytes`
     * matching `ReaderAuthenticationBytes`, and [RicalTrustManager.verify] against the D.7.2 [SignedRical].
     */
    @Test
    fun testD62ReaderAuthPerRequest() = runTest {
        val sessionTranscript = Cbor.decode(TV.D4_SESSION_TRANSCRIPT.fromHexByteString())
        val req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_2_DEVICE_REQUEST.fromHexByteString()))
        req.verifyReaderAuthentication(sessionTranscript = sessionTranscript, atTime = ANNEX_D_TIME)

        val expectedRab0 = Cbor.encode(
            buildCborArray {
                add("ReaderAuthentication")
                add(sessionTranscript)
                add(req.docRequests[0].itemsRequestBytes)
            }
        )
        val actualRab0 = Cbor.decode(TV.D6_2_READER_AUTHENTICATION_BYTES_0.fromHexByteString())
            .asTaggedEncodedCbor
        assertEquals(expectedRab0, Cbor.encode(actualRab0))

        val signedRical = SignedRical.parse(TV.D7_2_SIGNED_RICAL.fromHex())
        val ricalTrustManager = RicalTrustManager(signedRical)
        for (docReq in req.docRequests) {
            val chain = assertNotNull(docReq.readerAuthCertChain).certificates
            assertTrue(ricalTrustManager.verify(chain = chain, atTime = ANNEX_D_TIME).isTrusted)
        }
    }

    /**
     * Annex D.6.3 (Reader authentication over all requests): verifies [DeviceRequest.fromDataItem] and
     * [DeviceRequest.verifyReaderAuthentication] on a single `readerAuthAll` COSE signature spanning all
     * `DocRequest`s and `deviceRequestInfo`, plus [RicalTrustManager.verify] against the D.7.2 [SignedRical].
     */
    @Test
    fun testD63ReaderAuthAll() = runTest {
        val sessionTranscript = Cbor.decode(TV.D4_SESSION_TRANSCRIPT.fromHexByteString())
        val req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_3_DEVICE_REQUEST.fromHexByteString()))
        req.verifyReaderAuthentication(sessionTranscript = sessionTranscript, atTime = ANNEX_D_TIME)

        val readerAuthAllBytes = Cbor.decode(TV.D6_3_READER_AUTHENTICATION_ALL_BYTES.fromHexByteString())
            .asTaggedEncodedCbor
        assertEquals("ReaderAuthenticationAll", readerAuthAllBytes[0].asTstr)

        val signedRical = SignedRical.parse(TV.D7_2_SIGNED_RICAL.fromHex())
        val ricalTrustManager = RicalTrustManager(signedRical)
        val chain = assertNotNull(
            req.readerAuthAll.single().unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]?.asX509CertChain
        ).certificates
        assertTrue(ricalTrustManager.verify(chain = chain, atTime = ANNEX_D_TIME).isTrusted)
    }

    /**
     * Annex D.6.4 (Device MAC authentication): verifies [Crypto.keyAgreement] (`ZAB`) and [Hkdf.deriveKey]
     * (`EMacKey`) against the Annex D key derivation vectors, `IssuerNamespaces.validate`/`validateAgainstMso`,
     * [DeviceResponse.verify], and [VerificationUtil.verifyMdocDeviceResponse] authenticating HMAC-256 `DeviceMac`
     * with `eReaderKey` (and rejecting when `eReaderKey == null`).
     */
    @Test
    fun testD64MacAuthentication() = runTest {
        val kEr = p256Key(
            TV.D2_K_ER_D,
            TV.D2_K_ER_X,
            TV.D2_K_ER_Y
        )
        val kDevMac = p256Key(
            TV.D2_K_DEV_MDL_A_MAC_D,
            TV.D2_K_DEV_MDL_A_MAC_X,
            TV.D2_K_DEV_MDL_A_MAC_Y
        )
        val stBytes = TV.D4_SESSION_TRANSCRIPT.fromHexByteString()
        val sessionTranscript = Cbor.decode(stBytes)

        val zab = Crypto.keyAgreement(kEr, kDevMac.publicKey)
        try {
            assertContentEquals(TV.D6_4_ZAB.fromHex(), zab.encoded)
            val salt = Crypto.digest(
                Algorithm.SHA256,
                Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(stBytes))).toByteArray()
            )
            Hkdf.deriveKey(Algorithm.HMAC_SHA256, zab, salt, "EMacKey".encodeToByteArray(), 32).use { eMacKey ->
                assertContentEquals(TV.D6_4_E_MAC_KEY.fromHex(), eMacKey.encoded)
            }
        } finally {
            zab.close()
        }

        val req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_1_DEVICE_REQUEST.fromHexByteString()))
        val rspItem = Cbor.decode(TV.D6_4_DEVICE_RESPONSE.fromHexByteString())
        val rsp = DeviceResponse.fromDataItem(rspItem)
        rsp.verify(
            sessionTranscript = sessionTranscript,
            eReaderKey = AsymmetricKey.AnonymousExplicit(kEr),
            deviceRequest = req,
            atTime = ANNEX_D_TIME
        )
        val doc = rsp.documents.single()
        assertEquals(listOf(0), doc.docRequestIds)
        assertValidIssuerNamespaces(doc)

        val verified = VerificationUtil.verifyMdocDeviceResponse(
            now = ANNEX_D_TIME,
            deviceResponse = rspItem,
            sessionTranscript = sessionTranscript,
            eReaderKey = AsymmetricKey.AnonymousExplicit(kEr),
            documentTypeRepository = null,
            zkSystemRepository = null,
            request = req,
        )
        val vp = assertIs<MdocVerifiedPresentation>(verified.single())
        assertEquals("org.iso.18013.5.1.mDL", vp.docType)
        assertEquals(listOf(0), vp.docRequestIds)
        assertTrue(vp.keyBound)

        assertFailsWith<IllegalArgumentException> {
            VerificationUtil.verifyMdocDeviceResponse(
                now = ANNEX_D_TIME,
                deviceResponse = rspItem,
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = null,
                zkSystemRepository = null,
                request = req,
            )
        }
    }

    /**
     * Annex D.6.5 (Encrypted documents with `matchSameDocuments`): verifies `EncryptionParameters` decoding and
     * round-trip CBOR encoding, [EncryptedDocuments.buildSessionTranscript] matching `EncryptedDocumentsHandover`
     * and `SessionTranscript`, [DeviceResponse.verify] on clear + encrypted wrappers, [EncryptedDocuments.decrypt]
     * (HPKE with `K-HPKE-R` + inner mdoc verification), and `IssuerNamespaces.validate`/`validateAgainstMso`.
     */
    @Test
    fun testD65EncryptedDocuments() = runTest {
        val sessionTranscript = Cbor.decode(TV.D4_SESSION_TRANSCRIPT.fromHexByteString())
        val kHpkeR = p256Key(
            TV.D2_K_HPKE_R_D,
            TV.D2_K_HPKE_R_X,
            TV.D2_K_HPKE_R_Y
        )
        val req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_5_DEVICE_REQUEST.fromHexByteString()))
        val encParams = assertNotNull(req.docRequests[1].docRequestInfo?.docResponseEncryption)
        assertEquals(0, encParams.matchSameDocuments)
        assertTrue(encParams.otherInfo.isEmpty())
        assertEquals(
            TV.D6_5_ENCRYPTION_PARAMETERS.fromHexByteString(),
            Cbor.encode(encParams.dataItem)
        )

        val builtEncSessionTranscript = EncryptedDocuments.buildSessionTranscript(
            originalSessionTranscript = sessionTranscript,
            encryptionParameters = encParams
        )
        assertEquals(
            TV.D6_5_ENCRYPTED_DOCUMENTS_HANDOVER.fromHexByteString(),
            Cbor.encode(builtEncSessionTranscript[2])
        )
        assertEquals(
            TV.D6_5_SESSION_TRANSCRIPT.fromHexByteString(),
            Cbor.encode(builtEncSessionTranscript)
        )

        val rsp = DeviceResponse.fromDataItem(Cbor.decode(TV.D6_5_DEVICE_RESPONSE.fromHexByteString()))
        rsp.verify(
            sessionTranscript = sessionTranscript,
            deviceRequest = req,
            atTime = ANNEX_D_TIME
        )
        val clearDoc = rsp.documents.single()
        assertEquals(listOf(0), clearDoc.docRequestIds)
        assertValidIssuerNamespaces(clearDoc)
        val encDocs = rsp.encryptedDocuments.single()
        assertEquals(listOf(1), encDocs.docRequestIds)
        assertContentEquals(TV.D6_5_HPKE_ENC.fromHex(), encDocs.enc.toByteArray())

        val plaintext = encDocs.decrypt(
            recipientPrivateKey = AsymmetricKey.AnonymousExplicit(kHpkeR),
            encryptionParameters = encParams,
            sessionTranscript = sessionTranscript,
            atTime = ANNEX_D_TIME,
            deviceRequest = req
        )
        val expectedPlaintext = EncryptedDocumentsPlaintext.fromDataItem(
            Cbor.decode(TV.D6_5_ENCRYPTED_DOCUMENTS_PLAINTEXT.fromHexByteString())
        )
        val decryptedDoc = plaintext.documents.single()
        assertEquals(listOf(1), decryptedDoc.docRequestIds)
        assertValidIssuerNamespaces(decryptedDoc)
        assertEquals(expectedPlaintext.documents.single().docType, decryptedDoc.docType)
        val decryptedNs = decryptedDoc.issuerNamespaces.data["org.iso.23220.1"]!!
        assertEquals("Sample", decryptedNs["family_name"]!!.dataElementValue.asTstr)
        assertEquals("Alex", decryptedNs["given_name"]!!.dataElementValue.asTstr)
        assertEquals("PX1234567", decryptedNs["document_number"]!!.dataElementValue.asTstr)
    }

    /**
     * Annex D.6.6 (Transaction data signing): verifies [DeviceRequest.fromDataItem] payment transaction parsing,
     * [DeviceResponse.verify] + [VerificationUtil.verifyMdocDeviceResponse] resolving omitted `docRequestId` in
     * `org.iso.transactiondata` via [DocumentTypeRepository] + [AnnexDPaymentTransactionType.verifyMdocResponse],
     * `IssuerNamespaces.validate`/`validateAgainstMso`, and failure when expected transaction terms mismatch.
     */
    @Test
    fun testD66TransactionDataPayment() = runTest {
        val sessionTranscript = Cbor.decode(TV.D4_SESSION_TRANSCRIPT.fromHexByteString())
        val req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_6_DEVICE_REQUEST.fromHexByteString()))
        val rspItem = Cbor.decode(TV.D6_6_DEVICE_RESPONSE.fromHexByteString())
        val rsp = DeviceResponse.fromDataItem(rspItem)

        val repo = DocumentTypeRepository().apply {
            addTransactionType(AnnexDPaymentTransactionType())
        }
        rsp.verify(
            sessionTranscript = sessionTranscript,
            deviceRequest = req,
            documentTypeRepository = repo,
            atTime = ANNEX_D_TIME
        )
        val doc = rsp.documents.single()
        assertEquals(listOf(0), doc.docRequestIds)
        assertValidIssuerNamespaces(doc)
        val payNs = doc.issuerNamespaces.data["com.example.payment"]!!
        assertEquals("XU00 0000 0000 1234", payNs["account_reference"]!!.dataElementValue.asTstr)
        assertEquals("Alex Sample", payNs["holder_name"]!!.dataElementValue.asTstr)

        val verified = VerificationUtil.verifyMdocDeviceResponse(
            now = ANNEX_D_TIME,
            deviceResponse = rspItem,
            sessionTranscript = sessionTranscript,
            eReaderKey = null,
            documentTypeRepository = repo,
            zkSystemRepository = null,
            request = req,
        )
        val vp = assertIs<MdocVerifiedPresentation>(verified.single())
        assertEquals("com.example.paymentcredential", vp.docType)
        assertEquals(listOf(0), vp.docRequestIds)
        assertTrue(vp.keyBound)
        assertEquals(1, vp.transactionData.size)
        assertEquals(
            AnnexDPaymentTransactionType.Payload("20.20", "EUR", "Example Merchant"),
            vp.transactionData.single().payload
        )
        assertTrue(vp.transactionResponses?.containsKey("com.example.payment") == true)

        val mismatchedRepo = DocumentTypeRepository().apply {
            addTransactionType(AnnexDPaymentTransactionType(expectedAmountOverride = "99.99"))
        }
        assertFailsWith<IllegalStateException> {
            rsp.verify(
                sessionTranscript = sessionTranscript,
                deviceRequest = req,
                documentTypeRepository = mismatchedRepo,
                atTime = ANNEX_D_TIME
            )
        }
    }

    /**
     * Annex D.6.7 (ZKP verification dispatch): verifies [DeviceRequest.fromDataItem] parsing of
     * `DocRequestInfo.zkRequest`, `ZkDocument.fromDataItem`, [DeviceResponse.verify], and full
     * [VerificationUtil.verifyMdocDeviceResponse] dispatch to [ZkSystemRepository] + [ZkSystem.verifyProof]
     * (including `msoX5chain` EKU checks, D.7.1 [VicalTrustManager] validation, and negative proof/drift failures).
     */
    @Test
    fun testD67ZeroKnowledgeProofStructure() = runTest {
        val sessionTranscript = Cbor.decode(TV.D4_SESSION_TRANSCRIPT.fromHexByteString())
        val req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_7_DEVICE_REQUEST.fromHexByteString()))
        val zkReq = assertNotNull(req.docRequests.single().docRequestInfo?.zkRequest)
        assertFalse(zkReq.zkRequired)
        assertEquals("zk1", zkReq.systemSpecs.single().id)
        assertEquals("com.example.zk", zkReq.systemSpecs.single().system)

        val rspItem = Cbor.decode(TV.D6_7_DEVICE_RESPONSE.fromHexByteString())
        val rsp = DeviceResponse.fromDataItem(rspItem)
        val zkDoc = rsp.zkDocuments.single()
        assertEquals(listOf(0), zkDoc.docRequestIds)
        assertEquals("zk1", zkDoc.documentData.zkSystemSpecId)
        assertEquals("org.iso.18013.5.1.mDL", zkDoc.documentData.docType)
        assertEquals(ANNEX_D_TIME, zkDoc.documentData.timestamp)
        assertEquals(64, zkDoc.proof.size)
        val disclosedAgeOver18 = zkDoc.documentData.issuerSigned["org.iso.18013.5.1"]?.get("age_over_18")
        assertNotNull(disclosedAgeOver18)
        assertTrue(disclosedAgeOver18.asBoolean)

        rsp.verify(
            sessionTranscript = sessionTranscript,
            deviceRequest = req,
            atTime = ANNEX_D_TIME
        )

        val stubZk = AnnexDZkSystem(expectedProof = zkDoc.proof)
        val zkRepo = ZkSystemRepository().add(stubZk)
        val verified = VerificationUtil.verifyMdocDeviceResponse(
            now = ANNEX_D_TIME,
            deviceResponse = rspItem,
            sessionTranscript = sessionTranscript,
            eReaderKey = null,
            documentTypeRepository = null,
            zkSystemRepository = zkRepo,
            request = req,
        )
        assertEquals(1, stubZk.verifyCalls)
        val vp = assertIs<MdocVerifiedPresentation>(verified.single())
        assertTrue(vp.zkpUsed)
        assertEquals("zk1", vp.zkSystemSpecId)
        assertEquals("org.iso.18013.5.1.mDL", vp.docType)
        assertEquals(listOf(0), vp.docRequestIds)
        assertTrue(
            vp.issuerSignedClaims.single { it.dataElementName == "age_over_18" }.value.asBoolean
        )

        val vicalTrustManager = VicalTrustManager(SignedVical.parse(TV.D7_1_SIGNED_VICAL.fromHex()))
        val vicalResult = vicalTrustManager.verify(
            chain = vp.documentSignerCertChain.certificates,
            atTime = ANNEX_D_TIME,
            docType = vp.docType
        )
        assertTrue(vicalResult.isTrusted, "Expected VICAL trust for ZK DS cert: ${vicalResult.error}")

        // Negative ZKP checks: missing repository, failing proof check, and timestamp outside 5m drift
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyMdocDeviceResponse(
                now = ANNEX_D_TIME,
                deviceResponse = rspItem,
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = null,
                zkSystemRepository = null,
                request = req,
            )
        }
        val failingRepo = ZkSystemRepository().add(AnnexDZkSystem(expectedProof = zkDoc.proof, shouldFail = true))
        assertFailsWith<ProofVerificationFailureException> {
            VerificationUtil.verifyMdocDeviceResponse(
                now = ANNEX_D_TIME,
                deviceResponse = rspItem,
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = null,
                zkSystemRepository = failingRepo,
                request = req,
            )
        }
        assertFailsWith<ProofVerificationFailureException> {
            VerificationUtil.verifyMdocDeviceResponse(
                now = ANNEX_D_TIME + 10.minutes,
                deviceResponse = rspItem,
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = null,
                zkSystemRepository = zkRepo,
                request = req,
            )
        }
    }

    /**
     * Annex D.6.8 (SD-JWT VC in `OtherDocument`): verifies [DeviceRequest.fromDataItem] (`docFormat = "dc+sd-jwt"`,
     * `dataElementIdentifierMapping`), `OtherDocument.decompressData`, [SdJwtKb.fromCompactSerialization],
     * `SdJwt.validate` (valid at Annex D time, expired afterward), [VicalTrustManager.verify] on the SD-JWT `x5c`
     * chain (`Utopia Photo ID CA`), [DeviceResponse.verify], and [VerificationUtil.verifyMdocDeviceResponse].
     */
    @Test
    fun testD68SdJwtVc() = runTest {
        val sessionTranscript = Cbor.decode(TV.D4_SESSION_TRANSCRIPT.fromHexByteString())
        val req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_8_DEVICE_REQUEST.fromHexByteString()))
        val rspItem = Cbor.decode(TV.D6_8_DEVICE_RESPONSE.fromHexByteString())
        val rsp = DeviceResponse.fromDataItem(rspItem)

        val otherDoc = rsp.otherDocuments.single()
        assertEquals("dc+sd-jwt", otherDoc.docFormat)
        assertEquals(listOf(1), otherDoc.docRequestIds)
        assertEquals(
            TV.D6_8_SD_JWT_PRESENTATION,
            otherDoc.decompressData().decodeToString()
        )
        val sdJwt = SdJwtKb.fromCompactSerialization(TV.D6_8_SD_JWT_PRESENTATION).sdJwt
        assertNull(sdJwt.validFrom)
        val sdJwtValidation = sdJwt.validate(now = ANNEX_D_TIME)
        assertFalse(sdJwtValidation.hasErrors, "SD-JWT validation errors: ${sdJwtValidation.errors}")
        assertTrue(sdJwt.validate(now = Instant.parse("2027-04-16T00:00:00Z")).hasErrors)

        val vicalTrustManager = VicalTrustManager(SignedVical.parse(TV.D7_1_SIGNED_VICAL.fromHex()))
        val x5cChain = assertNotNull(sdJwt.x5c).certificates
        assertTrue(vicalTrustManager.verify(chain = x5cChain, atTime = ANNEX_D_TIME).isTrusted)
        assertTrue(
            vicalTrustManager.verify(
                chain = x5cChain,
                atTime = ANNEX_D_TIME,
                docType = "org.iso.23220.photoid.1"
            ).isTrusted
        )
        assertFalse(
            vicalTrustManager.verify(
                chain = x5cChain,
                atTime = ANNEX_D_TIME,
                docType = "org.iso.18013.5.1.mDL"
            ).isTrusted
        )

        rsp.verify(
            sessionTranscript = sessionTranscript,
            deviceRequest = req,
            atTime = ANNEX_D_TIME
        )
        assertNotNull(otherDoc.expectedAudience)

        val verified = VerificationUtil.verifyMdocDeviceResponse(
            now = ANNEX_D_TIME,
            deviceResponse = rspItem,
            sessionTranscript = sessionTranscript,
            eReaderKey = null,
            documentTypeRepository = null,
            zkSystemRepository = null,
            request = req,
        )
        val jp = assertIs<JsonVerifiedPresentation>(verified.single())
        assertEquals("urn:example:utopia:photoid:1", jp.vct)
        assertEquals(listOf(1), jp.docRequestIds)
        val claimMap = jp.issuerSignedClaims.associateBy { it.claimPath }
        assertEquals(
            "Sample",
            claimMap[buildJsonArray { add(JsonPrimitive("family_name")) }]!!.value.jsonPrimitive.content
        )
        assertEquals(
            "Alex",
            claimMap[buildJsonArray { add(JsonPrimitive("given_name")) }]!!.value.jsonPrimitive.content
        )
        val ageOverObj = claimMap[buildJsonArray { add(JsonPrimitive("age_equal_or_over")) }]!!.value.jsonObject
        assertEquals(true, ageOverObj["18"]!!.jsonPrimitive.booleanOrNull)
    }

    /**
     * Annex D.6.9 (Multiple documents per request): verifies [DeviceRequest.fromDataItem]
     * (`uniqueDocSetRequired = false`), `IssuerNamespaces.validate`/`validateAgainstMso`, [DeviceResponse.verify],
     * and [VerificationUtil.verifyMdocDeviceResponse] accepting `C-PHOTOID-A` and `C-PHOTOID-B`
     * (`docRequestIds = [0]`).
     */
    @Test
    fun testD69MultiplePhotoIds() = runTest {
        val sessionTranscript = Cbor.decode(TV.D4_SESSION_TRANSCRIPT.fromHexByteString())
        val req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_9_DEVICE_REQUEST.fromHexByteString()))
        assertEquals(false, req.docRequests.single().docRequestInfo?.uniqueDocSetRequired)

        val rspItem = Cbor.decode(TV.D6_9_DEVICE_RESPONSE.fromHexByteString())
        val rsp = DeviceResponse.fromDataItem(rspItem)
        rsp.verify(
            sessionTranscript = sessionTranscript,
            deviceRequest = req,
            atTime = ANNEX_D_TIME
        )
        assertEquals(2, rsp.documents.size)
        rsp.documents.forEach { assertValidIssuerNamespaces(it) }
        val givenNames = rsp.documents.map {
            it.issuerNamespaces.data["org.iso.23220.1"]!!["given_name"]!!.dataElementValue.asTstr
        }
        assertEquals(listOf("Alex", "Robin"), givenNames)
        assertTrue(rsp.documents.all { it.docRequestIds == listOf(0) })

        val verified = VerificationUtil.verifyMdocDeviceResponse(
            now = ANNEX_D_TIME,
            deviceResponse = rspItem,
            sessionTranscript = sessionTranscript,
            eReaderKey = null,
            documentTypeRepository = null,
            zkSystemRepository = null,
            request = req,
        )
        assertEquals(2, verified.size)
    }

    /**
     * Annex D.6.10 (Identifier list revocation): verifies [MobileSecurityObject] [RevocationStatus.IdentifierList],
     * [IdentifierList.fromCwt] (`iat`/`exp`/`ttl`, signature, and membership checks), and full
     * [CachingRevocationChecker] HTTP fetching, trusted-root enforcement, caching, and expiration behavior.
     */
    @Test
    fun testD610IdentifierListRevocation() = runTest {
        val revMso = parseAndVerifyIssuerAuth(TV.D3_C_MDL_A_REV_ISSUER_AUTH)
        val revStatus = assertIs<RevocationStatus.IdentifierList>(revMso.revocationStatus)
        val trustedRevCa = assertNotNull(revStatus.certificate)
        val revokedId = ByteString("4eb8cf7d856c456f6b9d58b44b5f5a5d".fromHex())

        val identifierList = IdentifierList.fromCwt(
            cwt = TV.D6_10_IDENTIFIER_LIST_CWT.fromHex(),
            trustedRootCert = trustedRevCa,
            atTime = ANNEX_D_TIME
        )
        assertEquals(Instant.parse("2027-02-01T00:00:00Z"), identifierList.creationTime)
        assertEquals(ANNEX_D_TIME + 1.days, identifierList.expirationTime)
        assertNull(identifierList.aggregationUri)
        assertNull(trustedRevCa.revocationAggregationUri)
        assertFalse(identifierList.contains(revStatus.id))
        assertTrue(identifierList.contains(revokedId))
        assertTrue(identifierList.contains(ByteString("9609545d7e37e31656cc9476fd87d910".fromHex())))
        assertTrue(identifierList.contains(ByteString("a8268a3bdec907bc57b36b34e5dec4b0".fromHex())))

        var fetchCount = 0
        val client = HttpClient(
            MockEngine { request ->
                fetchCount++
                assertEquals(revStatus.uri, request.url.toString())
                respond(
                    content = TV.D6_10_IDENTIFIER_LIST_CWT.fromHex(),
                    status = HttpStatusCode.OK,
                    headers = headersOf(HttpHeaders.ContentType, "application/identifierlist+cwt")
                )
            }
        )
        val checker = CachingRevocationChecker(storage = EphemeralStorage(), httpClient = client)

        // Caller must provide a trusted root when onlyTrusted = true even when status carries a certificate
        val untrustedResult = checker.check(
            revocationStatus = revStatus,
            issuerCert = null,
            onlyTrusted = true,
            atTime = ANNEX_D_TIME
        )
        assertEquals(RevocationCheckState.UNKNOWN, untrustedResult.state)
        assertFalse(untrustedResult.isTrusted)
        assertEquals(0, fetchCount)

        val validResult = checker.check(
            revocationStatus = revStatus,
            issuerCert = trustedRevCa,
            onlyTrusted = true,
            atTime = ANNEX_D_TIME
        )
        assertEquals(RevocationCheckState.VALID, validResult.state)
        assertTrue(validResult.isTrusted)
        assertNull(validResult.error)
        assertNull(validResult.aggregationUri)
        assertEquals(1, fetchCount)

        val revokedResult = checker.check(
            revocationStatus = revStatus.copy(id = revokedId),
            issuerCert = trustedRevCa,
            onlyTrusted = true,
            atTime = ANNEX_D_TIME
        )
        assertEquals(RevocationCheckState.INVALID, revokedResult.state)
        assertTrue(revokedResult.isTrusted)
        assertNull(revokedResult.error)
        assertEquals(1, fetchCount)

        val expiredResult = checker.check(
            revocationStatus = revStatus,
            issuerCert = trustedRevCa,
            onlyTrusted = true,
            atTime = Instant.parse("2027-02-09T00:00:00Z"),
            bypassCache = true
        )
        assertEquals(RevocationCheckState.UNKNOWN, expiredResult.state)
        assertFalse(expiredResult.isTrusted)

        assertNull(checker.prefetchForIssuer(trustedRevCa, atTime = ANNEX_D_TIME))

        val aggUri = "https://example.org/utopia/aggregation"
        var prefetchFetches = 0
        val prefetchChecker = CachingRevocationChecker(
            storage = EphemeralStorage(),
            httpClient = HttpClient(
                MockEngine { request ->
                    prefetchFetches++
                    when (request.url.toString()) {
                        aggUri -> respond(
                            content = buildJsonObject {
                                putJsonArray("status_lists") {
                                    add(revStatus.uri)
                                }
                            }.toString(),
                            status = HttpStatusCode.OK,
                            headers = headersOf(HttpHeaders.ContentType, ContentType.Application.Json.toString())
                        )
                        revStatus.uri -> respond(
                            content = TV.D6_10_IDENTIFIER_LIST_CWT.fromHex(),
                            status = HttpStatusCode.OK,
                            headers = headersOf(HttpHeaders.ContentType, "application/identifierlist+cwt")
                        )
                        else -> respond(content = "Not Found", status = HttpStatusCode.NotFound)
                    }
                }
            ),
            useETag = false,
            useLastModified = false,
        )

        // Fail-closed: onlyTrusted = true without issuerCert rejects prefetch before any network fetch
        val untrustedPrefetch = prefetchChecker.prefetchFromAggregationUri(
            aggregationUri = aggUri,
            issuerCert = null,
            onlyTrusted = true,
            atTime = ANNEX_D_TIME,
        )
        assertNotNull(untrustedPrefetch.error)
        assertTrue(untrustedPrefetch.fetchedUris.isEmpty())
        assertEquals(0, prefetchFetches)

        val trustedPrefetch = prefetchChecker.prefetchFromAggregationUri(
            aggregationUri = aggUri,
            issuerCert = trustedRevCa,
            onlyTrusted = true,
            atTime = ANNEX_D_TIME,
        )
        assertNull(trustedPrefetch.error)
        assertEquals(listOf(revStatus.uri), trustedPrefetch.fetchedUris)
        assertTrue(trustedPrefetch.failedUris.isEmpty())
        assertEquals(2, prefetchFetches)

        // Subsequent check() hits the cache seeded by aggregation prefetch without extra HTTP calls
        val cachedValid = prefetchChecker.check(
            revocationStatus = revStatus,
            issuerCert = trustedRevCa,
            onlyTrusted = true,
            atTime = ANNEX_D_TIME,
        )
        assertEquals(RevocationCheckState.VALID, cachedValid.state)
        assertTrue(cachedValid.isTrusted)
        val cachedRevoked = prefetchChecker.check(
            revocationStatus = revStatus.copy(id = revokedId),
            issuerCert = trustedRevCa,
            onlyTrusted = true,
            atTime = ANNEX_D_TIME,
        )
        assertEquals(RevocationCheckState.INVALID, cachedRevoked.state)
        assertTrue(cachedRevoked.isTrusted)
        assertEquals(2, prefetchFetches)
    }

    /**
     * Annex D.6.11 (Non-key-bound mdoc): verifies [DeviceRequest.fromDataItem] (`nonKeyBoundSupported = true`),
     * `IssuerNamespaces.validate`/`validateAgainstMso`, [DeviceResponse.verify] +
     * [VerificationUtil.verifyMdocDeviceResponse] accepting `deviceAuth == null` on `C-NKB` (`keyBound = false`),
     * and fail-closed rejection (`IllegalStateException`) when verified without an authorizing [DeviceRequest].
     */
    @Test
    fun testD611NonKeyBoundMdoc() = runTest {
        val sessionTranscript = Cbor.decode(TV.D4_SESSION_TRANSCRIPT.fromHexByteString())
        val req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_11_DEVICE_REQUEST.fromHexByteString()))
        assertEquals(true, req.docRequests.single().docRequestInfo?.nonKeyBoundSupported)

        val rspItem = Cbor.decode(TV.D6_11_DEVICE_RESPONSE.fromHexByteString())
        val rsp = DeviceResponse.fromDataItem(rspItem)
        rsp.verify(
            sessionTranscript = sessionTranscript,
            deviceRequest = req,
            atTime = ANNEX_D_TIME
        )
        val doc = rsp.documents.single()
        assertNull(doc.deviceAuth)
        assertEquals(listOf(0), doc.docRequestIds)
        assertValidIssuerNamespaces(doc)
        val ns = doc.issuerNamespaces.data["com.example.eventticket"]!!
        assertEquals("Example Concert", ns["event_name"]!!.dataElementValue.asTstr)
        assertEquals("A-12", ns["seat"]!!.dataElementValue.asTstr)

        val verified = VerificationUtil.verifyMdocDeviceResponse(
            now = ANNEX_D_TIME,
            deviceResponse = rspItem,
            sessionTranscript = sessionTranscript,
            eReaderKey = null,
            documentTypeRepository = null,
            zkSystemRepository = null,
            request = req,
        )
        val vp = assertIs<MdocVerifiedPresentation>(verified.single())
        assertEquals("com.example.eventticket", vp.docType)
        assertEquals(listOf(0), vp.docRequestIds)
        assertFalse(vp.keyBound)

        assertFailsWith<IllegalStateException> {
            DeviceResponse.fromDataItem(rspItem).verify(
                sessionTranscript = sessionTranscript,
                deviceRequest = null,
                atTime = ANNEX_D_TIME
            )
        }
        assertFailsWith<IllegalStateException> {
            VerificationUtil.verifyMdocDeviceResponse(
                now = ANNEX_D_TIME,
                deviceResponse = rspItem,
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = null,
                zkSystemRepository = null,
                request = null,
            )
        }
    }

    /**
     * Annex D.7.1 & D.7.2 (VICAL and RICAL trust lists): verifies `D7_1_VICAL`/`D7_2_RICAL` payload equality,
     * [SignedVical.parse]/[SignedVical.generate] and [SignedRical.parse]/[SignedRical.generate] round-trips,
     * [VicalTrustManager.verify] across `C-MDL-A`, `C-PHOTOID-A`, `C-DPC`, `C-NKB`, [RicalTrustManager.verify] on D.6.2
     * reader chains, and negative rejections (wrong `docType`, before `date`, after `notAfter`, and untrusted chain).
     */
    @Test
    fun testD7TrustListsVicalAndRical() = runTest {
        val vicalCose = CoseSign1.fromDataItem(Cbor.decode(TV.D7_1_SIGNED_VICAL.fromHexByteString()))
        assertEquals(TV.D7_1_VICAL.fromHexByteString(), vicalCose.payload)
        val signedVical = SignedVical.parse(TV.D7_1_SIGNED_VICAL.fromHex())
        assertEquals("Example VICAL Provider", signedVical.vical.vicalProvider)
        assertEquals(Instant.parse("2027-01-15T00:00:00Z"), signedVical.vical.date)
        assertEquals(Instant.parse("2027-07-15T00:00:00Z"), signedVical.vical.notAfter)
        assertEquals(Instant.parse("2027-04-15T00:00:00Z"), signedVical.vical.nextUpdate)
        assertEquals(4, signedVical.vical.certificateInfos.size)

        val vicalTrustManager = VicalTrustManager(signedVical)
        var mdlIssuerChain: List<X509Cert>? = null
        for (issuerAuthHex in listOf(
            TV.D3_C_MDL_A_ISSUER_AUTH,
            TV.D3_C_PHOTOID_A_ISSUER_AUTH,
            TV.D3_C_DPC_ISSUER_AUTH,
            TV.D3_C_NKB_ISSUER_AUTH,
        )) {
            val sign1 = CoseSign1.fromDataItem(Cbor.decode(issuerAuthHex.fromHexByteString()))
            val chain = assertNotNull(
                sign1.unprotectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)]?.asX509CertChain
            )
            val mso = MobileSecurityObject.fromDataItem(Cbor.decode(sign1.payload!!).asTaggedEncodedCbor)
            if (mso.docType == "org.iso.18013.5.1.mDL") {
                mdlIssuerChain = chain.certificates
            }
            val trustResult = vicalTrustManager.verify(
                chain = chain.certificates,
                atTime = ANNEX_D_TIME,
                docType = mso.docType
            )
            assertTrue(trustResult.isTrusted, "Expected VICAL trust for ${mso.docType}: ${trustResult.error}")
        }

        val ricalCose = CoseSign1.fromDataItem(Cbor.decode(TV.D7_2_SIGNED_RICAL.fromHexByteString()))
        assertEquals(TV.D7_2_RICAL.fromHexByteString(), ricalCose.payload)
        val signedRical = SignedRical.parse(TV.D7_2_SIGNED_RICAL.fromHex())
        assertEquals("Example RICAL Provider", signedRical.rical.provider)
        assertEquals(1L, signedRical.rical.id)
        assertEquals(Instant.parse("2027-07-15T00:00:00Z"), signedRical.rical.notAfter)
        assertEquals(Instant.parse("2027-04-15T00:00:00Z"), signedRical.rical.nextUpdate)

        val ricalTrustManager = RicalTrustManager(signedRical)
        val req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_2_DEVICE_REQUEST.fromHexByteString()))
        val readerChain = assertNotNull(req.docRequests[0].readerAuthCertChain).certificates
        val readerTrustResult = ricalTrustManager.verify(chain = readerChain, atTime = ANNEX_D_TIME)
        assertTrue(readerTrustResult.isTrusted, "Expected RICAL trust: ${readerTrustResult.error}")

        // Negative VICAL & RICAL trust checks
        val mdlChain = assertNotNull(mdlIssuerChain)
        assertFalse(
            vicalTrustManager.verify(
                chain = mdlChain,
                atTime = ANNEX_D_TIME,
                docType = "org.iso.23220.photoid.1"
            ).isTrusted
        )
        assertFalse(
            vicalTrustManager.verify(
                chain = mdlChain,
                atTime = Instant.parse("2027-01-14T23:59:59Z"),
                docType = "org.iso.18013.5.1.mDL"
            ).isTrusted
        )
        assertFalse(
            vicalTrustManager.verify(
                chain = mdlChain,
                atTime = Instant.parse("2027-07-15T00:00:01Z"),
                docType = "org.iso.18013.5.1.mDL"
            ).isTrusted
        )
        assertFalse(
            vicalTrustManager.verify(chain = readerChain, atTime = ANNEX_D_TIME).isTrusted
        )

        assertFalse(
            ricalTrustManager.verify(
                chain = readerChain,
                atTime = Instant.parse("2027-01-14T23:59:59Z")
            ).isTrusted
        )
        assertFalse(
            ricalTrustManager.verify(
                chain = readerChain,
                atTime = Instant.parse("2027-07-15T00:00:01Z")
            ).isTrusted
        )
        assertFalse(
            ricalTrustManager.verify(chain = mdlChain, atTime = ANNEX_D_TIME).isTrusted
        )

        // SignedVical & SignedRical generate() -> parse() round-trip checks
        val kVical = p256Key(TV.D2_K_VICAL_D, TV.D2_K_VICAL_X, TV.D2_K_VICAL_Y)
        val regeneratedVical = SignedVical.parse(
            signedVical.generate(AsymmetricKey.AnonymousExplicit(kVical))
        )
        assertTrue(
            VicalTrustManager(regeneratedVical).verify(
                chain = mdlChain,
                atTime = ANNEX_D_TIME,
                docType = "org.iso.18013.5.1.mDL"
            ).isTrusted
        )

        val kRical = p256Key(TV.D2_K_RICAL_D, TV.D2_K_RICAL_X, TV.D2_K_RICAL_Y)
        val regeneratedRical = SignedRical.parse(
            signedRical.generate(AsymmetricKey.AnonymousExplicit(kRical))
        )
        assertTrue(
            RicalTrustManager(regeneratedRical).verify(
                chain = readerChain,
                atTime = ANNEX_D_TIME
            ).isTrusted
        )
    }

    /**
     * Annex D.4 & D.5.5 (NFC CCE state machines): drives [mdocReaderNfcHandover] (`NFC_CCE_ONLY`) against D.5.5
     * `CCESelectResponse` and D.4 `CCEHandoverSelect` (verifying `apduCommandMaxSize = 255`, `apduResponseMaxSize =
     * 256`, supplemented BLE L2CAP PSM 129, and `DeviceEngagement` bytes), and drives [MdocNfcCceEngagementHelper]
     * with `D4_CCE_HANDOVER_REQUEST` and chained `D5_5_SM1_COMMAND_APDU_1`/`2` + `D5_5_SM2_COMMAND_APDU_1`
     * (`GET RESPONSE` with SW `6100` chunking).
     */
    @Test
    fun testD4AndD55CceNfcStateMachines() = runTest {
        val kEr = p256Key(TV.D2_K_ER_D, TV.D2_K_ER_X, TV.D2_K_ER_Y)
        val kEd = p256Key(TV.D2_K_ED_D, TV.D2_K_ED_X, TV.D2_K_ED_Y)
        val d4Re = ReaderEngagement.fromDataItem(
            dataItem = Cbor.decode(TV.D4_READER_ENGAGEMENT.fromHexByteString()),
            engagementType = MdocEngagementType.CCE_REQUEST
        )

        var capturedCceReq: ByteString? = null
        val cceMockTag = object : NfcIsoTag() {
            override val maxTransceiveLength: Int = 512
            private var cceSelected = false
            private var inBuf = ByteStringBuilder()
            private var outChunks: MutableList<ByteString> = mutableListOf()

            override suspend fun close() {}
            override suspend fun updateDialogMessage(message: String) {}

            override suspend fun transceive(command: CommandApdu): ResponseApdu {
                return when (command.ins) {
                    Nfc.INS_SELECT -> {
                        assertEquals(Nfc.INS_SELECT_P1_APPLICATION, command.p1)
                        assertEquals(Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID, command.payload)
                        cceSelected = true
                        ResponseApdu(
                            status = Nfc.RESPONSE_STATUS_SUCCESS,
                            payload = ByteString(TV.D5_5_CCE_SELECT_RESPONSE.fromHex())
                        )
                    }
                    Nfc.INS_ENVELOPE -> {
                        assertTrue(cceSelected)
                        inBuf.append(command.payload)
                        if (command.cla == Nfc.CLA_CHAIN_NOT_LAST) {
                            ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS)
                        } else {
                            capturedCceReq = extractFromDo53(inBuf.toByteString())
                            inBuf = ByteStringBuilder()
                            val reply = encapsulateInDo53(ByteString(TV.D4_CCE_HANDOVER_SELECT.fromHex()))
                            val chunkLen = minOf(command.le.takeIf { it > 0 } ?: 256, 256)
                            for (off in 0 until reply.size step chunkLen) {
                                outChunks.add(reply.substring(off, minOf(off + chunkLen, reply.size)))
                            }
                            nextResponseChunk()
                        }
                    }
                    Nfc.INS_GET_RESPONSE -> nextResponseChunk()
                    else -> error("Unexpected APDU ins=${command.ins}")
                }
            }

            private fun nextResponseChunk(): ResponseApdu {
                val chunk = outChunks.removeAt(0)
                val remaining = outChunks.sumOf { it.size }
                val status = when {
                    remaining == 0 -> Nfc.RESPONSE_STATUS_SUCCESS
                    remaining <= 255 -> Nfc.RESPONSE_STATUS_CHAINING_RESPONSE_BYTES_STILL_AVAILABLE + remaining
                    else -> Nfc.RESPONSE_STATUS_CHAINING_RESPONSE_BYTES_STILL_AVAILABLE
                }
                return ResponseApdu(status, chunk)
            }
        }

        val readerResult = assertNotNull(
            mdocReaderNfcHandover(
                tag = cceMockTag,
                negotiatedHandoverConnectionMethods = d4Re.connectionMethods,
                options = MdocReaderNfcHandoverOptions(
                    engagementType = MdocReaderNfcEngagementType.NFC_CCE_ONLY,
                    cceEReaderKey = kEr
                )
            )
        )
        assertEquals(MdocHandoverType.CCE_HANDOVER, readerResult.type)
        assertEquals(255, readerResult.apduCommandMaxSize)
        assertEquals(256, readerResult.apduResponseMaxSize)
        assertEquals(kEr, readerResult.eReaderKey)
        assertContentEquals(TV.D4_DEVICE_ENGAGEMENT.fromHex(), readerResult.encodedDeviceEngagement.toByteArray())
        assertEquals(
            Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(TV.D4_CCE_HANDOVER_SELECT.fromHexByteString()))),
            Cbor.encode(readerResult.handover[0])
        )
        val l2capMethod = readerResult.connectionMethods
            .filterIsInstance<MdocConnectionMethod.Ble.DirectL2capCentral>()
            .single()
        assertEquals(129, l2capMethod.psm)
        assertNotNull(l2capMethod.uuid)
        val sentRe = ReaderEngagement.fromDataItem(
            Cbor.decode(assertNotNull(capturedCceReq))[0],
            MdocEngagementType.CCE_REQUEST
        )
        assertEquals(kEr.publicKey, sentRe.eReaderKey)

        // Mdoc side: feed D.5.5 Select, D.4 CCEHandoverRequest, and D.5.5 chained SM1/SM2 APDUs
        var receivedSm1: ByteString? = null
        var handoverMethod: MdocConnectionMethod? = null
        var handoverDe: ByteString? = null
        var handoverItem: DataItem? = null
        var handoverEReaderKey: EcPublicKey? = null
        val largeReply = TV.D4_DEVICE_RESPONSE.fromHex()
        assertTrue(largeReply.size > 512)
        lateinit var helper: MdocNfcCceEngagementHelper
        helper = MdocNfcCceEngagementHelper(
            eDeviceKey = kEd.publicKey,
            onHandoverComplete = { method, encodedDe, handover, eReaderKey ->
                handoverMethod = method
                handoverDe = encodedDe
                handoverItem = handover
                handoverEReaderKey = eReaderKey
            },
            onMessageReceived = { msg ->
                receivedSm1 = msg
                helper.sendMessage(ByteString(largeReply))
            },
            onError = { err -> fail("Unexpected MdocNfcCceEngagementHelper error: $err") },
            handoverPicker = { null },
            apduCommandMaxSize = 255L,
            apduResponseMaxSize = 256L
        )
        val selectRsp = helper.processApdu(
            CommandApdu(
                cla = Nfc.CLA_CHAIN_LAST,
                ins = Nfc.INS_SELECT,
                p1 = Nfc.INS_SELECT_P1_APPLICATION,
                p2 = Nfc.INS_SELECT_P2_APPLICATION,
                payload = Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID,
                le = 0x100
            )
        )
        assertEquals(Nfc.RESPONSE_STATUS_SUCCESS, selectRsp.status)
        assertContentEquals(TV.D5_5_CCE_SELECT_RESPONSE.fromHex(), selectRsp.payload.toByteArray())

        val hsRsp = helper.processApdu(
            CommandApdu(
                cla = Nfc.CLA_CHAIN_LAST,
                ins = Nfc.INS_ENVELOPE,
                p1 = 0,
                p2 = 0,
                payload = encapsulateInDo53(ByteString(TV.D4_CCE_HANDOVER_REQUEST.fromHex())),
                le = 0x100
            )
        )
        assertEquals(Nfc.RESPONSE_STATUS_SUCCESS, hsRsp.status)
        assertNull(handoverMethod)
        assertEquals(kEr.publicKey, handoverEReaderKey)
        assertEquals(
            Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(TV.D4_CCE_HANDOVER_REQUEST.fromHexByteString()))),
            Cbor.encode(assertNotNull(handoverItem)[1])
        )
        val hsCbor = Cbor.decode(extractFromDo53(hsRsp.payload))
        assertEquals(
            kEd.publicKey,
            DeviceEngagement.fromDataItem(hsCbor[0], MdocEngagementType.CCE_SELECT).eDeviceKey
        )
        assertEquals(Cbor.encode(hsCbor[0]), assertNotNull(handoverDe))

        val sm1Rsp1 = helper.processApdu(CommandApdu.decode(TV.D5_5_SM1_COMMAND_APDU_1.fromHex()))
        assertContentEquals(TV.D5_5_SM1_RESPONSE_APDU_1.fromHex(), sm1Rsp1.encode())

        var chunkRsp = helper.processApdu(CommandApdu.decode(TV.D5_5_SM1_COMMAND_APDU_2.fromHex()))
        assertEquals(TV.D5_5_SESSION_MESSAGE_1.fromHex().toList(), assertNotNull(receivedSm1).toByteArray().toList())
        assertEquals(Nfc.RESPONSE_STATUS_CHAINING_RESPONSE_BYTES_STILL_AVAILABLE, chunkRsp.status)
        assertEquals(256, chunkRsp.payload.size)
        assertEquals(0x53.toByte(), chunkRsp.payload[0])

        val assembledReply = ByteStringBuilder()
        assembledReply.append(chunkRsp.payload)
        val getResponseCmd = CommandApdu.decode(TV.D5_5_SM2_COMMAND_APDU_1.fromHex())
        while (chunkRsp.status != Nfc.RESPONSE_STATUS_SUCCESS) {
            chunkRsp = helper.processApdu(getResponseCmd)
            assembledReply.append(chunkRsp.payload)
        }
        assertContentEquals(largeReply, extractFromDo53(assembledReply.toByteString()).toByteArray())

        // Also confirm MdocNfcCceEngagementHelper negotiates D.4's BLE L2CAP method when picked
        var pickedBleMethod: MdocConnectionMethod? = null
        val bleHelper = MdocNfcCceEngagementHelper(
            eDeviceKey = kEd.publicKey,
            onHandoverComplete = { method, _, _, _ -> pickedBleMethod = method },
            onMessageReceived = {},
            onError = { err -> fail("Unexpected BLE CCE error: $err") },
            handoverPicker = { methods ->
                methods.filterIsInstance<MdocConnectionMethod.Ble.DirectL2capCentral>().first()
            }
        )
        assertEquals(
            Nfc.RESPONSE_STATUS_SUCCESS,
            bleHelper.processApdu(
                CommandApdu(
                    cla = Nfc.CLA_CHAIN_LAST,
                    ins = Nfc.INS_SELECT,
                    p1 = Nfc.INS_SELECT_P1_APPLICATION,
                    p2 = Nfc.INS_SELECT_P2_APPLICATION,
                    payload = Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID,
                    le = 0x100
                )
            ).status
        )
        assertEquals(
            Nfc.RESPONSE_STATUS_SUCCESS,
            bleHelper.processApdu(
                CommandApdu(
                    cla = Nfc.CLA_CHAIN_LAST,
                    ins = Nfc.INS_ENVELOPE,
                    p1 = 0,
                    p2 = 0,
                    payload = encapsulateInDo53(ByteString(TV.D4_CCE_HANDOVER_REQUEST.fromHex())),
                    le = 0x100
                )
            ).status
        )
        val selectedL2cap = assertIs<MdocConnectionMethod.Ble.DirectL2capCentral>(pickedBleMethod)
        assertEquals(129, selectedL2cap.psm)
    }

    /**
     * Annex D.5.3 & D.5.4 (NFC NDEF Handover state machines): verifies [mdocReaderNfcHandover] falling back from
     * CCE AID (`0x6a82`) to static handover (reproducing `D5_3_SESSION_TRANSCRIPT` and BLE L2CAP PSM 131) and
     * negotiated handover against D.5.4 TNEP/NDEF messages, and verifies [MdocNfcEngagementHelper] ingesting the
     * verbatim `D5_4_HANDOVER_REQUEST` NDEF payload (gracefully ignoring `application/vnd.wfa.nan`).
     */
    @Test
    fun testD53AndD54NdefHandoverStateMachines() = runTest {
        fun wrapNdefFile(ndefBytes: ByteArray): ByteString = buildByteString {
            appendUInt16(ndefBytes.size)
            append(ndefBytes)
        }

        // 1. D.5.3 Static Handover via mdocReaderNfcHandover (CCE AID -> 0x6a82 fallback)
        val ccStatic = ResponseApdu.decode(TV.D5_3_CC_FILE_RESPONSE_APDU.fromHex()).payload
        val ndefStatic = wrapNdefFile(TV.D5_3_HANDOVER_SELECT.fromHex())
        val staticTag = object : NfcIsoTag() {
            override val maxTransceiveLength: Int = 1024
            private var selectedFileId: Int = 0

            override suspend fun close() {}
            override suspend fun updateDialogMessage(message: String) {}

            override suspend fun transceive(command: CommandApdu): ResponseApdu = when (command.ins) {
                Nfc.INS_SELECT -> when (command.p1) {
                    Nfc.INS_SELECT_P1_APPLICATION -> when (command.payload) {
                        Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID ->
                            ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                        Nfc.NDEF_APPLICATION_ID -> ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS)
                        else -> ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                    }
                    Nfc.INS_SELECT_P1_FILE -> {
                        selectedFileId = command.payload.getUInt16(0).toInt()
                        ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS)
                    }
                    else -> error("Unexpected SELECT p1=${command.p1}")
                }
                Nfc.INS_READ_BINARY -> {
                    val file = when (selectedFileId) {
                        Nfc.NDEF_CAPABILITY_CONTAINER_FILE_ID -> ccStatic
                        0xe104 -> ndefStatic
                        else -> error("Unexpected file $selectedFileId")
                    }
                    val offset = command.p1 * 0x100 + command.p2
                    ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS, file.substring(offset, offset + command.le))
                }
                else -> error("Unexpected static ins=${command.ins}")
            }
        }
        val staticResult = assertNotNull(
            mdocReaderNfcHandover(tag = staticTag, negotiatedHandoverConnectionMethods = emptyList())
        )
        assertEquals(MdocHandoverType.STATIC_HANDOVER, staticResult.type)
        assertEquals(
            131,
            staticResult.connectionMethods
                .filterIsInstance<MdocConnectionMethod.Ble.DirectL2capPeripheral>()
                .single()
                .psm
        )
        val d4Re = ReaderEngagement.fromDataItem(
            Cbor.decode(TV.D4_READER_ENGAGEMENT.fromHexByteString()),
            MdocEngagementType.CCE_REQUEST
        )
        val d53Reconstructed = buildCborArray {
            add(Tagged(Tagged.ENCODED_CBOR, Bstr(staticResult.encodedDeviceEngagement)))
            add(Cbor.decode(d4Re.eReaderKeyBytes!!))
            add(staticResult.handover)
        }
        assertEquals(TV.D5_3_SESSION_TRANSCRIPT.fromHexByteString(), Cbor.encode(d53Reconstructed))

        // 2. D.5.4 Negotiated Handover via mdocReaderNfcHandover
        val kEr = p256Key(TV.D2_K_ER_D, TV.D2_K_ER_X, TV.D2_K_ER_Y)
        val hrBytes = TV.D5_4_HANDOVER_REQUEST.fromHex()
        val hsBytes = TV.D5_4_HANDOVER_SELECT.fromHex()
        val hrMsg = NdefMessage.fromEncoded(hrBytes)
        val d54ReRecord = hrMsg.records.single {
            it.type.decodeToString() == Nfc.EXTERNAL_TYPE_ISO_18013_5_READER_ENGAGEMENT
        }
        val d54Re = ReaderEngagement.fromDataItem(Cbor.decode(d54ReRecord.payload))
        val d54ReaderMethods = hrMsg.records.flatMap { rec ->
            MdocConnectionMethod.decodeNdefHandoverCarrier(
                record = rec,
                senderRole = MdocRole.MDOC_READER,
                fallbackUuid = null,
                auxiliaryRecords = hrMsg.records
            )
        }
        val expectedBleUuid = d54ReaderMethods.filterIsInstance<MdocConnectionMethod.Ble>().first().uuid
        val ccNegotiated = ResponseApdu.decode(TV.D5_4_CC_FILE_RESPONSE_APDU.fromHex()).payload
        var capturedHrMessage: NdefMessage? = null
        val negotiatedTag = object : NfcIsoTag() {
            override val maxTransceiveLength: Int = 1024
            private var selectedFileId: Int = 0
            private var currentNdefFile = wrapNdefFile(TV.D5_4_TNEP_SERVICE_PARAMETER.fromHex())
            private var writeBuffer: ByteStringBuilder? = null
            private var writeStep = 0

            override suspend fun close() {}
            override suspend fun updateDialogMessage(message: String) {}

            override suspend fun transceive(command: CommandApdu): ResponseApdu = when (command.ins) {
                Nfc.INS_SELECT -> when (command.p1) {
                    Nfc.INS_SELECT_P1_APPLICATION -> when (command.payload) {
                        Nfc.ISO_MDOC_NFC_CCE_APPLICATION_ID ->
                            ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                        Nfc.NDEF_APPLICATION_ID -> ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS)
                        else -> ResponseApdu(Nfc.RESPONSE_STATUS_ERROR_FILE_OR_APPLICATION_NOT_FOUND)
                    }
                    Nfc.INS_SELECT_P1_FILE -> {
                        selectedFileId = command.payload.getUInt16(0).toInt()
                        ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS)
                    }
                    else -> error("Unexpected SELECT p1=${command.p1}")
                }
                Nfc.INS_READ_BINARY -> {
                    val file = when (selectedFileId) {
                        Nfc.NDEF_CAPABILITY_CONTAINER_FILE_ID -> ccNegotiated
                        else -> currentNdefFile
                    }
                    val offset = command.p1 * 0x100 + command.p2
                    ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS, file.substring(offset, offset + command.le))
                }
                Nfc.INS_UPDATE_BINARY -> {
                    val offset = command.p1 * 0x100 + command.p2
                    val data = command.payload
                    val completedMessage: NdefMessage? = when {
                        offset == 0 && data.size > 2 -> NdefMessage.fromEncoded(data.toByteArray(2))
                        offset == 0 && data.size == 2 -> {
                            val len = data.getUInt16(0).toInt()
                            if (len == 0) {
                                writeBuffer = ByteStringBuilder()
                                null
                            } else {
                                val bytes = assertNotNull(writeBuffer).toByteString().toByteArray()
                                writeBuffer = null
                                NdefMessage.fromEncoded(bytes)
                            }
                        }
                        else -> {
                            assertNotNull(writeBuffer).append(data)
                            null
                        }
                    }
                    if (completedMessage != null) {
                        if (writeStep == 0) {
                            val ts = ServiceSelectRecord.fromNdefRecord(completedMessage.records.single())
                            assertEquals(Nfc.SERVICE_NAME_CONNECTION_HANDOVER, ts?.serviceName)
                            currentNdefFile = wrapNdefFile(
                                NdefMessage(listOf(TnepStatusRecord(0).toNdefRecord())).encode()
                            )
                        } else {
                            capturedHrMessage = completedMessage
                            currentNdefFile = wrapNdefFile(hsBytes)
                        }
                        writeStep++
                    }
                    ResponseApdu(Nfc.RESPONSE_STATUS_SUCCESS)
                }
                else -> error("Unexpected negotiated ins=${command.ins}")
            }
        }
        val fixedCrRandom = object : Random() {
            override fun nextBits(bitCount: Int): Int = 0x272b and ((1 shl bitCount) - 1)
            override fun nextInt(until: Int): Int = 0x272b
        }
        val negResult = assertNotNull(
            mdocReaderNfcHandover(
                tag = negotiatedTag,
                negotiatedHandoverConnectionMethods = d54ReaderMethods,
                options = MdocReaderNfcHandoverOptions(
                    cceEReaderKey = kEr,
                    readerEngagement = d54Re,
                    random = fixedCrRandom
                )
            )
        )
        assertEquals(MdocHandoverType.NEGOTIATED_HANDOVER, negResult.type)
        val d54DePayload = NdefMessage.fromEncoded(hsBytes).records
            .single { it.type.decodeToString() == Nfc.EXTERNAL_TYPE_ISO_18013_5_DEVICE_ENGAGEMENT }
            .payload
        assertContentEquals(d54DePayload.toByteArray(), negResult.encodedDeviceEngagement.toByteArray())
        assertEquals(ByteString(hsBytes), negResult.handover[0].asBstr)
        val gattCentral = negResult.connectionMethods
            .filterIsInstance<MdocConnectionMethod.Ble.GattCentral>()
            .single()
        assertEquals(expectedBleUuid, gattCentral.uuid)
        val writtenHr = HandoverRequestRecord.fromNdefRecord(assertNotNull(capturedHrMessage).records[0])!!
        assertEquals(
            0x272b,
            CollisionResolutionRecord.fromNdefRecord(writtenHr.embeddedMessage.records[0])?.randomNumber
        )
        assertTrue(
            capturedHrMessage!!.records.any {
                it.type.decodeToString() == Nfc.EXTERNAL_TYPE_ISO_18013_5_READER_ENGAGEMENT
            }
        )

        // 3. Mdoc side: drive MdocNfcEngagementHelper through T4T NDEF exchange with verbatim D5_4_HANDOVER_REQUEST
        val kEd = p256Key(TV.D2_K_ED_D, TV.D2_K_ED_X, TV.D2_K_ED_Y)
        var helperMethods: List<MdocConnectionMethod>? = null
        var helperHandover: DataItem? = null
        var helperDe: ByteString? = null
        val ndefHelper = MdocNfcEngagementHelper(
            eDeviceKey = kEd.publicKey,
            onHandoverComplete = { methods, encodedDe, handover ->
                helperMethods = methods
                helperDe = encodedDe
                helperHandover = handover
            },
            onError = { err -> fail("Unexpected MdocNfcEngagementHelper error: $err") },
            negotiatedHandoverPicker = { methods -> methods.first() }
        )

        suspend fun transceiveChecked(cmd: CommandApdu): ResponseApdu {
            val rsp = ndefHelper.processApdu(cmd)
            assertEquals(Nfc.RESPONSE_STATUS_SUCCESS, rsp.status)
            return rsp
        }
        suspend fun readNdefFile(): NdefMessage {
            val lenBytes = transceiveChecked(
                CommandApdu(cla = 0, ins = Nfc.INS_READ_BINARY, p1 = 0, p2 = 0, payload = ByteString(), le = 2)
            ).payload
            val len = lenBytes.getUInt16(0).toInt()
            val body = transceiveChecked(
                CommandApdu(cla = 0, ins = Nfc.INS_READ_BINARY, p1 = 0, p2 = 2, payload = ByteString(), le = len)
            ).payload
            return NdefMessage.fromEncoded(body.toByteArray())
        }
        suspend fun writeNdefFile(ndefBytes: ByteArray) {
            transceiveChecked(
                CommandApdu(
                    cla = 0,
                    ins = Nfc.INS_UPDATE_BINARY,
                    p1 = 0,
                    p2 = 0,
                    payload = buildByteString { appendUInt16(0) },
                    le = 0
                )
            )
            var offset = 0
            while (offset < ndefBytes.size) {
                val end = minOf(offset + 240, ndefBytes.size)
                val fileOffset = offset + 2
                transceiveChecked(
                    CommandApdu(
                        cla = 0,
                        ins = Nfc.INS_UPDATE_BINARY,
                        p1 = fileOffset / 0x100,
                        p2 = fileOffset and 0xff,
                        payload = ByteString(ndefBytes.copyOfRange(offset, end)),
                        le = 0
                    )
                )
                offset = end
            }
            transceiveChecked(
                CommandApdu(
                    cla = 0,
                    ins = Nfc.INS_UPDATE_BINARY,
                    p1 = 0,
                    p2 = 0,
                    payload = buildByteString { appendUInt16(ndefBytes.size) },
                    le = 0
                )
            )
        }

        transceiveChecked(
            CommandApdu(
                cla = 0,
                ins = Nfc.INS_SELECT,
                p1 = Nfc.INS_SELECT_P1_APPLICATION,
                p2 = Nfc.INS_SELECT_P2_APPLICATION,
                payload = Nfc.NDEF_APPLICATION_ID,
                le = 0
            )
        )
        transceiveChecked(
            CommandApdu(
                cla = 0,
                ins = Nfc.INS_SELECT,
                p1 = Nfc.INS_SELECT_P1_FILE,
                p2 = Nfc.INS_SELECT_P2_FILE,
                payload = buildByteString { appendUInt16(Nfc.NDEF_CAPABILITY_CONTAINER_FILE_ID) },
                le = 0
            )
        )
        val helperCc = transceiveChecked(
            CommandApdu(cla = 0, ins = Nfc.INS_READ_BINARY, p1 = 0, p2 = 0, payload = ByteString(), le = 15)
        ).payload
        assertEquals(0x00.toByte(), helperCc[14])

        transceiveChecked(
            CommandApdu(
                cla = 0,
                ins = Nfc.INS_SELECT,
                p1 = Nfc.INS_SELECT_P1_FILE,
                p2 = Nfc.INS_SELECT_P2_FILE,
                payload = buildByteString { appendUInt16(0xe104) },
                le = 0
            )
        )
        val tpMsg = readNdefFile()
        assertEquals(
            Nfc.SERVICE_NAME_CONNECTION_HANDOVER,
            ServiceParameterRecord.fromNdefRecord(tpMsg.records.single())?.serviceNameUri
        )

        val serviceSelectMsg = NdefMessage(
            listOf(ServiceSelectRecord(Nfc.SERVICE_NAME_CONNECTION_HANDOVER).toNdefRecord())
        )
        writeNdefFile(serviceSelectMsg.encode())
        val teMsg = readNdefFile()
        assertEquals(0, TnepStatusRecord.fromNdefRecord(teMsg.records.single())?.status)

        writeNdefFile(hrBytes)
        val helperHsMsg = readNdefFile()
        assertNotNull(HandoverSelectRecord.fromNdefRecord(helperHsMsg.records[0]))
        val helperDeRecord = helperHsMsg.records.single {
            it.type.decodeToString() == Nfc.EXTERNAL_TYPE_ISO_18013_5_DEVICE_ENGAGEMENT
        }
        assertContentEquals(assertNotNull(helperDe).toByteArray(), helperDeRecord.payload.toByteArray())
        assertTrue(assertNotNull(helperMethods).single() is MdocConnectionMethod.Ble)
        assertEquals(ByteString(hrBytes), assertNotNull(helperHandover)[1].asBstr)
        assertEquals(ByteString(helperHsMsg.encode()), assertNotNull(helperHandover)[0].asBstr)
    }

    /**
     * Annex D CBOR round-trips: verifies `toDataItem()` -> `Cbor.encode` -> `Cbor.decode` -> `fromDataItem()`
     * re-serialization and re-verification across [DeviceEngagement] (D.4/D.5.1/D.5.2), [ReaderEngagement]
     * (D.4/D.5.2), all 5 D.3 [MobileSecurityObject]s, all 11 Annex D [DeviceRequest]s (including D.6.2/D.6.3
     * COSE reader authentication), all 9 Annex D [DeviceResponse]s, and D.6.5 [EncryptedDocumentsPlaintext].
     */
    @Test
    fun testAnnexDSerializationRoundTrips() = runTest {
        val d4SessionTranscript = Cbor.decode(TV.D4_SESSION_TRANSCRIPT.fromHexByteString())
        val kEr = p256Key(TV.D2_K_ER_D, TV.D2_K_ER_X, TV.D2_K_ER_Y)
        val kHpkeR = p256Key(TV.D2_K_HPKE_R_D, TV.D2_K_HPKE_R_X, TV.D2_K_HPKE_R_Y)

        // DeviceEngagement round-trips
        for ((hex, type) in listOf(
            TV.D4_DEVICE_ENGAGEMENT to MdocEngagementType.CCE_SELECT,
            TV.D5_1_DEVICE_ENGAGEMENT to MdocEngagementType.DEVICE_QR,
            TV.D5_2_DEVICE_ENGAGEMENT to MdocEngagementType.READER_QR,
        )) {
            val original = DeviceEngagement.fromDataItem(Cbor.decode(hex.fromHexByteString()), type)
            val reEncoded = Cbor.encode(original.toDataItem(type))
            val reparsed = DeviceEngagement.fromDataItem(Cbor.decode(reEncoded), type)
            assertEquals(original.version, reparsed.version)
            assertEquals(original.eDeviceKey, reparsed.eDeviceKey)
            assertEquals(original.connectionMethods, reparsed.connectionMethods)
            assertEquals(original.capabilities, reparsed.capabilities)
        }

        // ReaderEngagement round-trips
        for ((hex, type) in listOf(
            TV.D4_READER_ENGAGEMENT to MdocEngagementType.CCE_REQUEST,
            TV.D5_2_READER_ENGAGEMENT to MdocEngagementType.READER_QR,
        )) {
            val original = ReaderEngagement.fromDataItem(Cbor.decode(hex.fromHexByteString()), type)
            val reEncoded = Cbor.encode(original.toDataItem(type))
            val reparsed = ReaderEngagement.fromDataItem(Cbor.decode(reEncoded), type)
            assertEquals(original.version, reparsed.version)
            assertEquals(original.eReaderKey, reparsed.eReaderKey)
            assertEquals(original.connectionMethods, reparsed.connectionMethods)
        }

        // MobileSecurityObject round-trips across all 5 D.3 credentials
        for (issuerAuthHex in listOf(
            TV.D3_C_MDL_A_ISSUER_AUTH,
            TV.D3_C_MDL_A_REV_ISSUER_AUTH,
            TV.D3_C_PHOTOID_A_ISSUER_AUTH,
            TV.D3_C_DPC_ISSUER_AUTH,
            TV.D3_C_NKB_ISSUER_AUTH,
        )) {
            val original = parseAndVerifyIssuerAuth(issuerAuthHex)
            val reEncodedItem = Cbor.decode(Cbor.encode(original.toDataItem()))
            assertFalse(MobileSecurityObject.validate(reEncodedItem, now = ANNEX_D_TIME).hasErrors)
            val reparsed = MobileSecurityObject.fromDataItem(reEncodedItem)
            assertEquals(original.version, reparsed.version)
            assertEquals(original.docType, reparsed.docType)
            assertEquals(original.validFrom, reparsed.validFrom)
            assertEquals(original.validUntil, reparsed.validUntil)
            assertEquals(original.digestAlgorithm, reparsed.digestAlgorithm)
            assertEquals(original.valueDigests, reparsed.valueDigests)
            assertEquals(original.deviceKey, reparsed.deviceKey)
            assertEquals(original.deviceKeyAuthorizedNamespaces, reparsed.deviceKeyAuthorizedNamespaces)
            assertEquals(original.revocationStatus, reparsed.revocationStatus)
        }

        // DeviceRequest round-trips across all 11 Annex D request vectors
        for (reqHex in listOf(
            TV.D4_DEVICE_REQUEST,
            TV.D5_1_DEVICE_REQUEST,
            TV.D6_1_DEVICE_REQUEST,
            TV.D6_2_DEVICE_REQUEST,
            TV.D6_3_DEVICE_REQUEST,
            TV.D6_5_DEVICE_REQUEST,
            TV.D6_6_DEVICE_REQUEST,
            TV.D6_7_DEVICE_REQUEST,
            TV.D6_8_DEVICE_REQUEST,
            TV.D6_9_DEVICE_REQUEST,
            TV.D6_11_DEVICE_REQUEST,
        )) {
            val original = DeviceRequest.fromDataItem(Cbor.decode(reqHex.fromHexByteString()))
            val reparsed = DeviceRequest.fromDataItem(Cbor.decode(Cbor.encode(original.toDataItem())))
            original.verifyReaderAuthentication(sessionTranscript = d4SessionTranscript, atTime = ANNEX_D_TIME)
            reparsed.verifyReaderAuthentication(sessionTranscript = d4SessionTranscript, atTime = ANNEX_D_TIME)
            assertEquals(original.version, reparsed.version)
            assertEquals(original.docRequests.map { it.docType }, reparsed.docRequests.map { it.docType })
            assertEquals(original.readerAuthAll.size, reparsed.readerAuthAll.size)
            assertEquals(original.deviceRequestInfo != null, reparsed.deviceRequestInfo != null)
        }

        // DeviceResponse round-trips across all 9 Annex D response vectors
        val paymentRepo = DocumentTypeRepository().apply {
            addTransactionType(AnnexDPaymentTransactionType())
        }
        val d4Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D4_DEVICE_REQUEST.fromHexByteString()))
        val d61Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_1_DEVICE_REQUEST.fromHexByteString()))
        val d65Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_5_DEVICE_REQUEST.fromHexByteString()))
        val d66Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_6_DEVICE_REQUEST.fromHexByteString()))
        val d67Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_7_DEVICE_REQUEST.fromHexByteString()))
        val d68Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_8_DEVICE_REQUEST.fromHexByteString()))
        val d69Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_9_DEVICE_REQUEST.fromHexByteString()))
        val d611Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_11_DEVICE_REQUEST.fromHexByteString()))

        val d4Rsp = DeviceResponse.fromDataItem(Cbor.decode(TV.D4_DEVICE_RESPONSE.fromHexByteString()))
        DeviceResponse.fromDataItem(Cbor.decode(Cbor.encode(d4Rsp.toDataItem()))).verify(
            sessionTranscript = d4SessionTranscript,
            eReaderKey = AsymmetricKey.AnonymousExplicit(kEr),
            deviceRequest = d4Req,
            atTime = ANNEX_D_TIME
        )
        val d64Rsp = DeviceResponse.fromDataItem(Cbor.decode(TV.D6_4_DEVICE_RESPONSE.fromHexByteString()))
        DeviceResponse.fromDataItem(Cbor.decode(Cbor.encode(d64Rsp.toDataItem()))).verify(
            sessionTranscript = d4SessionTranscript,
            eReaderKey = AsymmetricKey.AnonymousExplicit(kEr),
            deviceRequest = d61Req,
            atTime = ANNEX_D_TIME
        )
        val d66Rsp = DeviceResponse.fromDataItem(Cbor.decode(TV.D6_6_DEVICE_RESPONSE.fromHexByteString()))
        DeviceResponse.fromDataItem(Cbor.decode(Cbor.encode(d66Rsp.toDataItem()))).verify(
            sessionTranscript = d4SessionTranscript,
            deviceRequest = d66Req,
            documentTypeRepository = paymentRepo,
            atTime = ANNEX_D_TIME
        )
        for ((rspHex, req) in listOf(
            TV.D6_1_DEVICE_RESPONSE to d61Req,
            TV.D6_7_DEVICE_RESPONSE to d67Req,
            TV.D6_8_DEVICE_RESPONSE to d68Req,
            TV.D6_9_DEVICE_RESPONSE to d69Req,
            TV.D6_11_DEVICE_RESPONSE to d611Req,
        )) {
            val original = DeviceResponse.fromDataItem(Cbor.decode(rspHex.fromHexByteString()))
            val reparsed = DeviceResponse.fromDataItem(Cbor.decode(Cbor.encode(original.toDataItem())))
            assertEquals(original.version, reparsed.version)
            reparsed.verify(sessionTranscript = d4SessionTranscript, deviceRequest = req, atTime = ANNEX_D_TIME)
        }

        // D.6.5 EncryptedDocuments + EncryptedDocumentsPlaintext round-trip
        val d65Rsp = DeviceResponse.fromDataItem(Cbor.decode(TV.D6_5_DEVICE_RESPONSE.fromHexByteString()))
        val reparsedD65 = DeviceResponse.fromDataItem(Cbor.decode(Cbor.encode(d65Rsp.toDataItem())))
        reparsedD65.verify(sessionTranscript = d4SessionTranscript, deviceRequest = d65Req, atTime = ANNEX_D_TIME)
        val encParams = assertNotNull(d65Req.docRequests[1].docRequestInfo?.docResponseEncryption)
        val decrypted = reparsedD65.encryptedDocuments.single().decrypt(
            recipientPrivateKey = AsymmetricKey.AnonymousExplicit(kHpkeR),
            encryptionParameters = encParams,
            sessionTranscript = d4SessionTranscript,
            atTime = ANNEX_D_TIME,
            deviceRequest = d65Req
        )
        val reparsedPlaintext = EncryptedDocumentsPlaintext.fromDataItem(
            Cbor.decode(Cbor.encode(decrypted.toDataItem()))
        )
        assertEquals("org.iso.23220.photoid.1", reparsedPlaintext.documents.single().docType)
        assertEquals(listOf(1), reparsedPlaintext.documents.single().docRequestIds)
    }

    /**
     * Annex D end-to-end wallet presentment: drives Multipaz's [mdocPresentmentObtainConsent] ->
     * [mdocPresentmentGenerateResponse] pipeline directly against the Annex D `DeviceRequest`s for D.4, D.6.1
     * (`alternativeDataElements`), D.6.5 (`docResponseEncryption` + `matchSameDocuments = 0`), D.6.6 (payment
     * transaction data), D.6.8 (`dc+sd-jwt` + `dataElementIdentifierMapping`), D.6.9 (`uniqueDocSetRequired =
     * false`), and D.6.11 (`nonKeyBoundSupported = true`), verifying each response with
     * [VerificationUtil.verifyMdocDeviceResponse] / [EncryptedDocuments.decrypt].
     */
    @Test
    fun testAnnexDWalletPresentmentEndToEnd() = runTest {
        val now = Clock.System.now().truncateToWholeSeconds()
        val sessionTranscript = Cbor.decode(TV.D4_SESSION_TRANSCRIPT.fromHexByteString())

        suspend fun runPresentment(
            harness: DocumentStoreTestHarness,
            request: DeviceRequest,
            eReaderKey: EcPublicKey? = null
        ): DeviceResponse {
            request.verifyReaderAuthentication(sessionTranscript = sessionTranscript, atTime = ANNEX_D_TIME)
            return mdocPresentmentGenerateResponse(
                selection = mdocPresentmentObtainConsent(deviceRequest = request, source = harness.presentmentSource),
                deviceRequest = request,
                eReaderKey = eReaderKey,
                sessionTranscript = sessionTranscript,
                source = harness.presentmentSource,
                creationTime = now
            ).deviceResponse
        }

        // D.4 Golden CCE mDL presentment
        run {
            val harness = DocumentStoreTestHarness().apply { initialize() }
            harness.provisionMdoc(
                displayName = "AnnexD-D4-mDL",
                docType = "org.iso.18013.5.1.mDL",
                data = mapOf(
                    "org.iso.18013.5.1" to listOf(
                        "family_name" to Tstr("Sample"),
                        "given_name" to Tstr("Alex"),
                        "issuing_country" to Tstr("US"),
                        "document_number" to Tstr("D1234567"),
                        "portrait" to Bstr(ByteString(1, 2, 3)),
                        "driving_privileges" to buildCborArray {},
                        "expiry_date" to LocalDate(2030, 1, 1).toDataItemFullDate()
                    )
                )
            )
            val d4Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D4_DEVICE_REQUEST.fromHexByteString()))
            val rsp = runPresentment(harness, d4Req)
            assertEquals("1.1", rsp.version)
            val verified = VerificationUtil.verifyMdocDeviceResponse(
                now = now,
                deviceResponse = rsp.toDataItem(),
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                request = d4Req
            )
            val vp = assertIs<MdocVerifiedPresentation>(verified.single())
            assertEquals("org.iso.18013.5.1.mDL", vp.docType)
            assertEquals(listOf(0), vp.docRequestIds)
        }

        // D.6.1 alternativeDataElements: prefers age_over_18 when present, falls back to birth_date when absent
        val d61Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_1_DEVICE_REQUEST.fromHexByteString()))
        run {
            val primaryHarness = DocumentStoreTestHarness().apply { initialize() }
            primaryHarness.provisionMdoc(
                displayName = "AnnexD-D61-Primary",
                docType = "org.iso.18013.5.1.mDL",
                data = mapOf(
                    "org.iso.18013.5.1" to listOf(
                        "portrait" to Bstr(ByteString(1, 2, 3)),
                        "given_name" to Tstr("Alex"),
                        "family_name" to Tstr("Sample"),
                        "age_over_18" to Simple.TRUE,
                        "birth_date" to LocalDate(1990, 1, 1).toDataItemFullDate()
                    )
                )
            )
            val primaryRsp = runPresentment(primaryHarness, d61Req)
            primaryRsp.verify(sessionTranscript = sessionTranscript, deviceRequest = d61Req, atTime = now)
            val primaryItems = primaryRsp.documents.single().issuerNamespaces.data["org.iso.18013.5.1"]!!
            assertTrue(primaryItems.containsKey("age_over_18"))
            assertFalse(primaryItems.containsKey("birth_date"))
            VerificationUtil.verifyMdocDeviceResponse(
                now = now,
                deviceResponse = primaryRsp.toDataItem(),
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = primaryHarness.documentTypeRepository,
                zkSystemRepository = null,
                request = d61Req
            )

            val fallbackHarness = DocumentStoreTestHarness().apply { initialize() }
            fallbackHarness.provisionMdoc(
                displayName = "AnnexD-D61-Fallback",
                docType = "org.iso.18013.5.1.mDL",
                data = mapOf(
                    "org.iso.18013.5.1" to listOf(
                        "portrait" to Bstr(ByteString(1, 2, 3)),
                        "given_name" to Tstr("Alex"),
                        "family_name" to Tstr("Sample"),
                        "birth_date" to LocalDate(1990, 1, 1).toDataItemFullDate()
                    )
                )
            )
            val fallbackRsp = runPresentment(fallbackHarness, d61Req)
            fallbackRsp.verify(sessionTranscript = sessionTranscript, deviceRequest = d61Req, atTime = now)
            val fallbackItems = fallbackRsp.documents.single().issuerNamespaces.data["org.iso.18013.5.1"]!!
            assertFalse(fallbackItems.containsKey("age_over_18"))
            assertTrue(fallbackItems.containsKey("birth_date"))
            VerificationUtil.verifyMdocDeviceResponse(
                now = now,
                deviceResponse = fallbackRsp.toDataItem(),
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = fallbackHarness.documentTypeRepository,
                zkSystemRepository = null,
                request = d61Req
            )
        }

        // D.6.5 docResponseEncryption + matchSameDocuments = 0
        run {
            val kHpkeR = p256Key(TV.D2_K_HPKE_R_D, TV.D2_K_HPKE_R_X, TV.D2_K_HPKE_R_Y)
            val d65Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_5_DEVICE_REQUEST.fromHexByteString()))
            val encParams = assertNotNull(d65Req.docRequests[1].docRequestInfo?.docResponseEncryption)
            val harness = DocumentStoreTestHarness().apply { initialize() }
            harness.provisionMdoc(
                displayName = "PhotoID-Basic",
                docType = "org.iso.23220.photoid.1",
                data = mapOf(
                    "org.iso.23220.1" to listOf(
                        "portrait" to Bstr(ByteString(1)),
                        "given_name" to Tstr("Basic"),
                        "family_name" to Tstr("User")
                    )
                )
            )
            harness.provisionMdoc(
                displayName = "PhotoID-Full",
                docType = "org.iso.23220.photoid.1",
                data = mapOf(
                    "org.iso.23220.1" to listOf(
                        "portrait" to Bstr(ByteString(2)),
                        "given_name" to Tstr("Alex"),
                        "family_name" to Tstr("Sample"),
                        "birth_date" to LocalDate(1990, 1, 1).toDataItemFullDate(),
                        "document_number" to Tstr("PX1234567")
                    )
                )
            )
            val rsp = runPresentment(harness, d65Req)
            rsp.verify(sessionTranscript = sessionTranscript, deviceRequest = d65Req, atTime = now)
            val clearDoc = rsp.documents.single()
            assertEquals(listOf(0), clearDoc.docRequestIds)
            assertEquals(
                "Alex",
                clearDoc.issuerNamespaces.data["org.iso.23220.1"]!!["given_name"]!!.dataElementValue.asTstr
            )
            val decrypted = rsp.encryptedDocuments.single().decrypt(
                recipientPrivateKey = AsymmetricKey.AnonymousExplicit(kHpkeR),
                encryptionParameters = encParams,
                sessionTranscript = sessionTranscript,
                atTime = now,
                deviceRequest = d65Req
            )
            val encDoc = decrypted.documents.single()
            assertEquals(listOf(1), encDoc.docRequestIds)
            val encNs = encDoc.issuerNamespaces.data["org.iso.23220.1"]!!
            assertEquals("Alex", encNs["given_name"]!!.dataElementValue.asTstr)
            assertEquals("PX1234567", encNs["document_number"]!!.dataElementValue.asTstr)
        }

        // D.6.6 payment transaction data signing
        run {
            val d66Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_6_DEVICE_REQUEST.fromHexByteString()))
            val harness = DocumentStoreTestHarness().apply {
                initialize()
                documentTypeRepository.addTransactionType(AnnexDPaymentTransactionType())
            }
            harness.provisionMdoc(
                displayName = "AnnexD-D66-Payment",
                docType = "com.example.paymentcredential",
                data = mapOf(
                    "com.example.payment" to listOf(
                        "holder_name" to Tstr("Alex Sample"),
                        "account_reference" to Tstr("XU00 0000 0000 1234")
                    )
                ),
                keyAuthorizedNamespaces = listOf("org.iso.transactiondata")
            )
            val rsp = runPresentment(harness, d66Req)
            val verified = VerificationUtil.verifyMdocDeviceResponse(
                now = now,
                deviceResponse = rsp.toDataItem(),
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                request = d66Req
            )
            val vp = assertIs<MdocVerifiedPresentation>(verified.single())
            assertEquals(listOf(0), vp.docRequestIds)
            assertEquals(
                AnnexDPaymentTransactionType.Payload("20.20", "EUR", "Example Merchant"),
                vp.transactionData.single().payload
            )
            assertTrue(vp.transactionResponses?.containsKey("com.example.payment") == true)
        }

        // D.6.8 dc+sd-jwt + dataElementIdentifierMapping
        run {
            val d68Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_8_DEVICE_REQUEST.fromHexByteString()))
            val harness = DocumentStoreTestHarness().apply { initialize() }
            harness.provisionSdJwtVc(
                displayName = "AnnexD-D68-SdJwt",
                vct = "urn:example:utopia:photoid:1",
                data = listOf(
                    "family_name" to JsonPrimitive("Sample"),
                    "given_name" to JsonPrimitive("Alex"),
                    "age_equal_or_over" to buildJsonObject { put("18", true) }
                )
            )
            val rsp = runPresentment(harness, d68Req)
            rsp.verify(sessionTranscript = sessionTranscript, deviceRequest = d68Req, atTime = now)
            val otherDoc = rsp.otherDocuments.single()
            assertEquals("dc+sd-jwt", otherDoc.docFormat)
            assertEquals(listOf(1), otherDoc.docRequestIds)
            val verified = VerificationUtil.verifyMdocDeviceResponse(
                now = now,
                deviceResponse = rsp.toDataItem(),
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                request = d68Req
            )
            val jp = assertIs<JsonVerifiedPresentation>(verified.single())
            assertEquals("urn:example:utopia:photoid:1", jp.vct)
            assertEquals(listOf(1), jp.docRequestIds)
            val claimMap = jp.issuerSignedClaims.associateBy { it.claimPath }
            assertEquals(
                "Sample",
                claimMap[buildJsonArray { add(JsonPrimitive("family_name")) }]!!.value.jsonPrimitive.content
            )
            assertEquals(
                "Alex",
                claimMap[buildJsonArray { add(JsonPrimitive("given_name")) }]!!.value.jsonPrimitive.content
            )
            assertEquals(
                true,
                claimMap[buildJsonArray { add(JsonPrimitive("age_equal_or_over")) }]!!.value.jsonObject["18"]!!
                    .jsonPrimitive.booleanOrNull
            )
        }

        // D.6.9 uniqueDocSetRequired = false returning 2 PhotoID documents
        run {
            val d69Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_9_DEVICE_REQUEST.fromHexByteString()))
            val harness = DocumentStoreTestHarness().apply { initialize() }
            for (givenName in listOf("Alex", "Robin")) {
                harness.provisionMdoc(
                    displayName = "AnnexD-D69-$givenName",
                    docType = "org.iso.23220.photoid.1",
                    data = mapOf(
                        "org.iso.23220.1" to listOf(
                            "portrait" to Bstr(ByteString(1, 2, 3)),
                            "given_name" to Tstr(givenName),
                            "family_name" to Tstr("Sample"),
                            "age_over_18" to Simple.TRUE
                        )
                    )
                )
            }
            val rsp = runPresentment(harness, d69Req)
            rsp.verify(sessionTranscript = sessionTranscript, deviceRequest = d69Req, atTime = now)
            assertEquals(2, rsp.documents.size)
            assertTrue(rsp.documents.all { it.docRequestIds == listOf(0) })
            val verified = VerificationUtil.verifyMdocDeviceResponse(
                now = now,
                deviceResponse = rsp.toDataItem(),
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                request = d69Req
            )
            assertEquals(2, verified.size)
            val givenNames = verified.filterIsInstance<MdocVerifiedPresentation>().map { vp ->
                vp.issuerSignedClaims.single { it.dataElementName == "given_name" }.value.asTstr
            }.toSet()
            assertEquals(setOf("Alex", "Robin"), givenNames)
        }

        // D.6.11 nonKeyBoundSupported = true returning keyless EventTicket mdoc
        run {
            val d611Req = DeviceRequest.fromDataItem(Cbor.decode(TV.D6_11_DEVICE_REQUEST.fromHexByteString()))
            val harness = DocumentStoreTestHarness().apply { initialize() }
            harness.provisionKeylessMdoc(
                displayName = "AnnexD-D611-Ticket",
                docType = "com.example.eventticket",
                data = mapOf(
                    "com.example.eventticket" to listOf(
                        "event_name" to Tstr("Example Concert"),
                        "event_date" to LocalDate(2027, 6, 15).toDataItemFullDate(),
                        "seat" to Tstr("A-12"),
                        "ticket_id" to Tstr("TKT-001")
                    )
                )
            )
            val rsp = runPresentment(harness, d611Req)
            rsp.verify(sessionTranscript = sessionTranscript, deviceRequest = d611Req, atTime = now)
            val doc = rsp.documents.single()
            assertNull(doc.deviceAuth)
            assertEquals(listOf(0), doc.docRequestIds)
            val verified = VerificationUtil.verifyMdocDeviceResponse(
                now = now,
                deviceResponse = rsp.toDataItem(),
                sessionTranscript = sessionTranscript,
                eReaderKey = null,
                documentTypeRepository = harness.documentTypeRepository,
                zkSystemRepository = null,
                request = d611Req
            )
            val vp = assertIs<MdocVerifiedPresentation>(verified.single())
            assertFalse(vp.keyBound)
            assertEquals("com.example.eventticket", vp.docType)
            assertEquals(listOf(0), vp.docRequestIds)
        }
    }

    companion object {
        private val ANNEX_D_TIME = Instant.parse(TV.ANNEX_D_TIMESTAMP)
    }
}
