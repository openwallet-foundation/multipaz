@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.verifier

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.request.DeviceRequestInfo
import org.multipaz.mdoc.request.DocRequestInfo
import org.multipaz.mdoc.request.DocumentSet
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.request.UseCase
import org.multipaz.mdoc.request.ZkRequest
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocuments
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.mdoc.zkp.longfellow.LongfellowZkSystem
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.trustmanagement.TrustMetadata

class VerifierZkpTest {

    private val signedAt: Instant = Instant.fromEpochSeconds(1764547200L)
    private val validFrom: Instant = signedAt
    private val validUntil: Instant = signedAt + 30.days
    private val certValidFrom: Instant = signedAt - 2.days
    private val certValidUntil: Instant = signedAt + 60.days

    private data class ZkpFixture(
        val docTypeRepo: DocumentTypeRepository,
        val trustManager: TrustManager,
        val iacaKey: AsymmetricKey.X509CertifiedExplicit,
        val dsCert: X509Cert,
        val mdlCred: KeyBoundMdocCredential,
        val longfellowSystem: LongfellowZkSystem,
        val zkRepo: ZkSystemRepository,
        val v7OneAttrSpec: ZkSystemSpec,
        val v6OneAttrSpec: ZkSystemSpec,
    )

    private suspend fun createFixture(): ZkpFixture {
        LongfellowZkSystem.initialize()
        val storage = EphemeralStorage()
        val secureArea = SoftwareSecureArea.create(storage)
        val secureAreaRepo = SecureAreaRepository.Builder().add(secureArea).build()
        val documentStore = buildDocumentStore(storage, secureAreaRepo) {}
        val docTypeRepo = DocumentTypeRepository().apply {
            addDocumentType(DrivingLicense.getDocumentType())
        }
        val trustManager = TrustManager(storage = EphemeralStorage())

        val iacaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(iacaPriv),
            subject = X500Name.fromName("C=US,CN=Test ZKP IACA"),
            serial = ASN1Integer(1),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        trustManager.addX509Cert(
            certificate = iacaCert,
            metadata = TrustMetadata(displayName = "Test ZKP IACA"),
        )
        val iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPriv)

        val dsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = iacaKey,
            dsKey = dsPriv.publicKey,
            subject = X500Name.fromName("C=US,CN=Test ZKP DS"),
            serial = ASN1Integer(2),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert)), dsPriv)

        val doc = documentStore.createDocument()
        val issuerNamespaces = buildIssuerNamespaces(randomProvider = Random(42)) {
            addNamespace(DrivingLicense.MDL_NAMESPACE) {
                addDataElement("age_over_18", Simple.TRUE)
                addDataElement("issuing_country", Tstr("US"))
            }
        }
        val mdlCred = KeyBoundMdocCredential.create(
            document = doc,
            asReplacementForIdentifier = null,
            domain = "mdoc_zk_sign",
            secureArea = secureArea,
            docType = DrivingLicense.MDL_DOCTYPE,
            createKeySettings = CreateKeySettings(algorithm = Algorithm.ESP256),
        )
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = DrivingLicense.MDL_DOCTYPE,
            signedAt = signedAt,
            validFrom = validFrom,
            validUntil = validUntil,
            expectedUpdate = validUntil,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = issuerNamespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = mdlCred.getAttestation().publicKey,
        )
        val msoBytes = Cbor.encode(mso.toDataItem())
        assertTrue(msoBytes.size >= 256, "MSO CBOR length ${msoBytes.size} must be >= 256 bytes")
        val taggedEncodedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(msoBytes)))
        // Longfellow's circuit hardcodes COSE_Sign1 protected headers as {1: -7} (no x5t).
        val encodedIssuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = dsKey,
                message = taggedEncodedMso.toByteArray(),
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsKey.certChain.toCoseX5Chain()
                ),
            ).toDataItem()
        )
        val issuerProvidedAuthenticationData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", issuerNamespaces.toDataItem())
                put("issuerAuth", RawCbor(encodedIssuerAuth))
            }
        )
        mdlCred.certify(issuerProvidedAuthenticationData)

        val longfellowSystem = LongfellowZkSystem().apply { addDefaultCircuits() }
        val zkRepo = ZkSystemRepository().add(longfellowSystem)
        val v7OneAttrSpec = assertNotNull(
            longfellowSystem.systemSpecs.firstOrNull {
                it.getParam<Long>("num_attributes") == 1L && it.getParam<Long>("version") == 7L
            }
        )
        val v6OneAttrSpec = assertNotNull(
            longfellowSystem.systemSpecs.firstOrNull {
                it.getParam<Long>("num_attributes") == 1L && it.getParam<Long>("version") == 6L
            }
        )

        return ZkpFixture(
            docTypeRepo = docTypeRepo,
            trustManager = trustManager,
            iacaKey = iacaKey,
            dsCert = dsCert,
            mdlCred = mdlCred,
            longfellowSystem = longfellowSystem,
            zkRepo = zkRepo,
            v7OneAttrSpec = v7OneAttrSpec,
            v6OneAttrSpec = v6OneAttrSpec,
        )
    }

    private fun testSessionTranscript() = buildCborArray {
        add(Simple.NULL)
        add(Simple.NULL)
        add(ByteString(5, 6, 7, 8))
    }

    private fun ageOver18Claim() = MdocRequestedClaim(
        docType = DrivingLicense.MDL_DOCTYPE,
        namespaceName = DrivingLicense.MDL_NAMESPACE,
        dataElementName = "age_over_18",
        intentToRetain = false,
    )

    private fun zkMdlRequest(
        sessionTranscript: DataItem,
        specs: List<ZkSystemSpec>,
        zkRequired: Boolean = true,
        elements: Map<String, Boolean> = mapOf("age_over_18" to false),
        encParams: EncryptionParameters? = null,
        issuerIdentifiers: List<ByteString> = emptyList(),
        docType: String = DrivingLicense.MDL_DOCTYPE,
        docFormat: String? = null,
    ) = buildDeviceRequest(
        sessionTranscript = sessionTranscript,
        deviceRequestInfo = DeviceRequestInfo.fromValues(
            useCases = listOf(
                UseCase(
                    mandatory = true,
                    documentSets = listOf(DocumentSet(listOf(0))),
                    purposeHints = emptyMap(),
                )
            )
        ),
    ) {
        addDocRequest(
            docType = docType,
            nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to elements),
            docRequestInfo = DocRequestInfo(
                zkRequest = ZkRequest(
                    systemSpecs = specs,
                    zkRequired = zkRequired,
                ),
                docResponseEncryption = encParams,
                docFormat = docFormat,
                issuerIdentifiers = issuerIdentifiers,
            ),
        )
    }

    private fun flipProofByte(zkDoc: ZkDocument): ZkDocument {
        val bytes = zkDoc.proof.toByteArray()
        bytes[bytes.size / 2] = (bytes[bytes.size / 2].toInt() xor 0xFF).toByte()
        return zkDoc.copy(proof = ByteString(bytes))
    }

    @Test
    fun clearZkDocumentVerificationPositiveAndNegativeCases() = runTest(timeout = 120.seconds) {
        val fix = createFixture()
        val st = testSessionTranscript()

        val presentedMdoc = MdocDocument.fromPresentment(
            sessionTranscript = st,
            eReaderKey = null,
            credential = fix.mdlCred,
            requestedClaims = listOf(ageOver18Claim()),
            docRequestIds = listOf(0),
        )
        val clearZkDoc = fix.longfellowSystem.generateProof(
            zkSystemSpec = fix.v7OneAttrSpec,
            document = presentedMdoc,
            sessionTranscript = st,
            timestamp = signedAt,
        ).copy(docRequestIds = listOf(0))

        // 1. Positive control: valid clear ZkDocument
        val validReq = zkMdlRequest(st, listOf(fix.v7OneAttrSpec))
        val validResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
            addZkDocument(clearZkDoc)
        }
        val validEval = evaluateDeviceResponseVerification(
            devResp = validResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = validReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("verified", validEval.verificationStatus, validEval.verificationError)
        assertFalse(validEval.zkpUnverified)
        assertEquals("Issuer Trusted", validEval.issuerTrustSummary)

        // 2. Negative: tampered proof bytes -> failed, Unverified
        val tamperedResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
            addZkDocument(flipProofByte(clearZkDoc))
        }
        val tamperedEval = evaluateDeviceResponseVerification(
            devResp = tamperedResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = validReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", tamperedEval.verificationStatus)
        assertEquals("Unverified", tamperedEval.issuerTrustSummary)

        // 3. Negative: timestamp drift > 5 minutes -> failed
        val driftedEval = evaluateDeviceResponseVerification(
            devResp = validResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = validReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt + 6.minutes,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", driftedEval.verificationStatus)

        // 4. Negative: unrequested zkSystemSpecId -> failed
        val onlyV6Req = zkMdlRequest(st, listOf(fix.v6OneAttrSpec))
        val unrequestedSpecEval = evaluateDeviceResponseVerification(
            devResp = validResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = onlyV6Req,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", unrequestedSpecEval.verificationStatus)

        // 5. Negative: clear ZkDocument when docResponseEncryption is required -> failed
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encParams = EncryptionParameters.fromValues(encKey.publicKey)
        val encRequiredReq = zkMdlRequest(st, listOf(fix.v7OneAttrSpec), encParams = encParams)
        val clearForEncEval = evaluateDeviceResponseVerification(
            devResp = validResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = encRequiredReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", clearForEncEval.verificationStatus)

        // 6. Negative: missing requested claim -> failed
        val extraClaimReq = zkMdlRequest(
            st,
            listOf(fix.v7OneAttrSpec),
            elements = mapOf("age_over_18" to false, "given_name" to false),
        )
        val missingClaimEval = evaluateDeviceResponseVerification(
            devResp = validResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = extraClaimReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", missingClaimEval.verificationStatus)

        // 7. Negative: non-empty deviceSigned on ZkDocument -> failed
        val withDeviceSigned = clearZkDoc.copy(
            documentData = clearZkDoc.documentData.copy(
                deviceSigned = mapOf(
                    ISO_23220_5_CHV_1_NAMESPACE to mapOf(ISO_23220_5_CHV_1_DATA_ELEMENT to Simple.TRUE)
                )
            )
        )
        val deviceSignedEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addZkDocument(withDeviceSigned)
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = validReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", deviceSignedEval.verificationStatus)

        // 8. Negative: wrong issuerIdentifiers -> failed
        val wrongIssuerReq = zkMdlRequest(
            st,
            listOf(fix.v7OneAttrSpec),
            issuerIdentifiers = listOf(ByteString(ByteArray(20) { 0x42 })),
        )
        val wrongIssuerEval = evaluateDeviceResponseVerification(
            devResp = validResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = wrongIssuerReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", wrongIssuerEval.verificationStatus)

        // 9. Negative: clear MdocDocument when zkRequired = true -> failed
        val clearMdocForZkReq = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addDocument(presentedMdoc)
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = validReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", clearMdocForZkReq.verificationStatus)
        assertTrue(clearMdocForZkReq.verificationError.contains("zkRequired"), clearMdocForZkReq.verificationError)

        // 10. Negative: duplicate docRequestIds -> failed
        val dupIdsResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
            addZkDocument(clearZkDoc.copy(docRequestIds = listOf(0, 0)))
        }
        val dupIdsEval = evaluateDeviceResponseVerification(
            devResp = dupIdsResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = validReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", dupIdsEval.verificationStatus)

        // 11. Negative: empty/out-of-range docRequestIds, mixed multi-ID spec mismatch, and enc scope violation -> failed
        assertFailsWith<IllegalArgumentException> {
            clearZkDoc.copy(docRequestIds = emptyList())
        }

        val outOfRangeIdsZkDoc = clearZkDoc.copy(docRequestIds = listOf(99))
        assertFailsWith<IllegalStateException> {
            resolveAllowedZkSpec(outOfRangeIdsZkDoc, validReq, scopedDocRequestIds = null)
        }
        val outOfRangeIdsEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addZkDocument(outOfRangeIdsZkDoc)
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = validReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", outOfRangeIdsEval.verificationStatus)

        val multiMismatchReq = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(
                        mandatory = true,
                        documentSets = listOf(DocumentSet(listOf(0, 1))),
                        purposeHints = emptyMap(),
                    )
                )
            ),
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("age_over_18" to false)),
                docRequestInfo = DocRequestInfo(
                    zkRequest = ZkRequest(systemSpecs = listOf(fix.v7OneAttrSpec), zkRequired = true)
                ),
            )
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("age_over_18" to false)),
                docRequestInfo = DocRequestInfo(
                    zkRequest = ZkRequest(systemSpecs = listOf(fix.v6OneAttrSpec), zkRequired = true)
                ),
            )
        }
        val multiMismatchZkDoc = clearZkDoc.copy(docRequestIds = listOf(0, 1))
        assertFailsWith<IllegalStateException> {
            resolveAllowedZkSpec(multiMismatchZkDoc, multiMismatchReq, scopedDocRequestIds = null)
        }
        val multiMismatchEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addZkDocument(multiMismatchZkDoc)
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = multiMismatchReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", multiMismatchEval.verificationStatus)

        val bothV7Req = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(
                        mandatory = true,
                        documentSets = listOf(DocumentSet(listOf(0, 1))),
                        purposeHints = emptyMap(),
                    )
                )
            ),
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("age_over_18" to false)),
                docRequestInfo = DocRequestInfo(
                    zkRequest = ZkRequest(systemSpecs = listOf(fix.v7OneAttrSpec), zkRequired = true)
                ),
            )
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("age_over_18" to false)),
                docRequestInfo = DocRequestInfo(
                    zkRequest = ZkRequest(systemSpecs = listOf(fix.v7OneAttrSpec), zkRequired = true)
                ),
            )
        }
        assertFailsWith<IllegalStateException> {
            resolveAllowedZkSpec(
                clearZkDoc.copy(docRequestIds = listOf(1)),
                bothV7Req,
                scopedDocRequestIds = listOf(0),
            )
        }

        // 12. Negative: docRequestIds targeting a mismatched docType / dc+sd-jwt request -> failed
        val mismatchedDocTypeReq = zkMdlRequest(
            sessionTranscript = st,
            specs = listOf(fix.v7OneAttrSpec),
            docType = "org.iso.18013.5.1.pid",
        )
        assertFailsWith<IllegalStateException> {
            resolveAllowedZkSpec(clearZkDoc, mismatchedDocTypeReq, scopedDocRequestIds = null)
        }
        val mismatchedDocTypeEval = evaluateDeviceResponseVerification(
            devResp = validResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = mismatchedDocTypeReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", mismatchedDocTypeEval.verificationStatus)

        val sdJwtFormatReq = zkMdlRequest(
            sessionTranscript = st,
            specs = listOf(fix.v7OneAttrSpec),
            docFormat = "dc+sd-jwt",
        )
        assertFailsWith<IllegalStateException> {
            resolveAllowedZkSpec(clearZkDoc, sdJwtFormatReq, scopedDocRequestIds = null)
        }
        val sdJwtFormatEval = evaluateDeviceResponseVerification(
            devResp = validResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = sdJwtFormatReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", sdJwtFormatEval.verificationStatus)
    }

    @Test
    fun encryptedZkDocumentsAndDsCertChecks() = runTest(timeout = 120.seconds) {
        val fix = createFixture()
        val st = testSessionTranscript()
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encParams = EncryptionParameters.fromValues(encKey.publicKey)
        val encSt = EncryptedDocuments.buildSessionTranscript(st, encParams)
        val encReq = zkMdlRequest(st, listOf(fix.v7OneAttrSpec), encParams = encParams)

        val encMdoc = MdocDocument.fromPresentment(
            sessionTranscript = encSt,
            eReaderKey = null,
            credential = fix.mdlCred,
            requestedClaims = listOf(ageOver18Claim()),
            docRequestIds = listOf(0),
        )
        val encZkDoc = fix.longfellowSystem.generateProof(
            zkSystemSpec = fix.v7OneAttrSpec,
            document = encMdoc,
            sessionTranscript = encSt,
            timestamp = signedAt,
        ).copy(docRequestIds = listOf(0))

        // 1. Positive control: EncryptedDocuments-wrapped ZkDocument bound to encSessionTranscript
        val validEncResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
            addEncryptedDocuments(encParams, docRequestIds = listOf(0)) {
                addZkDocument(encZkDoc)
            }
        }
        val validEncEval = evaluateDeviceResponseVerification(
            devResp = validEncResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = encReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("verified", validEncEval.verificationStatus, validEncEval.verificationError)
        assertFalse(validEncEval.zkpUnverified)
        assertEquals("Issuer Trusted", validEncEval.issuerTrustSummary)

        // 2. Negative: tampered proof bytes inside EncryptedDocuments -> failed
        val tamperedEncResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
            addEncryptedDocuments(encParams, docRequestIds = listOf(0)) {
                addZkDocument(flipProofByte(encZkDoc))
            }
        }
        val tamperedEncEval = evaluateDeviceResponseVerification(
            devResp = tamperedEncResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = encReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", tamperedEncEval.verificationStatus)
        assertEquals("Unverified", tamperedEncEval.issuerTrustSummary)

        // 3. Negative: ZkDocument inside EncryptedDocuments generated against outer sessionTranscript -> failed
        val outerMdoc = MdocDocument.fromPresentment(
            sessionTranscript = st,
            eReaderKey = null,
            credential = fix.mdlCred,
            requestedClaims = listOf(ageOver18Claim()),
            docRequestIds = listOf(0),
        )
        val wrongTranscriptZkDoc = fix.longfellowSystem.generateProof(
            zkSystemSpec = fix.v7OneAttrSpec,
            document = outerMdoc,
            sessionTranscript = st,
            timestamp = signedAt,
        ).copy(docRequestIds = listOf(0))
        val wrongTranscriptEncResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
            addEncryptedDocuments(encParams, docRequestIds = listOf(0)) {
                addZkDocument(wrongTranscriptZkDoc)
            }
        }
        val wrongTranscriptEval = evaluateDeviceResponseVerification(
            devResp = wrongTranscriptEncResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = encReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", wrongTranscriptEval.verificationStatus)

        // 4. Negative: DS cert missing mDL Extended Key Usage -> failed
        val clearReq = zkMdlRequest(st, listOf(fix.v7OneAttrSpec))
        val noEkuDsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val noEkuDsCert = X509Cert.Builder(
            publicKey = noEkuDsPriv.publicKey,
            signingKey = fix.iacaKey,
            serialNumber = ASN1Integer(99),
            subject = X500Name.fromName("C=US,CN=No EKU DS"),
            issuer = fix.iacaKey.certChain.certificates.first().subject,
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
            .includeSubjectKeyIdentifier()
            .setAuthorityKeyIdentifierToCertificate(fix.iacaKey.certChain.certificates.first())
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            .build()
        val noEkuZkDoc = wrongTranscriptZkDoc.copy(
            documentData = wrongTranscriptZkDoc.documentData.copy(
                msoX5chain = X509CertChain(listOf(noEkuDsCert))
            )
        )
        val noEkuEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addZkDocument(noEkuZkDoc)
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = clearReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", noEkuEval.verificationStatus)
        assertTrue(noEkuEval.verificationError.contains("Extended Key Usage"), noEkuEval.verificationError)

        // 5. Negative: mDL issuing_country mismatch with DS cert countryName -> failed
        val mismatchedCountryZkDoc = wrongTranscriptZkDoc.copy(
            documentData = wrongTranscriptZkDoc.documentData.copy(
                issuerSigned = mapOf(
                    DrivingLicense.MDL_NAMESPACE to mapOf("issuing_country" to Tstr("CA"))
                )
            )
        )
        val mismatchedCountryEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addZkDocument(mismatchedCountryZkDoc)
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = clearReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
            zkSystemRepository = fix.zkRepo,
        )
        assertEquals("failed", mismatchedCountryEval.verificationStatus)
        assertTrue(
            mismatchedCountryEval.verificationError.contains("issuing_country"),
            mismatchedCountryEval.verificationError,
        )
    }
}
