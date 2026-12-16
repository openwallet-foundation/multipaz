@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.frontend.verifier

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.addJsonArray
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.document.DocumentStore
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.ISO_23220_5_CHV_1_DATA_ELEMENT
import org.multipaz.documenttype.ISO_23220_5_CHV_1_NAMESPACE
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.devicesigned.buildDeviceNamespaces
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.DeviceRequestInfo
import org.multipaz.mdoc.request.DocRequestInfo
import org.multipaz.mdoc.request.DocumentSet
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.request.TransactionsInfo
import org.multipaz.mdoc.request.UseCase
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocuments
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.OtherDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.mdoc.vical.Vical
import org.multipaz.mdoc.vical.VicalCertificateInfo
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.sdjwt.SdJwt
import org.multipaz.sdjwt.credential.KeyBoundSdJwtVcCredential
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.trustmanagement.CompositeTrustManager
import org.multipaz.trustmanagement.ConfigurableTrustManager
import org.multipaz.trustmanagement.TrustEntryVical
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.toBase64
import org.multipaz.util.toBase64Url
import org.multipaz.util.toHex
import org.multipaz.util.zlibDeflate
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.utopia.knowntypes.UtopiaMovieTicket

class VerifierSecurityHardeningTest {

    private val signedAt: Instant = Instant.fromEpochSeconds(1764547200L)
    private val validFrom: Instant = signedAt
    private val validUntil: Instant = signedAt + 30.days
    private val certValidFrom: Instant = signedAt - 1.days
    private val certValidUntil: Instant = signedAt + 60.days

    private class TestFixture(
        val storage: EphemeralStorage,
        val secureArea: SoftwareSecureArea,
        val documentStore: DocumentStore,
        val docTypeRepo: DocumentTypeRepository,
        val trustManager: TrustManager,
        val dsKey: AsymmetricKey.X509CertifiedExplicit,
        val mdlCred: KeyBoundMdocCredential,
        val mdlCredAlt: KeyBoundMdocCredential,
        val euPidCred: KeyBoundSdJwtVcCredential,
    )

    private suspend fun createFixture(): TestFixture {
        val storage = EphemeralStorage()
        val secureArea = SoftwareSecureArea.create(storage)
        val secureAreaRepo = SecureAreaRepository.Builder().add(secureArea).build()
        val documentStore = buildDocumentStore(storage, secureAreaRepo) {}
        val docTypeRepo = DocumentTypeRepository().apply {
            addDocumentType(DrivingLicense.getDocumentType())
            addDocumentType(EUPersonalID.getDocumentType())
            addTransactionType(PingTransaction)
        }
        val trustManager = TrustManager(storage = EphemeralStorage())

        val iacaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(iacaPriv),
            subject = X500Name.fromName("C=US,CN=Test IACA"),
            serial = ASN1Integer(1),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        trustManager.addX509Cert(
            certificate = iacaCert,
            metadata = TrustMetadata(displayName = "Test IACA"),
        )
        val iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPriv)

        val dsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = iacaKey,
            dsKey = dsPriv.publicKey,
            subject = X500Name.fromName("C=US,CN=Test DS"),
            serial = ASN1Integer(2),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert)), dsPriv)

        val authNamespaces = listOf(
            ISO_18013_TRANSACTION_DATA_NAMESPACE,
            ISO_23220_5_CHV_1_NAMESPACE,
        )
        val mdlDoc = documentStore.createDocument()
        val mdlCred = DrivingLicense.getDocumentType().createMdocCredentialWithSampleData(
            document = mdlDoc,
            secureArea = secureArea,
            createKeySettings = CreateKeySettings(algorithm = Algorithm.ESP256),
            dsKey = dsKey,
            signedAt = signedAt,
            validFrom = validFrom,
            validUntil = validUntil,
            expectedUpdate = validUntil,
            domain = "mdoc_sign",
            randomProvider = Random(1),
            deviceKeyAuthorizedNamespaces = authNamespaces,
        )
        val mdlDocAlt = documentStore.createDocument()
        val mdlCredAlt = DrivingLicense.getDocumentType().createMdocCredentialWithSampleData(
            document = mdlDocAlt,
            secureArea = secureArea,
            createKeySettings = CreateKeySettings(algorithm = Algorithm.ESP256),
            dsKey = dsKey,
            signedAt = signedAt,
            validFrom = validFrom,
            validUntil = validUntil,
            expectedUpdate = validUntil,
            domain = "mdoc_sign",
            randomProvider = Random(2),
            deviceKeyAuthorizedNamespaces = authNamespaces,
        )
        val pidDoc = documentStore.createDocument()
        val euPidCred = EUPersonalID.getDocumentType().createKeyBoundSdJwtVcCredentialWithSampleData(
            document = pidDoc,
            secureArea = secureArea,
            createKeySettings = CreateKeySettings(algorithm = Algorithm.ESP256),
            dsKey = dsKey,
            signedAt = signedAt,
            validFrom = validFrom,
            validUntil = validUntil,
            domain = "sdjwtvc_sign",
            randomProvider = Random(3),
        )
        return TestFixture(
            storage = storage,
            secureArea = secureArea,
            documentStore = documentStore,
            docTypeRepo = docTypeRepo,
            trustManager = trustManager,
            dsKey = dsKey,
            mdlCred = mdlCred,
            mdlCredAlt = mdlCredAlt,
            euPidCred = euPidCred,
        )
    }

    private fun testSessionTranscript(): DataItem = buildCborArray {
        add(Simple.NULL)
        add(Simple.NULL)
        add(byteArrayOf(1, 2, 3, 4))
    }

    private suspend fun transcriptDigestB64(sessionTranscript: DataItem): String {
        val tagged = Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(sessionTranscript)))
        return Crypto.digest(Algorithm.SHA256, Cbor.encode(tagged)).toBase64Url()
    }

    private fun mdlClaim(element: String): MdocRequestedClaim = MdocRequestedClaim(
        docType = DrivingLicense.MDL_DOCTYPE,
        namespaceName = DrivingLicense.MDL_NAMESPACE,
        dataElementName = element,
        intentToRetain = false,
    )

    private fun deviceRequestInfoForIds(vararg ids: Int): DeviceRequestInfo =
        DeviceRequestInfo.fromValues(
            useCases = listOf(
                UseCase(
                    mandatory = true,
                    documentSets = listOf(DocumentSet(ids.toList())),
                    purposeHints = emptyMap(),
                )
            )
        )

    private fun singleMdlRequest(
        sessionTranscript: DataItem,
        elements: Map<String, Boolean> = mapOf("given_name" to false),
        extraNamespaces: Map<String, Map<String, Boolean>> = emptyMap(),
        docRequestInfo: DocRequestInfo? = null,
    ) = buildDeviceRequest(
        sessionTranscript = sessionTranscript,
        deviceRequestInfo = if (docRequestInfo != null || extraNamespaces.isNotEmpty()) {
            deviceRequestInfoForIds(0)
        } else {
            null
        },
    ) {
        addDocRequest(
            docType = DrivingLicense.MDL_DOCTYPE,
            nameSpaces = buildMap {
                put(DrivingLicense.MDL_NAMESPACE, elements)
                putAll(extraNamespaces)
            },
            docRequestInfo = docRequestInfo,
        )
    }

    @Test
    fun forgedClearDocPlusUndecryptableEncryptedBlockFailsClosed() = runTest {
        val fix = createFixture()
        val st = testSessionTranscript()
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encParams = EncryptionParameters.fromValues(encKey.publicKey)
        val req = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = deviceRequestInfoForIds(0, 1),
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)),
            )
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("family_name" to false)),
                docRequestInfo = DocRequestInfo(docResponseEncryption = encParams),
            )
        }
        val validResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addDocument(fix.mdlCred, listOf(mdlClaim("given_name")), docRequestIds = listOf(0))
            addEncryptedDocuments(encParams, docRequestIds = listOf(1)) {
                addDocument(fix.mdlCred, listOf(mdlClaim("family_name")), docRequestIds = listOf(1))
            }
        }
        val validPartialEval = evaluateDeviceResponseVerification(
            devResp = validResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = req,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("partial", validPartialEval.verificationStatus, validPartialEval.verificationError)

        val origDoc = validResp.documents.single()
        val forgedSig = origDoc.issuerAuth.signature.toByteArray().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        val forgedDoc = MdocDocument(
            docType = origDoc.docType,
            issuerAuth = CoseSign1(
                protectedHeaders = origDoc.issuerAuth.protectedHeaders,
                unprotectedHeaders = origDoc.issuerAuth.unprotectedHeaders,
                signature = ByteString(forgedSig),
                payload = origDoc.issuerAuth.payload,
            ),
            issuerNamespaces = origDoc.issuerNamespaces,
            deviceAuth = origDoc.deviceAuth,
            deviceNamespaces = origDoc.deviceNamespaces,
            errors = origDoc.errors,
            docRequestIds = origDoc.docRequestIds,
        )
        val validCbor = validResp.toDataItem()
        val forgedResp = DeviceResponse.fromDataItem(
            buildCborMap {
                put("version", validResp.version)
                put("status", DeviceResponse.STATUS_OK)
                putCborArray("documents") {
                    add(forgedDoc.toDataItem())
                }
                put("encryptedDocuments", validCbor["encryptedDocuments"])
            }
        )

        val evaluated = evaluateDeviceResponseVerification(
            devResp = forgedResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = req,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", evaluated.verificationStatus)
        assertEquals("Unverified", evaluated.issuerTrustSummary)
    }

    @Test
    fun nonOkStatusWithUndecryptableEncryptedBlockFailsClosed() = runTest {
        val fix = createFixture()
        val st = testSessionTranscript()
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encParams = EncryptionParameters.fromValues(encKey.publicKey)
        val req = singleMdlRequest(
            sessionTranscript = st,
            docRequestInfo = DocRequestInfo(docResponseEncryption = encParams),
        )
        assertFailsWith<IllegalArgumentException> {
            buildDeviceResponse(
                sessionTranscript = st,
                status = DeviceResponse.STATUS_GENERAL_ERROR,
            ) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0)) {
                    addDocument(fix.mdlCred, listOf(mdlClaim("given_name")), docRequestIds = listOf(0))
                }
            }
        }
        val validEncryptedResp = buildDeviceResponse(
            sessionTranscript = st,
            status = DeviceResponse.STATUS_OK,
        ) {
            addEncryptedDocuments(encParams, docRequestIds = listOf(0)) {
                addDocument(fix.mdlCred, listOf(mdlClaim("given_name")), docRequestIds = listOf(0))
            }
        }
        val malformedNonOkItem = buildCborMap {
            for ((k, v) in validEncryptedResp.toDataItem().asMap) {
                put(k, v)
            }
            put("status", DeviceResponse.STATUS_GENERAL_ERROR)
        }
        assertFailsWith<IllegalArgumentException> {
            DeviceResponse.fromDataItem(malformedNonOkItem)
        }
        val errorOnlyResp = buildDeviceResponse(
            sessionTranscript = st,
            status = DeviceResponse.STATUS_GENERAL_ERROR,
        ) {}
        val evaluated = evaluateDeviceResponseVerification(
            devResp = errorOnlyResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = req,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", evaluated.verificationStatus)
    }

    @Test
    fun docErrorsAndAgeOverSubstitutionAreRejected() = runTest {
        val fix = createFixture()
        val st = testSessionTranscript()

        val reqMissingViaError = singleMdlRequest(st, mapOf("given_name" to false, "family_name" to false))
        val respWithDocError = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addDocument(
                credential = fix.mdlCred,
                requestedClaims = listOf(mdlClaim("family_name")),
                errors = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to 0)),
                docRequestIds = listOf(0),
            )
        }
        val evalDocErr = evaluateDeviceResponseVerification(
            devResp = respWithDocError,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = reqMissingViaError,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", evalDocErr.verificationStatus)
        assertTrue(evalDocErr.verificationError.contains("given_name"), evalDocErr.verificationError)

        val reqAge21 = singleMdlRequest(st, mapOf("age_over_21" to false))
        val respOnlyAge18 = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addDocument(fix.mdlCred, listOf(mdlClaim("age_over_18")), docRequestIds = listOf(0))
        }
        val evalAge = evaluateDeviceResponseVerification(
            devResp = respOnlyAge18,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = reqAge21,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", evalAge.verificationStatus)
        assertTrue(evalAge.verificationError.contains("age_over_21"), evalAge.verificationError)
    }

    @Test
    fun mdocTransactionDataAndChv1CheckDeviceNamespaces() = runTest {
        val fix = createFixture()
        val st = testSessionTranscript()
        val txInfo = TransactionsInfo(
            mapOf(
                PingTransaction.identifier to PingTransaction.serializeIso18013Request(
                    PingTransaction.Payload("tx-check", null)
                )
            )
        )
        val reqTx = singleMdlRequest(
            sessionTranscript = st,
            elements = mapOf("given_name" to false),
            extraNamespaces = mapOf(
                ISO_18013_TRANSACTION_DATA_NAMESPACE to mapOf(PingTransaction.identifier to false)
            ),
            docRequestInfo = DocRequestInfo(transactionData = txInfo),
        )
        val tx = reqTx.docRequests[0].getTransactionData(fix.docTypeRepo).single()
        val txElems = tx.generateMdocResponseElements(fix.mdlCred, null, docRequestId = 0)
        val validTxResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addDocument(
                credential = fix.mdlCred,
                requestedClaims = listOf(mdlClaim("given_name")),
                deviceNamespaces = buildDeviceNamespaces {
                    addNamespace(ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                        addDataElement(
                            PingTransaction.identifier,
                            buildCborMap {
                                for ((k, v) in txElems) {
                                    put(k, v)
                                }
                            },
                        )
                    }
                },
                docRequestIds = listOf(0),
            )
        }
        val evalTxValid = evaluateDeviceResponseVerification(
            devResp = validTxResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = reqTx,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("verified", evalTxValid.verificationStatus, evalTxValid.verificationError)

        val missingTxResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addDocument(fix.mdlCred, listOf(mdlClaim("given_name")), docRequestIds = listOf(0))
        }
        val evalTxMissing = evaluateDeviceResponseVerification(
            devResp = missingTxResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = reqTx,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", evalTxMissing.verificationStatus)

        val reqChv = singleMdlRequest(
            sessionTranscript = st,
            elements = mapOf("given_name" to false),
            extraNamespaces = mapOf(
                ISO_23220_5_CHV_1_NAMESPACE to mapOf(ISO_23220_5_CHV_1_DATA_ELEMENT to false)
            ),
        )
        val validChvResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addDocument(
                credential = fix.mdlCred,
                requestedClaims = listOf(mdlClaim("given_name")),
                deviceNamespaces = buildDeviceNamespaces {
                    addNamespace(ISO_23220_5_CHV_1_NAMESPACE) {
                        addDataElement(ISO_23220_5_CHV_1_DATA_ELEMENT, Simple.TRUE)
                    }
                },
                docRequestIds = listOf(0),
            )
        }
        val evalChvValid = evaluateDeviceResponseVerification(
            devResp = validChvResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = reqChv,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("verified", evalChvValid.verificationStatus, evalChvValid.verificationError)

        val evalChvMissing = evaluateDeviceResponseVerification(
            devResp = missingTxResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = reqChv,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", evalChvMissing.verificationStatus)
        assertTrue(
            evalChvMissing.verificationError.contains(ISO_23220_5_CHV_1_DATA_ELEMENT),
            evalChvMissing.verificationError,
        )
    }

    @Test
    fun sdJwtClearAndEncryptedEnforceVctClaimsAndTransactions() = runTest {
        val fix = createFixture()
        val st = testSessionTranscript()
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encParams = EncryptionParameters.fromValues(encKey.publicKey)
        val txInfo = TransactionsInfo(
            mapOf(
                PingTransaction.identifier to PingTransaction.serializeIso18013Request(
                    PingTransaction.Payload("pid-tx", null)
                )
            )
        )
        val mapping = mapOf(
            "sdjwtvc_given_name" to buildJsonArray { add(JsonPrimitive("given_name")) },
            "sdjwtvc_family_name" to buildJsonArray { add(JsonPrimitive("family_name")) },
        )
        fun sdJwtReq(docType: String = EUPersonalID.EUPID_VCT, enc: EncryptionParameters? = null) =
            buildDeviceRequest(
                sessionTranscript = st,
                deviceRequestInfo = deviceRequestInfoForIds(0),
            ) {
                addDocRequest(
                    docType = docType,
                    nameSpaces = mapOf(
                        "_" to mapOf("sdjwtvc_given_name" to false, "sdjwtvc_family_name" to false),
                        ISO_18013_TRANSACTION_DATA_NAMESPACE to mapOf(PingTransaction.identifier to false),
                    ),
                    docRequestInfo = DocRequestInfo(
                        docFormat = "dc+sd-jwt",
                        dataElementIdentifierMapping = mapping,
                        transactionData = txInfo,
                        docResponseEncryption = enc,
                    ),
                )
            }

        val sdJwt = SdJwt.fromCompactSerialization(fix.euPidCred.issuerProvidedData.decodeToString())
        val kbKey = AsymmetricKey.AnonymousSecureAreaBased(
            alias = fix.euPidCred.alias,
            secureArea = fix.secureArea,
            keyInfo = fix.secureArea.getKeyInfo(fix.euPidCred.alias),
        )
        suspend fun presentCompressed(
            paths: List<JsonArray>,
            transcript: DataItem,
            txReq: DeviceRequest,
        ): ByteString {
            val hash = transcriptDigestB64(transcript)
            val tx = txReq.docRequests[0].getTransactionData(fix.docTypeRepo).single()
            val txClaims = tx.generateSdJwtResponseClaims(fix.euPidCred, null, docRequestId = 0)
            val presented = sdJwt.filter(paths).present(
                signingKey = kbKey,
                nonce = hash,
                audience = hash,
                creationTime = signedAt,
            ) {
                putJsonObject(PingTransaction.kbJwtResponseClaimName) {
                    for ((k, v) in txClaims) {
                        put(k, v)
                    }
                }
            }
            return ByteString(presented.compactSerialization.encodeToByteArray().zlibDeflate())
        }

        val fullPaths = listOf(
            buildJsonArray { add(JsonPrimitive("given_name")) },
            buildJsonArray { add(JsonPrimitive("family_name")) },
        )
        val partialPaths = listOf(buildJsonArray { add(JsonPrimitive("given_name")) })

        // 1. Clear valid vs clear missing claim
        val clearReq = sdJwtReq()
        val clearValidBytes = presentCompressed(fullPaths, st, clearReq)
        val clearValidEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addOtherDocument(OtherDocument("dc+sd-jwt", clearValidBytes, docRequestIds = listOf(0)))
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = clearReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("verified", clearValidEval.verificationStatus, clearValidEval.verificationError)

        val clearMissingBytes = presentCompressed(partialPaths, st, clearReq)
        val clearMissingEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addOtherDocument(OtherDocument("dc+sd-jwt", clearMissingBytes, docRequestIds = listOf(0)))
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = clearReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", clearMissingEval.verificationStatus)

        // 2. Encrypted valid vs encrypted missing claim vs encrypted mismatched VCT with docRequestIds == null
        val encReq = sdJwtReq(enc = encParams)
        val encSt = EncryptedDocuments.buildSessionTranscript(st, encParams)
        val encValidBytes = presentCompressed(fullPaths, encSt, encReq)
        val encValidEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0)) {
                    addOtherDocument(OtherDocument("dc+sd-jwt", encValidBytes, docRequestIds = listOf(0)))
                }
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = encReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("verified", encValidEval.verificationStatus, encValidEval.verificationError)

        val encMissingBytes = presentCompressed(partialPaths, encSt, encReq)
        val encMissingEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0)) {
                    addOtherDocument(OtherDocument("dc+sd-jwt", encMissingBytes, docRequestIds = listOf(0)))
                }
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = encReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", encMissingEval.verificationStatus)

        val wrongVctReq = sdJwtReq(docType = "urn:example:wrong-vct", enc = encParams)
        val encWrongVctEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0)) {
                    addOtherDocument(OtherDocument("dc+sd-jwt", encValidBytes, docRequestIds = null))
                }
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = wrongVctReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", encWrongVctEval.verificationStatus)
    }

    @Test
    fun uniqueDocSetRequiredAndAllOptionalUseCasesEnforced() = runTest {
        val fix = createFixture()
        val st = testSessionTranscript()

        suspend fun evalTwoDocsForSetting(uniqueSetting: Boolean?): EvaluatedResponseVerification {
            val req = singleMdlRequest(
                sessionTranscript = st,
                docRequestInfo = DocRequestInfo(uniqueDocSetRequired = uniqueSetting),
            )
            val resp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
                addDocument(fix.mdlCred, listOf(mdlClaim("given_name")), docRequestIds = listOf(0))
                addDocument(fix.mdlCredAlt, listOf(mdlClaim("given_name")), docRequestIds = listOf(0))
            }
            return evaluateDeviceResponseVerification(
                devResp = resp,
                sessionTranscript = st,
                eReaderKey = null,
                deviceRequest = req,
                documentTypeRepository = fix.docTypeRepo,
                docEncryptionPrivateKeys = emptyMap(),
                trustManager = fix.trustManager,
                trustEntriesCount = 1,
                atTime = signedAt,
            )
        }

        val evalNullUnique = evalTwoDocsForSetting(null)
        assertEquals("failed", evalNullUnique.verificationStatus)
        assertTrue(evalNullUnique.verificationError.contains("uniqueDocSetRequired"), evalNullUnique.verificationError)

        val evalTrueUnique = evalTwoDocsForSetting(true)
        assertEquals("failed", evalTrueUnique.verificationStatus)
        assertTrue(evalTrueUnique.verificationError.contains("uniqueDocSetRequired"), evalTrueUnique.verificationError)

        val evalFalseUnique = evalTwoDocsForSetting(false)
        assertEquals("verified", evalFalseUnique.verificationStatus, evalFalseUnique.verificationError)

        // All-optional UseCases: must still fail if 0 UseCases are satisfied.
        val reqOptional = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(mandatory = false, documentSets = listOf(DocumentSet(listOf(0, 1))), emptyMap()),
                    UseCase(mandatory = false, documentSets = listOf(DocumentSet(listOf(1))), emptyMap()),
                )
            ),
        ) {
            addDocRequest(
                DrivingLicense.MDL_DOCTYPE,
                mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)),
            )
            addDocRequest(
                DrivingLicense.MDL_DOCTYPE,
                mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("family_name" to false)),
            )
        }
        val respOnlyFirst = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addDocument(fix.mdlCred, listOf(mdlClaim("given_name")), docRequestIds = listOf(0))
        }
        val evalOptional = evaluateDeviceResponseVerification(
            devResp = respOnlyFirst,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = reqOptional,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", evalOptional.verificationStatus)
        assertTrue(evalOptional.verificationError.contains("UseCase"), evalOptional.verificationError)
    }

    @Test
    fun validateCertifyKeysResponseFailsClosedOnMismatches() = runTest {
        val rootPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCert = MdocUtil.generateReaderRootCertificate(
            readerRootKey = AsymmetricKey.AnonymousExplicit(rootPriv),
            subject = X500Name.fromName("CN=Expected Root"),
            serial = ASN1Integer(10),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        val otherRootPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val otherRootCert = MdocUtil.generateReaderRootCertificate(
            readerRootKey = AsymmetricKey.AnonymousExplicit(otherRootPriv),
            subject = X500Name.fromName("CN=Wrong Root"),
            serial = ASN1Integer(11),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )

        val leafPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val otherLeafPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafCert = MdocUtil.generateReaderCertificate(
            readerRootKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(rootCert)), rootPriv),
            readerKey = leafPriv.publicKey,
            subject = X500Name.fromName("CN=Leaf Reader"),
            dnsName = null,
            serial = ASN1Integer(12),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        val otherRootLeafCert = MdocUtil.generateReaderCertificate(
            readerRootKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(otherRootCert)), otherRootPriv),
            readerKey = leafPriv.publicKey,
            subject = X500Name.fromName("CN=Other Root Leaf"),
            dnsName = null,
            serial = ASN1Integer(13),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )

        fun buildPayload(profile: String, certs: List<X509Cert>): String =
            buildJsonObject {
                put("profile", profile)
                putJsonArray("certChains") {
                    addJsonArray {
                        certs.forEach { add(JsonPrimitive(it.encoded.toByteArray().toBase64Url())) }
                    }
                }
            }.toString()

        val validChains = VerifierRuntime.validateCertifyKeysResponse(
            responseText = buildPayload("p384", listOf(leafCert, rootCert)),
            profileId = "p384",
            expectedPublicKeys = listOf(leafPriv.publicKey),
            expectedRootCert = rootCert,
            now = signedAt,
        )
        assertEquals(1, validChains.size)

        assertFailsWith<IllegalArgumentException> {
            VerifierRuntime.validateCertifyKeysResponse(
                responseText = buildPayload("wrong-profile", listOf(leafCert, rootCert)),
                profileId = "p384",
                expectedPublicKeys = listOf(leafPriv.publicKey),
                expectedRootCert = rootCert,
                now = signedAt,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerifierRuntime.validateCertifyKeysResponse(
                responseText = buildPayload("p384", listOf(otherRootLeafCert, otherRootCert)),
                profileId = "p384",
                expectedPublicKeys = listOf(leafPriv.publicKey),
                expectedRootCert = rootCert,
                now = signedAt,
            )
        }
        assertFailsWith<IllegalArgumentException> {
            VerifierRuntime.validateCertifyKeysResponse(
                responseText = buildPayload("p384", listOf(leafCert, rootCert)),
                profileId = "p384",
                expectedPublicKeys = listOf(otherLeafPriv.publicKey),
                expectedRootCert = rootCert,
                now = signedAt,
            )
        }
    }

    @Test
    fun verifierModelsPrivateKeyJsonDepthAndSizeHardening() = runTest {
        assertTrue(containsPrivateKeyMaterial("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"))
        assertTrue(containsPrivateKeyMaterial("""{"kty":"AKP","pub":"aa","priv":"bb"}"""))

        val rsaPrivCoseHex = Cbor.encode(
            buildCborMap {
                put(Cose.COSE_KEY_KTY, Cose.COSE_KEY_TYPE_RSA)
                put(Cose.COSE_KEY_PARAM_D_RSA, byteArrayOf(1, 2, 3))
            }
        ).toHex()
        assertTrue(containsPrivateKeyMaterial(rsaPrivCoseHex))

        val akpPrivCoseHex = Cbor.encode(
            buildCborMap {
                put(Cose.COSE_KEY_KTY, Cose.COSE_KEY_TYPE_AKP)
                put(Cose.COSE_KEY_PARAM_PRIV_KEY, byteArrayOf(1, 2, 3))
            }
        ).toHex()
        assertTrue(containsPrivateKeyMaterial(akpPrivCoseHex))

        val symPrivCoseHex = Cbor.encode(
            buildCborMap {
                put(Cose.COSE_KEY_KTY, 4L)
                put(-1L, byteArrayOf(1, 2, 3))
            }
        ).toHex()
        assertTrue(containsPrivateKeyMaterial(symPrivCoseHex))

        val ecPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        assertTrue(containsPrivateKeyMaterial(Cbor.encode(ecPriv.toCoseKey().toDataItem()).toHex()))

        // Valid EC2 P-256 public COSE key uses labels -2 (x) and -3 (y) and must NOT be flagged.
        val ecPubCoseHex = Cbor.encode(ecPriv.publicKey.toCoseKey().toDataItem()).toHex()
        assertFalse(containsPrivateKeyMaterial(ecPubCoseHex))
        assertFalse(containsPrivateKeyMaterial("""{"kty":"EC","crv":"P-256","x":"aa","y":"bb"}"""))

        // Reject customCertChainPem containing private keys on import, and strip on export.
        val cfgWithPrivPem = DeviceRequestConfig(
            docRequests = listOf(
                DocRequestConfig(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    encryption = DocEncryptionConfig(
                        enabled = true,
                        mode = "custom",
                        customCertChainPem = "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
                    ),
                )
            )
        )
        val exported = deviceRequestConfigToJsonObject(cfgWithPrivPem)
        val exportedPem = exported["docRequests"]!!.jsonArray[0].jsonObject["encryption"]!!
            .jsonObject["customCertChainPem"]!!.jsonPrimitive.content
        assertEquals("", exportedPem)

        val maliciousTemplate = buildJsonObject {
            put("title", "Bad Template")
            putJsonArray("docRequests") {
                addJsonObject {
                    put("docType", DrivingLicense.MDL_DOCTYPE)
                    putJsonObject("encryption") {
                        put("enabled", true)
                        put("mode", "custom")
                        put("customCertChainPem", "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----")
                    }
                }
            }
        }.toString()
        assertFailsWith<IllegalArgumentException> {
            deviceRequestConfigFromJsonString(maliciousTemplate)
        }

        // JSON nesting depth > 32 rejected, but 50 brackets inside a JSON string accepted.
        val deepTemplate = "{\"a\":".repeat(35) + "1" + "}".repeat(35)
        assertFailsWith<IllegalArgumentException> {
            deviceRequestConfigFromJsonString(deepTemplate)
        }
        assertFailsWith<IllegalArgumentException> {
            parseEncodedDeviceRequestInput(deepTemplate)
        }
        val stringBracketsTemplate = buildJsonObject {
            put("title", "[".repeat(50) + "ok")
            putJsonArray("docRequests") {}
        }.toString()
        assertEquals("[".repeat(50) + "ok", deviceRequestConfigFromJsonString(stringBracketsTemplate).title)

        val oversizedInput = "0".repeat(512 * 1024 + 1)
        assertFailsWith<IllegalArgumentException> {
            parseEncodedDeviceRequestInput(oversizedInput)
        }
    }

    @Test
    fun deviceRequestV11AndUseCasesDefaultsAndWarnings() = runTest {
        val defaultCfg = DeviceRequestConfig()
        assertEquals("1.1", defaultCfg.versionMode)
        assertTrue(defaultCfg.deviceRequestInfoEnabled)

        val mdlDt = DrivingLicense.getDocumentType()
        val canned = mdlDt.cannedRequests.first { it.mdocRequest != null }
        val singleCfg = configFromSingleCannedRequest(
            title = "mDL Canned",
            canned = canned,
            format = "mdoc",
            defaultKeyRef = null,
        )
        assertEquals("1.1", singleCfg.versionMode)
        assertTrue(singleCfg.deviceRequestInfoEnabled)
        assertTrue(singleCfg.useCases.isNotEmpty())
        assertFalse(hasMissingV11UseCases(singleCfg))

        val legacyAutoJson = buildJsonObject {
            put("title", "Legacy Auto")
            put("versionMode", "auto")
            putJsonArray("docRequests") {}
        }.toString()
        val legacyAutoCfg = deviceRequestConfigFromJsonString(legacyAutoJson)
        assertEquals("1.1", legacyAutoCfg.versionMode)
        assertTrue(legacyAutoCfg.deviceRequestInfoEnabled)

        val omittedVersionJson = buildJsonObject {
            put("title", "Omitted Version")
            putJsonArray("docRequests") {}
        }.toString()
        val omittedVersionCfg = deviceRequestConfigFromJsonString(omittedVersionJson)
        assertEquals("1.1", omittedVersionCfg.versionMode)
        assertTrue(omittedVersionCfg.deviceRequestInfoEnabled)

        val v10Json = buildJsonObject {
            put("title", "Force 1.0")
            put("versionMode", "1.0")
            putJsonArray("docRequests") {}
        }.toString()
        val v10Cfg = deviceRequestConfigFromJsonString(v10Json)
        assertEquals("1.0", v10Cfg.versionMode)
        assertFalse(v10Cfg.deviceRequestInfoEnabled)
        assertFalse(hasMissingV11UseCases(v10Cfg))

        val validV11 = DeviceRequestConfig(
            versionMode = "1.1",
            deviceRequestInfoEnabled = true,
            docRequests = listOf(DocRequestConfig(docType = DrivingLicense.MDL_DOCTYPE)),
            useCases = listOf(UseCaseConfig(documentSets = listOf(DocumentSetConfig(listOf(0))))),
        )
        assertFalse(hasMissingV11UseCases(validV11))
        assertTrue(hasMissingV11UseCases(validV11.copy(deviceRequestInfoEnabled = false)))
        assertTrue(hasMissingV11UseCases(validV11.copy(useCases = emptyList())))
        assertTrue(
            hasMissingV11UseCases(
                validV11.copy(
                    useCases = listOf(UseCaseConfig(documentSets = listOf(DocumentSetConfig(emptyList()))))
                )
            )
        )
        assertFalse(hasMissingV11UseCases(validV11.copy(versionMode = "1.0", deviceRequestInfoEnabled = false)))
    }

    @Test
    fun parseServerTrustedIssuersResponseAndFiltersUnsafeUrls() = runTest {
        val iaca1 = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(Crypto.createEcPrivateKey(EcCurve.P256)),
            subject = X500Name.fromName("C=US,CN=Built-in X509 IACA"),
            serial = ASN1Integer(101),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        val iaca2 = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(Crypto.createEcPrivateKey(EcCurve.P256)),
            subject = X500Name.fromName("C=US,CN=Built-in VICAL IACA"),
            serial = ASN1Integer(102),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        val vicalPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val vicalCert = X509Cert.Builder(
            publicKey = vicalPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(vicalPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer(103),
            subject = X500Name.fromName("C=US,CN=Built-in VICAL Signer"),
            issuer = X500Name.fromName("C=US,CN=Built-in VICAL Signer"),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        ).includeSubjectKeyIdentifier().build()
        val vicalBytes = SignedVical(
            vical = Vical(
                version = "1.0",
                vicalProvider = "Multipaz Test Provider",
                date = signedAt,
                nextUpdate = validUntil,
                notAfter = null,
                vicalIssueID = 1L,
                certificateInfos = listOf(
                    VicalCertificateInfo(
                        certificate = iaca2,
                        docTypes = listOf(DrivingLicense.MDL_DOCTYPE),
                    )
                ),
                vicalUrl = null,
                extensions = emptyMap(),
            ),
            vicalProviderCertificateChain = X509CertChain(listOf(vicalCert)),
        ).generate(AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(vicalCert)), vicalPriv))

        val privOther = Crypto.createEcPrivateKey(EcCurve.P256)
        val nonCaWithSki = X509Cert.Builder(
            publicKey = privOther.publicKey,
            signingKey = AsymmetricKey.anonymous(privOther, Algorithm.ESP256),
            serialNumber = ASN1Integer(104),
            subject = X500Name.fromName("C=US,CN=Leaf With SKI"),
            issuer = X500Name.fromName("C=US,CN=Leaf With SKI"),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        ).includeSubjectKeyIdentifier().build()
        val caWithoutKeyCertSign = X509Cert.Builder(
            publicKey = privOther.publicKey,
            signingKey = AsymmetricKey.anonymous(privOther, Algorithm.ESP256),
            serialNumber = ASN1Integer(105),
            subject = X500Name.fromName("C=US,CN=CA Without KeyCertSign"),
            issuer = X500Name.fromName("C=US,CN=CA Without KeyCertSign"),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
            .setBasicConstraints(ca = true, pathLenConstraint = null)
            .includeSubjectKeyIdentifier()
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            .build()

        val payload = buildJsonObject {
            putJsonArray("trusted_issuers") {
                addJsonObject {
                    put("display_name", "Built-in X509")
                    put("display_icon_url", "https://example.org/icon.png")
                    put("privacy_policy_url", "https://example.org/privacy")
                    put("test_only", false)
                    put("certificate", iaca1.toPem())
                    put("vical", JsonNull)
                }
                addJsonObject {
                    put("display_name", "Built-in VICAL")
                    put("display_icon_url", "javascript:alert(1)")
                    put("privacy_policy_url", "http://insecure.example/policy")
                    put("test_only", true)
                    put("certificate", JsonNull)
                    put("vical", vicalBytes.toBase64())
                }
                addJsonObject {
                    put("display_name", "Broken Entry")
                    put("certificate", "not-a-valid-pem")
                }
                addJsonObject {
                    put("display_name", "Broken VICAL")
                    put("vical", "AAAA")
                }
                addJsonObject {
                    put("display_name", "Bad test_only string")
                    put("test_only", "yes")
                    put("certificate", iaca1.toPem())
                }
                addJsonObject {
                    put("display_name", "Bad test_only stringified bool")
                    put("test_only", "true")
                    put("certificate", iaca1.toPem())
                }
                addJsonObject {
                    put("display_name", "Bad test_only int")
                    put("test_only", 1)
                    put("certificate", iaca1.toPem())
                }
                addJsonObject {
                    put("display_name", "Non-CA Cert")
                    put("certificate", nonCaWithSki.toPem())
                }
                addJsonObject {
                    put("display_name", "Missing KEY_CERT_SIGN")
                    put("certificate", caWithoutKeyCertSign.toPem())
                }
                addJsonObject {
                    put("display_name", "Tampered CA Sig")
                    val tamperedDer = iaca1.encoded.toByteArray().also {
                        it[it.size - 1] = (it[it.size - 1].toInt() xor 0xFF).toByte()
                    }
                    put("certificate", X509Cert(ByteString(tamperedDer)).toPem())
                }
                addJsonObject {
                    put("display_name", "Non-DER PEM")
                    put("certificate", "-----BEGIN CERTIFICATE-----\nAQIDBAUG\n-----END CERTIFICATE-----")
                }
                addJsonObject {
                    put("display_name", "Multi PEM")
                    put("certificate", "${iaca1.toPem().trim()}\n${iaca1.toPem().trim()}")
                }
                addJsonObject {
                    put("display_name", "Trailing PEM")
                    put("certificate", "${iaca1.toPem().trim()}\nTRAILING_GARBAGE")
                }
                addJsonObject {
                    put("display_name", "Blank VICAL With Cert")
                    put("certificate", iaca1.toPem())
                    put("vical", "")
                }
            }
        }.toString()

        val parsed = VerifierRuntime.parseServerTrustedIssuersResponse(payload)
        assertEquals(2, parsed.size)

        val backslashUrlPayload = buildJsonObject {
            putJsonArray("trusted_issuers") {
                addJsonObject {
                    put("display_name", "Backslash Path")
                    put("display_icon_url", "https://example.org/a\\b")
                    put("privacy_policy_url", "https://example.org/privacy\\path")
                    put("certificate", iaca1.toPem())
                }
            }
        }.toString()
        val parsedBackslash = VerifierRuntime.parseServerTrustedIssuersResponse(backslashUrlPayload)
        assertEquals(1, parsedBackslash.size)
        assertNull(parsedBackslash.single().metadata.displayIconUrl)
        assertNull(parsedBackslash.single().metadata.privacyPolicyUrl)

        val deepJson = "{\"a\":".repeat(35) + "1" + "}".repeat(35)
        assertFailsWith<IllegalArgumentException> {
            VerifierRuntime.parseServerTrustedIssuersResponse(deepJson)
        }
        val oversizedArray = buildJsonObject {
            putJsonArray("trusted_issuers") {
                repeat(VerifierRuntime.MAX_TRUSTED_ISSUERS_ENTRIES + 1) { idx ->
                    addJsonObject {
                        put("display_name", "Entry $idx")
                        put("certificate", iaca1.toPem())
                    }
                }
            }
        }.toString()
        assertFailsWith<IllegalArgumentException> {
            VerifierRuntime.parseServerTrustedIssuersResponse(oversizedArray)
        }

        val first = parsed[0] as TrustEntryX509Cert
        assertEquals("Built-in X509", first.metadata.displayName)
        assertEquals("https://example.org/icon.png", first.metadata.displayIconUrl)
        assertEquals("https://example.org/privacy", first.metadata.privacyPolicyUrl)
        assertFalse(first.metadata.testOnly)
        assertEquals(iaca1, first.certificate)

        val second = parsed[1] as TrustEntryVical
        assertEquals("Built-in VICAL", second.metadata.displayName)
        assertNull(second.metadata.displayIconUrl)
        assertNull(second.metadata.privacyPolicyUrl)
        assertTrue(second.metadata.testOnly)
        assertEquals(ByteString(vicalBytes), second.encodedSignedVical)
    }

    @Test
    fun builtInAndCompositeTrustManagerEvaluationAndToggle() = runTest {
        val fix = createFixture()
        val iacaPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(iacaPriv),
            subject = X500Name.fromName("C=US,CN=Composite IACA"),
            serial = ASN1Integer(201),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        val iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPriv)
        val dsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = iacaKey,
            dsKey = dsPriv.publicKey,
            subject = X500Name.fromName("C=US,CN=Composite DS"),
            serial = ASN1Integer(202),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert)), dsPriv)

        val doc = fix.documentStore.createDocument()
        val cred = DrivingLicense.getDocumentType().createMdocCredentialWithSampleData(
            document = doc,
            secureArea = fix.secureArea,
            createKeySettings = CreateKeySettings(algorithm = Algorithm.ESP256),
            dsKey = dsKey,
            signedAt = signedAt,
            validFrom = validFrom,
            validUntil = validUntil,
            expectedUpdate = validUntil,
            domain = "mdoc_sign_composite",
            randomProvider = Random(77),
        )

        val vicalPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val vicalCert = X509Cert.Builder(
            publicKey = vicalPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(vicalPriv, Algorithm.ESP256),
            serialNumber = ASN1Integer(203),
            subject = X500Name.fromName("C=US,CN=Composite VICAL Signer"),
            issuer = X500Name.fromName("C=US,CN=Composite VICAL Signer"),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        ).includeSubjectKeyIdentifier().build()
        val vicalBytes = SignedVical(
            vical = Vical(
                version = "1.0",
                vicalProvider = "Composite Provider",
                date = signedAt,
                nextUpdate = validUntil,
                notAfter = null,
                vicalIssueID = 2L,
                certificateInfos = listOf(
                    VicalCertificateInfo(
                        certificate = iacaCert,
                        docTypes = listOf(DrivingLicense.MDL_DOCTYPE),
                    )
                ),
                vicalUrl = null,
                extensions = emptyMap(),
            ),
            vicalProviderCertificateChain = X509CertChain(listOf(vicalCert)),
        ).generate(AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(vicalCert)), vicalPriv))

        val st = testSessionTranscript()
        val req = singleMdlRequest(st)
        val devResp = buildDeviceResponse(sessionTranscript = st, status = DeviceResponse.STATUS_OK) {
            addDocument(cred, listOf(mdlClaim("given_name")), docRequestIds = listOf(0))
        }

        val builtInManager = ConfigurableTrustManager(identifier = "builtIn", entries = emptyList())
        val userManager = TrustManager(storage = EphemeralStorage())
        val compositeManager = CompositeTrustManager(listOf(builtInManager, userManager))

        suspend fun evalWith(count: Int) = evaluateDeviceResponseVerification(
            devResp = devResp,
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = req,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = compositeManager,
            trustEntriesCount = count,
            atTime = signedAt,
        )

        // Built-in X.509 entry with testOnly = true -> "Test Issuer".
        builtInManager.setEntries(
            listOf(
                TrustEntryX509Cert(
                    identifier = "builtin-test-x509",
                    metadata = TrustMetadata(displayName = "Built-in Test", testOnly = true),
                    certificate = iacaCert,
                )
            )
        )
        val testX509Eval = evalWith(1)
        assertEquals("verified", testX509Eval.verificationStatus, testX509Eval.verificationError)
        assertEquals("Test Issuer", testX509Eval.issuerTrustSummary)

        // Built-in VICAL entry with testOnly = true -> "Test Issuer", then testOnly = false -> "Issuer Trusted".
        builtInManager.setEntries(
            listOf(
                TrustEntryVical(
                    identifier = "builtin-test-vical",
                    metadata = TrustMetadata(displayName = "Built-in Test VICAL", testOnly = true),
                    encodedSignedVical = ByteString(vicalBytes),
                )
            )
        )
        val testVicalEval = evalWith(1)
        assertEquals("verified", testVicalEval.verificationStatus, testVicalEval.verificationError)
        assertEquals("Test Issuer", testVicalEval.issuerTrustSummary)

        builtInManager.setEntries(
            listOf(
                TrustEntryVical(
                    identifier = "builtin-prod-vical",
                    metadata = TrustMetadata(displayName = "Built-in Prod VICAL", testOnly = false),
                    encodedSignedVical = ByteString(vicalBytes),
                )
            )
        )
        val prodVicalEval = evalWith(1)
        assertEquals("verified", prodVicalEval.verificationStatus, prodVicalEval.verificationError)
        assertEquals("Issuer Trusted", prodVicalEval.issuerTrustSummary)

        // Toggling built-in entries off leaves 0 active entries -> "No Trusted Issuers".
        builtInManager.setEntries(emptyList())
        val disabledEval = evalWith(0)
        assertEquals("verified", disabledEval.verificationStatus, disabledEval.verificationError)
        assertEquals("No Trusted Issuers", disabledEval.issuerTrustSummary)

        // User-local entry in userTrustManager still resolves through CompositeTrustManager when built-ins are off.
        userManager.addX509Cert(
            certificate = iacaCert,
            metadata = TrustMetadata(displayName = "Local Prod", testOnly = false),
        )
        val userOnlyEval = evalWith(1)
        assertEquals("verified", userOnlyEval.verificationStatus, userOnlyEval.verificationError)
        assertEquals("Issuer Trusted", userOnlyEval.issuerTrustSummary)
    }

    @Test
    fun builtInTrustToggleCoordinatorConvergesUnderConcurrentToggles() = runTest {
        val iacaCert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(Crypto.createEcPrivateKey(EcCurve.P256)),
            subject = X500Name.fromName("C=US,CN=Race IACA"),
            serial = ASN1Integer(301),
            validFrom = certValidFrom,
            validUntil = certValidUntil,
        )
        val entry = TrustEntryX509Cert(
            identifier = "race-entry",
            metadata = TrustMetadata(displayName = "Race IACA", testOnly = true),
            certificate = iacaCert,
        )
        val builtInManager = ConfigurableTrustManager(identifier = "builtInRace", entries = emptyList())
        val coordinator = BuiltInTrustStateCoordinator()
        coordinator.setDesiredEntries(listOf(entry))
        coordinator.setDesiredEnabled(true)
        coordinator.sync { target -> builtInManager.setEntries(target) }
        assertEquals(1, builtInManager.getEntries().size)

        // Rapid off -> on -> off while the first async apply is suspended must settle on off (empty).
        val firstStarted = CompletableDeferred<Unit>()
        val firstGate = CompletableDeferred<Unit>()
        coordinator.setDesiredEnabled(false)
        val job1 = launch {
            coordinator.sync { target ->
                firstStarted.complete(Unit)
                firstGate.await()
                builtInManager.setEntries(target)
            }
        }
        firstStarted.await()
        coordinator.setDesiredEnabled(true)
        val job2 = launch { coordinator.sync { target -> builtInManager.setEntries(target) } }
        coordinator.setDesiredEnabled(false)
        val job3 = launch { coordinator.sync { target -> builtInManager.setEntries(target) } }
        firstGate.complete(Unit)
        job1.join()
        job2.join()
        job3.join()
        assertTrue(builtInManager.getEntries().isEmpty())

        // Rapid on -> off -> on while an apply is suspended must settle on on (1 entry).
        val secondStarted = CompletableDeferred<Unit>()
        val secondGate = CompletableDeferred<Unit>()
        coordinator.setDesiredEnabled(true)
        val job4 = launch {
            coordinator.sync { target ->
                secondStarted.complete(Unit)
                secondGate.await()
                builtInManager.setEntries(target)
            }
        }
        secondStarted.await()
        coordinator.setDesiredEnabled(false)
        val job5 = launch { coordinator.sync { target -> builtInManager.setEntries(target) } }
        coordinator.setDesiredEnabled(true)
        val job6 = launch { coordinator.sync { target -> builtInManager.setEntries(target) } }
        secondGate.complete(Unit)
        job4.join()
        job5.join()
        job6.join()
        assertEquals(listOf(entry), builtInManager.getEntries())
    }

    @Test
    fun crossDocRequestKeyBindingIssuerIdAndTransactionBindingEnforced() = runTest {
        val fix = createFixture()
        val st = testSessionTranscript()
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encParams = EncryptionParameters.fromValues(encKey.publicKey)
        val encSt = EncryptedDocuments.buildSessionTranscript(st, encParams)

        // 1. Key-binding downgrade (keyless credential with docRequestIds = null vs #0 keyless + #1 key-bound).
        val movieDoc = fix.documentStore.createDocument()
        val keylessMdocCred = UtopiaMovieTicket.getDocumentType().createKeylessMdocCredentialWithSampleData(
            document = movieDoc,
            dsKey = fix.dsKey,
            signedAt = signedAt,
            validFrom = validFrom,
            validUntil = validUntil,
            domain = "mdoc_keyless_hardening",
        )
        val movieClaim = MdocRequestedClaim(
            docType = UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE,
            namespaceName = UtopiaMovieTicket.MOVIE_TICKET_NAMESPACE,
            dataElementName = "ticket_id",
            intentToRetain = false,
        )
        fun mdocKeylessDowngradeReq(enc: EncryptionParameters? = null) = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = deviceRequestInfoForIds(0, 1),
        ) {
            addDocRequest(
                docType = UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE,
                nameSpaces = mapOf(UtopiaMovieTicket.MOVIE_TICKET_NAMESPACE to mapOf("ticket_id" to false)),
                docRequestInfo = DocRequestInfo(nonKeyBoundSupported = true, docResponseEncryption = enc),
            )
            addDocRequest(
                docType = UtopiaMovieTicket.MOVIE_TICKET_DOCTYPE,
                nameSpaces = mapOf(UtopiaMovieTicket.MOVIE_TICKET_NAMESPACE to mapOf("ticket_id" to false)),
                docRequestInfo = DocRequestInfo(nonKeyBoundSupported = false, docResponseEncryption = enc),
            )
        }
        val clearKeylessMdocEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addDocument(keylessMdocCred, listOf(movieClaim), docRequestIds = null)
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = mdocKeylessDowngradeReq(),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", clearKeylessMdocEval.verificationStatus)

        val encKeylessMdocEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0, 1)) {
                    addDocument(keylessMdocCred, listOf(movieClaim), docRequestIds = null)
                }
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = mdocKeylessDowngradeReq(encParams),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey, 1 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", encKeylessMdocEval.verificationStatus)

        val sdJwtKeylessDoc = fix.documentStore.createDocument()
        val keylessSdJwtCred = UtopiaMovieTicket.getDocumentType().createKeylessSdJwtVcCredentialWithSampleData(
            document = sdJwtKeylessDoc,
            dsKey = fix.dsKey,
            signedAt = signedAt,
            validFrom = validFrom,
            validUntil = validUntil,
            domain = "sdjwt_keyless_hardening",
        )
        val keylessSdJwtStr = SdJwt.fromCompactSerialization(keylessSdJwtCred.issuerProvidedData.decodeToString())
            .filter { path, _ -> path.first().jsonPrimitive.content == "ticket_id" }
            .compactSerialization
        val keylessSdJwtBytes = ByteString(keylessSdJwtStr.encodeToByteArray().zlibDeflate())
        val movieMapping = mapOf("c0" to buildJsonArray { add(JsonPrimitive("ticket_id")) })
        fun sdJwtKeylessDowngradeReq(enc: EncryptionParameters? = null) = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = deviceRequestInfoForIds(0, 1),
        ) {
            addDocRequest(
                docType = UtopiaMovieTicket.MOVIE_TICKET_VCT,
                nameSpaces = mapOf("_" to mapOf("c0" to false)),
                docRequestInfo = DocRequestInfo(
                    docFormat = "dc+sd-jwt",
                    dataElementIdentifierMapping = movieMapping,
                    nonKeyBoundSupported = true,
                    docResponseEncryption = enc,
                ),
            )
            addDocRequest(
                docType = UtopiaMovieTicket.MOVIE_TICKET_VCT,
                nameSpaces = mapOf("_" to mapOf("c0" to false)),
                docRequestInfo = DocRequestInfo(
                    docFormat = "dc+sd-jwt",
                    dataElementIdentifierMapping = movieMapping,
                    nonKeyBoundSupported = false,
                    docResponseEncryption = enc,
                ),
            )
        }
        val clearKeylessSdJwtEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addOtherDocument(OtherDocument("dc+sd-jwt", keylessSdJwtBytes, docRequestIds = null))
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = sdJwtKeylessDowngradeReq(),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", clearKeylessSdJwtEval.verificationStatus)

        val encKeylessSdJwtEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0, 1)) {
                    addOtherDocument(OtherDocument("dc+sd-jwt", keylessSdJwtBytes, docRequestIds = null))
                }
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = sdJwtKeylessDowngradeReq(encParams),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey, 1 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", encKeylessSdJwtEval.verificationStatus)

        // 2. issuerIdentifiers bypass (#0 unrestricted, #1 requires IssuerB AKI).
        val otherIssuerAki = listOf(ByteString(byteArrayOf(9, 9, 9, 9, 9, 9, 9, 9)))
        fun mdocIssuerReq(enc: EncryptionParameters? = null) = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = deviceRequestInfoForIds(0, 1),
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)),
                docRequestInfo = DocRequestInfo(docResponseEncryption = enc),
            )
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)),
                docRequestInfo = DocRequestInfo(issuerIdentifiers = otherIssuerAki, docResponseEncryption = enc),
            )
        }
        val clearIssuerMdocEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addDocument(fix.mdlCred, listOf(mdlClaim("given_name")), docRequestIds = null)
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = mdocIssuerReq(),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", clearIssuerMdocEval.verificationStatus)

        val encIssuerMdocEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0, 1)) {
                    addDocument(fix.mdlCred, listOf(mdlClaim("given_name")), docRequestIds = null)
                }
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = mdocIssuerReq(encParams),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey, 1 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", encIssuerMdocEval.verificationStatus)

        val sdJwt = SdJwt.fromCompactSerialization(fix.euPidCred.issuerProvidedData.decodeToString())
        val kbKey = AsymmetricKey.AnonymousSecureAreaBased(
            alias = fix.euPidCred.alias,
            secureArea = fix.secureArea,
            keyInfo = fix.secureArea.getKeyInfo(fix.euPidCred.alias),
        )
        val pidMapping = mapOf("sdjwtvc_given_name" to buildJsonArray { add(JsonPrimitive("given_name")) })
        val pidPaths = listOf(buildJsonArray { add(JsonPrimitive("given_name")) })
        suspend fun presentPid(transcript: DataItem): ByteString {
            val h = transcriptDigestB64(transcript)
            val presented = sdJwt.filter(pidPaths).present(
                signingKey = kbKey,
                nonce = h,
                audience = h,
                creationTime = signedAt,
            ) {}
            return ByteString(presented.compactSerialization.encodeToByteArray().zlibDeflate())
        }
        fun sdJwtIssuerReq(enc: EncryptionParameters? = null) = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = deviceRequestInfoForIds(0, 1),
        ) {
            addDocRequest(
                docType = EUPersonalID.EUPID_VCT,
                nameSpaces = mapOf("_" to mapOf("sdjwtvc_given_name" to false)),
                docRequestInfo = DocRequestInfo(
                    docFormat = "dc+sd-jwt",
                    dataElementIdentifierMapping = pidMapping,
                    docResponseEncryption = enc,
                ),
            )
            addDocRequest(
                docType = EUPersonalID.EUPID_VCT,
                nameSpaces = mapOf("_" to mapOf("sdjwtvc_given_name" to false)),
                docRequestInfo = DocRequestInfo(
                    docFormat = "dc+sd-jwt",
                    dataElementIdentifierMapping = pidMapping,
                    issuerIdentifiers = otherIssuerAki,
                    docResponseEncryption = enc,
                ),
            )
        }
        val clearIssuerSdJwtEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addOtherDocument(OtherDocument("dc+sd-jwt", presentPid(st), docRequestIds = null))
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = sdJwtIssuerReq(),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", clearIssuerSdJwtEval.verificationStatus)

        val encIssuerSdJwtEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0, 1)) {
                    addOtherDocument(OtherDocument("dc+sd-jwt", presentPid(encSt), docRequestIds = null))
                }
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = sdJwtIssuerReq(encParams),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey, 1 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", encIssuerSdJwtEval.verificationStatus)

        // 3. Mdoc cross-request transaction docRequestId substitution (clear and encrypted).
        val txInfo0 = TransactionsInfo(
            mapOf(
                PingTransaction.identifier to PingTransaction.serializeIso18013Request(
                    PingTransaction.Payload("tx-req-0", null)
                )
            )
        )
        val txInfo1 = TransactionsInfo(
            mapOf(
                PingTransaction.identifier to PingTransaction.serializeIso18013Request(
                    PingTransaction.Payload("tx-req-1", null)
                )
            )
        )
        fun mdocTxSubReq(enc: EncryptionParameters? = null) = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = deviceRequestInfoForIds(0, 1),
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(
                    DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false),
                    ISO_18013_TRANSACTION_DATA_NAMESPACE to mapOf(PingTransaction.identifier to false),
                ),
                docRequestInfo = DocRequestInfo(transactionData = txInfo0, docResponseEncryption = enc),
            )
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(
                    DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false),
                    ISO_18013_TRANSACTION_DATA_NAMESPACE to mapOf(PingTransaction.identifier to false),
                ),
                docRequestInfo = DocRequestInfo(transactionData = txInfo1, docResponseEncryption = enc),
            )
        }
        val clearTxReq = mdocTxSubReq()
        val tx0 = clearTxReq.docRequests[0].getTransactionData(fix.docTypeRepo).single()
        val tx0Elems = tx0.generateMdocResponseElements(fix.mdlCred, null, docRequestId = 0)
        val tx0Namespaces = buildDeviceNamespaces {
            addNamespace(ISO_18013_TRANSACTION_DATA_NAMESPACE) {
                addDataElement(
                    PingTransaction.identifier,
                    buildCborMap { for ((k, v) in tx0Elems) put(k, v) },
                )
            }
        }
        val clearTxSubEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addDocument(
                    credential = fix.mdlCred,
                    requestedClaims = listOf(mdlClaim("given_name")),
                    deviceNamespaces = tx0Namespaces,
                    docRequestIds = null,
                )
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = clearTxReq,
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", clearTxSubEval.verificationStatus)

        val encTxSubEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0, 1)) {
                    addDocument(
                        credential = fix.mdlCred,
                        requestedClaims = listOf(mdlClaim("given_name")),
                        deviceNamespaces = tx0Namespaces,
                        docRequestIds = null,
                    )
                }
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = mdocTxSubReq(encParams),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey, 1 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", encTxSubEval.verificationStatus)

        // 4. SD-JWT txResponse missing/non-object/stringified doc_request_id must fail closed for custom transactions.
        fun customTxReq(enc: EncryptionParameters? = null) = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = deviceRequestInfoForIds(0),
        ) {
            addDocRequest(
                docType = EUPersonalID.EUPID_VCT,
                nameSpaces = mapOf(
                    "_" to mapOf("sdjwtvc_given_name" to false),
                    ISO_18013_TRANSACTION_DATA_NAMESPACE to mapOf("custom_tx" to false),
                ),
                docRequestInfo = DocRequestInfo(
                    docFormat = "dc+sd-jwt",
                    dataElementIdentifierMapping = pidMapping,
                    docResponseEncryption = enc,
                ),
            )
        }
        suspend fun presentCustomTx(
            transcript: DataItem,
            claimBuilder: kotlinx.serialization.json.JsonObjectBuilder.() -> Unit,
        ): ByteString {
            val h = transcriptDigestB64(transcript)
            val presented = sdJwt.filter(pidPaths).present(
                signingKey = kbKey,
                nonce = h,
                audience = h,
                creationTime = signedAt,
            ) {
                claimBuilder()
            }
            return ByteString(presented.compactSerialization.encodeToByteArray().zlibDeflate())
        }
        val badTxPayloads = listOf<Pair<String, kotlinx.serialization.json.JsonObjectBuilder.() -> Unit>>(
            "missing doc_request_id" to { putJsonObject("custom_tx") { put("ok", true) } },
            "non-object primitive" to { put("custom_tx", "acknowledged") },
            "stringified doc_request_id" to { putJsonObject("custom_tx") { put("doc_request_id", "0") } },
        )
        for ((label, builder) in badTxPayloads) {
            val badClearEval = evaluateDeviceResponseVerification(
                devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                    val txDocBytes = presentCustomTx(st, builder)
                    addOtherDocument(OtherDocument("dc+sd-jwt", txDocBytes, docRequestIds = listOf(0)))
                },
                sessionTranscript = st,
                eReaderKey = null,
                deviceRequest = customTxReq(),
                documentTypeRepository = fix.docTypeRepo,
                docEncryptionPrivateKeys = emptyMap(),
                trustManager = fix.trustManager,
                trustEntriesCount = 1,
                atTime = signedAt,
            )
            assertEquals("failed", badClearEval.verificationStatus, "Clear SD-JWT failed to reject: $label")

            val badEncEval = evaluateDeviceResponseVerification(
                devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                    addEncryptedDocuments(encParams, docRequestIds = listOf(0)) {
                        val encTxBytes = presentCustomTx(encSt, builder)
                        addOtherDocument(OtherDocument("dc+sd-jwt", encTxBytes, docRequestIds = null))
                    }
                },
                sessionTranscript = st,
                eReaderKey = null,
                deviceRequest = customTxReq(encParams),
                documentTypeRepository = fix.docTypeRepo,
                docEncryptionPrivateKeys = mapOf(0 to encKey),
                trustManager = fix.trustManager,
                trustEntriesCount = 1,
                atTime = signedAt,
            )
            assertEquals("failed", badEncEval.verificationStatus, "Encrypted SD-JWT failed to reject: $label")
        }
        // Positive control for integer doc_request_id == 0:
        val goodTxEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addOtherDocument(
                    OtherDocument(
                        "dc+sd-jwt",
                        presentCustomTx(st) { putJsonObject("custom_tx") { put("doc_request_id", 0) } },
                        docRequestIds = listOf(0),
                    )
                )
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = customTxReq(),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("verified", goodTxEval.verificationStatus, goodTxEval.verificationError)
    }

    @Test
    fun legacyOmittedDocRequestIdsEnforcesUniqueDocSetRequired() = runTest {
        val fix = createFixture()
        val st = testSessionTranscript()
        val encKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val encParams = EncryptionParameters.fromValues(encKey.publicKey)
        val encSt = EncryptedDocuments.buildSessionTranscript(st, encParams)

        // Two same-docType mdoc DocRequests (uniqueDocSetRequired defaults to true).
        fun twoMdlReq(enc: EncryptionParameters? = null) = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = deviceRequestInfoForIds(0, 1),
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)),
                docRequestInfo = enc?.let { DocRequestInfo(docResponseEncryption = it) },
            )
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("family_name" to false)),
                docRequestInfo = enc?.let { DocRequestInfo(docResponseEncryption = it) },
            )
        }
        val bothMdlClaims = listOf(mdlClaim("given_name"), mdlClaim("family_name"))
        val dupMdocClearEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addDocument(fix.mdlCred, bothMdlClaims, docRequestIds = null)
                addDocument(fix.mdlCredAlt, bothMdlClaims, docRequestIds = null)
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = twoMdlReq(),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", dupMdocClearEval.verificationStatus)
        assertTrue(
            dupMdocClearEval.verificationError.contains("uniqueDocSetRequired"),
            dupMdocClearEval.verificationError,
        )

        val dupMdocEncEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0, 1)) {
                    addDocument(fix.mdlCred, bothMdlClaims, docRequestIds = null)
                    addDocument(fix.mdlCredAlt, bothMdlClaims, docRequestIds = null)
                }
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = twoMdlReq(encParams),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey, 1 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", dupMdocEncEval.verificationStatus)
        assertTrue(dupMdocEncEval.verificationError.contains("uniqueDocSetRequired"), dupMdocEncEval.verificationError)

        // Positive control: distinct docRequestIds = null mdocs each matching one DocRequest verify cleanly.
        val distinctMdocEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addDocument(fix.mdlCred, listOf(mdlClaim("given_name")), docRequestIds = null)
                addDocument(fix.mdlCredAlt, listOf(mdlClaim("family_name")), docRequestIds = null)
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = twoMdlReq(),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("verified", distinctMdocEval.verificationStatus, distinctMdocEval.verificationError)

        // Two same-VCT SD-JWT DocRequests (clear and encrypted).
        val sdJwt = SdJwt.fromCompactSerialization(fix.euPidCred.issuerProvidedData.decodeToString())
        val kbKey = AsymmetricKey.AnonymousSecureAreaBased(
            alias = fix.euPidCred.alias,
            secureArea = fix.secureArea,
            keyInfo = fix.secureArea.getKeyInfo(fix.euPidCred.alias),
        )
        val mapping0 = mapOf("sdjwtvc_given_name" to buildJsonArray { add(JsonPrimitive("given_name")) })
        val mapping1 = mapOf("sdjwtvc_family_name" to buildJsonArray { add(JsonPrimitive("family_name")) })
        val bothPaths = listOf(
            buildJsonArray { add(JsonPrimitive("given_name")) },
            buildJsonArray { add(JsonPrimitive("family_name")) },
        )
        suspend fun presentBoth(transcript: DataItem): ByteString {
            val h = transcriptDigestB64(transcript)
            val presented = sdJwt.filter(bothPaths).present(
                signingKey = kbKey,
                nonce = h,
                audience = h,
                creationTime = signedAt,
            ) {}
            return ByteString(presented.compactSerialization.encodeToByteArray().zlibDeflate())
        }
        fun twoPidReq(enc: EncryptionParameters? = null) = buildDeviceRequest(
            sessionTranscript = st,
            deviceRequestInfo = deviceRequestInfoForIds(0, 1),
        ) {
            addDocRequest(
                docType = EUPersonalID.EUPID_VCT,
                nameSpaces = mapOf("_" to mapOf("sdjwtvc_given_name" to false)),
                docRequestInfo = DocRequestInfo(
                    docFormat = "dc+sd-jwt",
                    dataElementIdentifierMapping = mapping0,
                    docResponseEncryption = enc,
                ),
            )
            addDocRequest(
                docType = EUPersonalID.EUPID_VCT,
                nameSpaces = mapOf("_" to mapOf("sdjwtvc_family_name" to false)),
                docRequestInfo = DocRequestInfo(
                    docFormat = "dc+sd-jwt",
                    dataElementIdentifierMapping = mapping1,
                    docResponseEncryption = enc,
                ),
            )
        }
        val clearPidBytes = presentBoth(st)
        val dupPidClearEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addOtherDocument(OtherDocument("dc+sd-jwt", clearPidBytes, docRequestIds = null))
                addOtherDocument(OtherDocument("dc+sd-jwt", clearPidBytes, docRequestIds = null))
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = twoPidReq(),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = emptyMap(),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", dupPidClearEval.verificationStatus)
        assertTrue(
            dupPidClearEval.verificationError.contains("uniqueDocSetRequired"),
            dupPidClearEval.verificationError,
        )

        val encPidBytes = presentBoth(encSt)
        val dupPidEncEval = evaluateDeviceResponseVerification(
            devResp = buildDeviceResponse(st, DeviceResponse.STATUS_OK) {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0, 1)) {
                    addOtherDocument(OtherDocument("dc+sd-jwt", encPidBytes, docRequestIds = null))
                    addOtherDocument(OtherDocument("dc+sd-jwt", encPidBytes, docRequestIds = null))
                }
            },
            sessionTranscript = st,
            eReaderKey = null,
            deviceRequest = twoPidReq(encParams),
            documentTypeRepository = fix.docTypeRepo,
            docEncryptionPrivateKeys = mapOf(0 to encKey, 1 to encKey),
            trustManager = fix.trustManager,
            trustEntriesCount = 1,
            atTime = signedAt,
        )
        assertEquals("failed", dupPidEncEval.verificationStatus)
        assertTrue(dupPidEncEval.verificationError.contains("uniqueDocSetRequired"), dupPidEncEval.verificationError)
    }

    @Test
    fun v11MandatoryDocRequestIdsAndP384P521Encryption() = runTest {
        val fix = createFixture()
        val st = testSessionTranscript()

        suspend fun makeReaderChain(leafPubKey: org.multipaz.crypto.EcPublicKey, caName: String): X509CertChain {
            val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
            val rootCert = MdocUtil.generateReaderRootCertificate(
                readerRootKey = AsymmetricKey.anonymous(rootKey),
                subject = X500Name.fromName("CN=$caName"),
                serial = ASN1Integer.fromRandom(64),
                validFrom = certValidFrom,
                validUntil = certValidUntil,
                crlUrl = "https://example.com/crl",
            )
            val leafCert = MdocUtil.generateReaderCertificate(
                readerRootKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(rootCert)), rootKey),
                readerKey = leafPubKey,
                subject = X500Name.fromName("CN=Recipient"),
                dnsName = "recipient.example.com",
                serial = ASN1Integer.fromRandom(64),
                validFrom = certValidFrom,
                validUntil = certValidUntil,
            )
            return X509CertChain(listOf(leafCert, rootCert))
        }

        // 1. P-384 and P-521 encrypted responses with multi-chain recipientCertificates and matchSameDocuments
        for (curve in listOf(EcCurve.P384, EcCurve.P521)) {
            val encKey = Crypto.createEcPrivateKey(curve)
            val chain1 = makeReaderChain(encKey.publicKey, "CA1-${curve.name}")
            val chain2 = makeReaderChain(encKey.publicKey, "CA2-${curve.name}")
            val encParams = EncryptionParameters.fromValues(
                recipientPublicKey = encKey.publicKey,
                recipientCertificates = listOf(chain1, chain2),
                matchSameDocuments = 0,
            )
            val req = buildDeviceRequest(
                sessionTranscript = st,
                version = "1.1",
                deviceRequestInfo = deviceRequestInfoForIds(0, 1),
            ) {
                addDocRequest(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)),
                )
                addDocRequest(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("family_name" to false)),
                    docRequestInfo = DocRequestInfo(docResponseEncryption = encParams),
                )
            }
            val resp = buildDeviceResponse(
                sessionTranscript = st,
                status = DeviceResponse.STATUS_OK,
                version = "1.1",
            ) {
                addDocument(fix.mdlCred, listOf(mdlClaim("given_name")), docRequestIds = listOf(0))
                addEncryptedDocuments(encParams, docRequestIds = listOf(1)) {
                    addDocument(fix.mdlCred, listOf(mdlClaim("family_name")), docRequestIds = listOf(1))
                }
            }
            val eval = evaluateDeviceResponseVerification(
                devResp = resp,
                sessionTranscript = st,
                eReaderKey = null,
                deviceRequest = req,
                documentTypeRepository = fix.docTypeRepo,
                docEncryptionPrivateKeys = mapOf(1 to encKey),
                trustManager = fix.trustManager,
                trustEntriesCount = 1,
                atTime = signedAt,
            )
            assertEquals("verified", eval.verificationStatus, "Curve $curve failed: ${eval.verificationError}")
            assertEquals(1, eval.decryptedBlocks.size)
            assertTrue(eval.decryptedBlocks.single().error == null)

            // 2. Re-tag valid v1.0 response missing docRequestIds as v1.1 -> fails closed on clear & encrypted docs
            val v10MissingIds = buildDeviceResponse(
                sessionTranscript = st,
                status = DeviceResponse.STATUS_OK,
                version = "1.0",
            ) {
                addDocument(fix.mdlCred, listOf(mdlClaim("given_name")), docRequestIds = null)
                addEncryptedDocuments(encParams, docRequestIds = listOf(1)) {
                    addDocument(fix.mdlCred, listOf(mdlClaim("family_name")), docRequestIds = null)
                }
            }
            val v11MissingIds = DeviceResponse.fromDataItem(
                buildCborMap {
                    for ((k, v) in v10MissingIds.toDataItem().asMap) {
                        if (k == org.multipaz.cbor.Tstr("version")) {
                            put("version", "1.1")
                        } else {
                            put(k, v)
                        }
                    }
                }
            )
            val missingIdsEval = evaluateDeviceResponseVerification(
                devResp = v11MissingIds,
                sessionTranscript = st,
                eReaderKey = null,
                deviceRequest = req,
                documentTypeRepository = fix.docTypeRepo,
                docEncryptionPrivateKeys = mapOf(1 to encKey),
                trustManager = fix.trustManager,
                trustEntriesCount = 1,
                atTime = signedAt,
            )
            assertEquals("failed", missingIdsEval.verificationStatus)
            assertTrue(
                missingIdsEval.verificationError.contains("docRequestIds"),
                missingIdsEval.verificationError,
            )
        }
    }
}
