@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import io.ktor.client.HttpClient
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Cdn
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
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.request.DeviceRequestInfo
import org.multipaz.mdoc.request.DocRequestInfo
import org.multipaz.mdoc.request.DocumentSet
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.request.UseCase
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.EncryptedDocuments
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.revocation.CachingRevocationChecker
import org.multipaz.revocation.IdentifierList
import org.multipaz.revocation.RevocationAggregationResult
import org.multipaz.revocation.RevocationCheckResult
import org.multipaz.revocation.RevocationCheckState
import org.multipaz.revocation.RevocationStatus
import org.multipaz.revocation.StatusList
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpVerificationResult
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpVerificationStatus
import org.multipaz.tools.frontend.verifier.openid4vp.OpenId4VpVerifiedCredentialResult
import org.multipaz.tools.frontend.verifier.openid4vp.resolveOpenId4VpBannerStyle
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.trustmanagement.TrustPoint
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.toBase64
import org.multipaz.util.toHex
import org.multipaz.verification.JsonVerifiedPresentation
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

class VerifierRevocationAndEncryptionTest {

    private val signedAt: Instant = Instant.fromEpochSeconds(Clock.System.now().epochSeconds) - 10.minutes
    private val validFrom: Instant = signedAt
    private val validUntil: Instant = signedAt + 30.days

    private suspend fun buildMdlFixture(): MdlFixture {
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
            subject = X500Name.fromName("C=US,CN=Test Verifier IACA"),
            serial = ASN1Integer(1),
            validFrom = signedAt - 2.days,
            validUntil = signedAt + 60.days,
            revocationAggregationUri = "https://issuer.example/aggregation",
        )
        trustManager.addX509Cert(
            certificate = iacaCert,
            metadata = TrustMetadata(displayName = "Test Verifier IACA"),
        )
        val iacaKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(iacaCert)), iacaPriv)

        val dsPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = MdocUtil.generateDsCertificate(
            iacaKey = iacaKey,
            dsKey = dsPriv.publicKey,
            subject = X500Name.fromName("C=US,CN=Test Verifier DS"),
            serial = ASN1Integer(2),
            validFrom = signedAt - 2.days,
            validUntil = signedAt + 60.days,
        )
        val dsKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(dsCert, iacaCert)), dsPriv)

        val doc = documentStore.createDocument()
        val issuerNamespaces = buildIssuerNamespaces(randomProvider = Random(7)) {
            addNamespace(DrivingLicense.MDL_NAMESPACE) {
                addDataElement("family_name", Tstr("Doe"))
                addDataElement("issuing_country", Tstr("US"))
            }
        }
        val mdlCred = KeyBoundMdocCredential.create(
            document = doc,
            asReplacementForIdentifier = null,
            domain = "mdoc_test",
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
        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        val issuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem(),
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsKey.certChain.toCoseX5Chain(),
                ),
            ).toDataItem()
        )
        val issuerData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", issuerNamespaces.toDataItem())
                put("issuerAuth", RawCbor(issuerAuth))
            }
        )
        mdlCred.certify(issuerData)
        return MdlFixture(
            docTypeRepo = docTypeRepo,
            trustManager = trustManager,
            iacaCert = iacaCert,
            dsKey = dsKey,
            mdlCred = mdlCred,
        )
    }

    private data class MdlFixture(
        val docTypeRepo: DocumentTypeRepository,
        val trustManager: TrustManager,
        val iacaCert: X509Cert,
        val dsKey: AsymmetricKey.X509CertifiedExplicit,
        val mdlCred: KeyBoundMdocCredential,
    )

    @Test
    fun deviceRequestInfoOtherInfoRoundTripAndReservedKeyRejection() = runTest {
        val docTypeRepo = DocumentTypeRepository().apply { addDocumentType(DrivingLicense.getDocumentType()) }
        val baseConfig = DeviceRequestConfig(
            title = "OtherInfo Test",
            versionMode = "1.1",
            docRequests = listOf(
                DocRequestConfig(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaces = listOf(
                        NamespaceConfig(
                            name = DrivingLicense.MDL_NAMESPACE,
                            elements = listOf(DataElementConfig("family_name", false)),
                        )
                    ),
                )
            ),
            deviceRequestInfoEnabled = true,
            useCases = listOf(UseCaseConfig(mandatory = true, documentSets = listOf(DocumentSetConfig(listOf(0))))),
            deviceRequestOtherInfo = listOf(
                OtherInfoEntryConfig("x-policy", "\"strict\""),
                OtherInfoEntryConfig("x-tier", "2"),
            ),
            readerAuthAllKeyRefs = emptyList(),
        )
        val dri = buildDeviceRequestInfoFromConfig(baseConfig)
        assertNotNull(dri)
        assertEquals("strict".toDataItem(), dri.dataItem["x-policy"])
        assertEquals(2L.toDataItem(), dri.dataItem["x-tier"])

        val st = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(ByteString(1, 2, 3)) }
        val built = buildSignedDeviceRequest(
            config = baseConfig,
            sessionTranscript = st,
            allZkSpecs = emptyList(),
            resolveSigningKey = { error("unsigned") },
        )
        try {
            val parsed = DeviceRequest.fromDataItem(built.deviceRequest.toDataItem())
            val roundTrippedCfg = configFromDeviceRequest(parsed, "OtherInfo Test", docTypeRepo, null)
            assertEquals(baseConfig.deviceRequestOtherInfo, roundTrippedCfg.deviceRequestOtherInfo)
        } finally {
            built.docEncryptionPrivateKeys.values.forEach { runCatching { it.close() } }
        }

        val savedJson = deviceRequestConfigToJsonString(baseConfig)
        val restored = deviceRequestConfigFromJsonString(savedJson)
        assertEquals(baseConfig.deviceRequestOtherInfo, restored.deviceRequestOtherInfo)

        assertFailsWith<IllegalArgumentException> {
            buildDeviceRequestInfoFromConfig(
                baseConfig.copy(
                    deviceRequestOtherInfo = listOf(OtherInfoEntryConfig("useCases", "[]")),
                )
            )
        }
    }

    @Test
    fun docEncryptionConfigFixesOtherInfoSelfSignedCertAndFallbackCdn() = runTest {
        val docTypeRepo = DocumentTypeRepository().apply { addDocumentType(DrivingLicense.getDocumentType()) }
        val nonceHex = ByteString(Crypto.secureRandom.nextBytes(16)).toHex()

        // 1. Ephemeral P-384 with self-signed recipient cert and otherInfo
        val ephemeralConfig = DocEncryptionConfig(
            enabled = true,
            mode = "ephemeral",
            ephemeralCurve = EcCurve.P384.name,
            ephemeralAttachSelfSignedCert = true,
            nonceHex = nonceHex,
            otherInfo = listOf(
                OtherInfoEntryConfig("x-profile", "\"fdis\""),
                OtherInfoEntryConfig("x-max-age", "300"),
            ),
        )
        val (ephemeralParams, ephemeralKey) = resolveDocEncryption(ephemeralConfig)
        try {
            assertNotNull(ephemeralKey)
            assertEquals(EcCurve.P384, ephemeralKey.curve)
            assertEquals(EcCurve.P384, ephemeralParams.recipientPublicKey.curve)
            assertEquals(ephemeralKey.publicKey, ephemeralParams.recipientPublicKey)
            assertEquals(1, ephemeralParams.recipientCertificates.size)
            ephemeralParams.validateCertificateChains(atTime = Clock.System.now())
            assertEquals("fdis".toDataItem(), ephemeralParams.otherInfo["x-profile"])
            assertEquals(300L.toDataItem(), ephemeralParams.otherInfo["x-max-age"])
        } finally {
            ephemeralKey?.close()
        }

        // 2. P-521 ephemeral check
        val p521Res = resolveDocEncryption(
            DocEncryptionConfig(enabled = true, mode = "ephemeral", ephemeralCurve = EcCurve.P521.name)
        )
        try {
            assertEquals(EcCurve.P521, p521Res.second!!.curve)
            assertEquals(EcCurve.P521, p521Res.first.recipientPublicKey.curve)
        } finally {
            p521Res.second?.close()
        }

        // 3. Reserved keys in EncryptionParameters.otherInfo rejected
        for (reservedKey in listOf("recipientPublicKey", "nonce", "recipientCertificates", "matchSameDocuments", "  ")) {
            assertFailsWith<IllegalArgumentException> {
                resolveDocEncryption(
                    DocEncryptionConfig(
                        enabled = true,
                        mode = "ephemeral",
                        otherInfo = listOf(OtherInfoEntryConfig(reservedKey, "1")),
                    )
                )
            }
        }

        // 4. JSON persistence for new DocEncryptionConfig fields
        val cfgForJson = DeviceRequestConfig(
            title = "Enc Config",
            versionMode = "1.1",
            docRequests = listOf(
                DocRequestConfig(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaces = listOf(
                        NamespaceConfig(
                            DrivingLicense.MDL_NAMESPACE,
                            listOf(DataElementConfig("family_name", false)),
                        )
                    ),
                    encryption = ephemeralConfig,
                )
            ),
            useCases = listOf(UseCaseConfig(mandatory = true, documentSets = listOf(DocumentSetConfig(listOf(0))))),
            readerAuthAllKeyRefs = emptyList(),
        )
        val restored = deviceRequestConfigFromJsonString(deviceRequestConfigToJsonString(cfgForJson))
        assertTrue(restored.docRequests[0].encryption.ephemeralAttachSelfSignedCert)
        assertEquals(EcCurve.P384.name, restored.docRequests[0].encryption.ephemeralCurve)
        assertEquals(ephemeralConfig.otherInfo, restored.docRequests[0].encryption.otherInfo)

        // 5. Fallback CDN preserves custom public key, recipientCertificates, nonce, matchSameDocuments, otherInfo
        val customPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        val customLeafCert = X509Cert.Builder(
            publicKey = customPriv.publicKey,
            signingKey = AsymmetricKey.anonymous(customPriv, Algorithm.ESP384),
            serialNumber = ASN1Integer(99),
            subject = X500Name.fromName("CN=Custom Recipient"),
            issuer = X500Name.fromName("CN=Custom Recipient"),
            validFrom = signedAt - 1.days,
            validUntil = signedAt + 10.days,
        ).build()
        try {
            val customPubCoseHex = Cbor.encode(customPriv.publicKey.toCoseKey().toDataItem()).toHex()
            val fallbackCfg = cfgForJson.copy(
                docRequests = listOf(
                    cfgForJson.docRequests[0].copy(
                        encryption = DocEncryptionConfig(
                            enabled = true,
                            mode = "custom",
                            customPublicKeyText = customPubCoseHex,
                            customCertChainPem = "${customLeafCert.toPem()}\n---\n${customLeafCert.toPem()}",
                            nonceHex = nonceHex,
                            otherInfo = listOf(OtherInfoEntryConfig("x-custom-enc", "\"ok\"")),
                        )
                    )
                )
            )
            val (resolvedCustomEnc, resolvedCustomKey) = resolveDocEncryption(fallbackCfg.docRequests[0].encryption)
            assertNull(resolvedCustomKey)
            assertEquals(2, resolvedCustomEnc.recipientCertificates.size)
            assertEquals("ok".toDataItem(), resolvedCustomEnc.otherInfo["x-custom-enc"])
            val fallbackCdn = buildUnsignedDeviceRequestFallbackCdn(fallbackCfg, emptyList())
            val parsedReq = DeviceRequest.fromDataItem(Cdn.parse(fallbackCdn))
            val parsedEnc = parsedReq.docRequests[0].docRequestInfo?.docResponseEncryption
            assertNotNull(parsedEnc, "Expected docResponseEncryption in fallback CDN:\n$fallbackCdn")
            assertEquals(customPriv.publicKey, parsedEnc.recipientPublicKey)
            assertEquals(2, parsedEnc.recipientCertificates.size)
            assertEquals(nonceHex, parsedEnc.nonce?.toHex())
            assertEquals("ok".toDataItem(), parsedEnc.otherInfo["x-custom-enc"])

            val roundTripCustom = configFromDeviceRequest(parsedReq, "Custom", docTypeRepo, null)
            assertEquals(fallbackCfg.docRequests[0].encryption.otherInfo, roundTripCustom.docRequests[0].encryption.otherInfo)
        } finally {
            customPriv.close()
        }
    }

    @Test
    fun manualEncryptedDocumentsReverificationHonorsNonceOverrideAndCoreErrors() = runTest {
        val fix = buildMdlFixture()
        val readerPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        val wrongPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        val nonceBytes = ByteString(Crypto.secureRandom.nextBytes(16))
        val wrongNonceBytes = ByteString(Crypto.secureRandom.nextBytes(16))
        val st = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(ByteString(9, 8, 7)) }
        try {
            val encParams = EncryptionParameters.fromValues(
                recipientPublicKey = readerPriv.publicKey,
                nonce = nonceBytes,
                otherInfo = mapOf("x-test" to 1L.toDataItem()),
            )
            val encReq = buildDeviceRequest(
                sessionTranscript = st,
                version = "1.1",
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
                    docType = DrivingLicense.MDL_DOCTYPE,
                    nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("family_name" to false)),
                    docRequestInfo = DocRequestInfo(docResponseEncryption = encParams),
                )
            }
            val claim = MdocRequestedClaim(
                docType = DrivingLicense.MDL_DOCTYPE,
                namespaceName = DrivingLicense.MDL_NAMESPACE,
                dataElementName = "family_name",
                intentToRetain = false,
            )
            val encSt = EncryptedDocuments.buildSessionTranscript(st, encParams)
            val mdocDoc = MdocDocument.fromPresentment(
                sessionTranscript = encSt,
                eReaderKey = null,
                credential = fix.mdlCred,
                requestedClaims = listOf(claim),
                docRequestIds = listOf(0),
            )
            val resp = buildDeviceResponse(st, DeviceResponse.STATUS_OK, version = "1.1") {
                addEncryptedDocuments(encParams, docRequestIds = listOf(0)) {
                    addDocument(mdocDoc)
                }
            }

            // 1. Missing private key initially fails verification
            val initialEval = evaluateDeviceResponseVerification(
                devResp = resp,
                sessionTranscript = st,
                eReaderKey = null,
                deviceRequest = encReq,
                documentTypeRepository = fix.docTypeRepo,
                docEncryptionPrivateKeys = emptyMap(),
                trustManager = fix.trustManager,
                trustEntriesCount = 1,
                atTime = signedAt,
            )
            assertEquals("failed", initialEval.verificationStatus)
            assertNotNull(initialEval.decryptedBlocks.single().error)

            // 2. Wrong nonce override fails re-evaluation even with right private key
            val wrongNonceEncParams = EncryptionParameters.fromValues(
                recipientPublicKey = encParams.recipientPublicKey,
                recipientCertificates = encParams.recipientCertificates,
                nonce = wrongNonceBytes,
                matchSameDocuments = encParams.matchSameDocuments,
                otherInfo = encParams.otherInfo,
            )
            val wrongNonceOutcome = reevaluateAfterManualBlockDecryption(
                devResp = resp,
                sessionTranscript = st,
                deviceRequest = encReq,
                documentTypeRepository = fix.docTypeRepo,
                blockIdx = 0,
                recipientPrivateKey = readerPriv,
                encryptionParameters = wrongNonceEncParams,
                existingDecryptedBlocks = initialEval.decryptedBlocks,
                coreVerifyError = initialEval.coreVerifyError,
                hasZkVerifyFailure = initialEval.hasZkVerifyFailure,
                trustManager = fix.trustManager,
                trustEntriesCount = 1,
                atTime = signedAt,
            )
            assertNotNull(wrongNonceOutcome.first.error)
            assertEquals("failed", wrongNonceOutcome.second.verificationStatus)

            // 3. Wrong key fails
            val wrongKeyOutcome = reevaluateAfterManualBlockDecryption(
                devResp = resp,
                sessionTranscript = st,
                deviceRequest = encReq,
                documentTypeRepository = fix.docTypeRepo,
                blockIdx = 0,
                recipientPrivateKey = wrongPriv,
                encryptionParameters = encParams,
                existingDecryptedBlocks = initialEval.decryptedBlocks,
                coreVerifyError = initialEval.coreVerifyError,
                hasZkVerifyFailure = initialEval.hasZkVerifyFailure,
                trustManager = fix.trustManager,
                trustEntriesCount = 1,
                atTime = signedAt,
            )
            assertNotNull(wrongKeyOutcome.first.error)
            assertEquals("failed", wrongKeyOutcome.second.verificationStatus)

            // 4. Correct key + matching nonce override transitions status to verified + Issuer Trusted
            val matchingOverrideParams = EncryptionParameters.fromValues(
                recipientPublicKey = encParams.recipientPublicKey,
                recipientCertificates = encParams.recipientCertificates,
                nonce = nonceBytes,
                matchSameDocuments = encParams.matchSameDocuments,
                otherInfo = encParams.otherInfo,
            )
            val successOutcome = reevaluateAfterManualBlockDecryption(
                devResp = resp,
                sessionTranscript = st,
                deviceRequest = encReq,
                documentTypeRepository = fix.docTypeRepo,
                blockIdx = 0,
                recipientPrivateKey = readerPriv,
                encryptionParameters = matchingOverrideParams,
                existingDecryptedBlocks = initialEval.decryptedBlocks,
                coreVerifyError = initialEval.coreVerifyError,
                hasZkVerifyFailure = initialEval.hasZkVerifyFailure,
                trustManager = fix.trustManager,
                trustEntriesCount = 1,
                atTime = signedAt,
            )
            assertNull(successOutcome.first.error)
            assertEquals("verified", successOutcome.second.verificationStatus, successOutcome.second.verificationError)
            assertEquals("Issuer Trusted", successOutcome.second.issuerTrustSummary)

            // 5. Response with existing coreVerifyError must NEVER become "verified" after manual block decryption
            val coreErrOutcome = reevaluateAfterManualBlockDecryption(
                devResp = resp,
                sessionTranscript = st,
                deviceRequest = encReq,
                documentTypeRepository = fix.docTypeRepo,
                blockIdx = 0,
                recipientPrivateKey = readerPriv,
                encryptionParameters = encParams,
                existingDecryptedBlocks = initialEval.decryptedBlocks,
                coreVerifyError = "Reader signature rejected",
                hasZkVerifyFailure = false,
                trustManager = fix.trustManager,
                trustEntriesCount = 1,
                atTime = signedAt,
            )
            assertNull(coreErrOutcome.first.error)
            assertEquals("failed", coreErrOutcome.second.verificationStatus)
            assertTrue(coreErrOutcome.second.verificationError.contains("Reader signature rejected"))
        } finally {
            readerPriv.close()
            wrongPriv.close()
        }
    }

    @Test
    fun revocationProxyEngineAndTrustedRootResolutionEndToEnd() = runTest {
        val fix = buildMdlFixture()
        val listCreation = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val now = listCreation + 10.seconds
        val aggUri = "https://issuer.example/aggregation"
        val cwtStatusUri = "https://issuer.example/status/mdl.cwt"
        val jwtStatusUri = "https://issuer.example/status/sdjwt.jwt"
        val idListUri = "https://issuer.example/idlist/mdl.cwt"

        val revokedId = ByteString(0x0A, 0x0B, 0x0C, 0x0D)
        val cwtStatusBytes = StatusList.Builder(2).apply {
            addStatus(0, 0)
            addStatus(1, 1)
            addStatus(2, 2)
        }.build().compress(aggregationUri = aggUri).serializeAsCwt(fix.dsKey, cwtStatusUri)
        val jwtStatusBytes = StatusList.Builder(2).apply {
            addStatus(0, 2)
        }.build().compress(aggregationUri = aggUri).serializeAsJwt(fix.dsKey, jwtStatusUri).encodeToByteString()
        val idListBytes = IdentifierList(
            identifiers = setOf(revokedId),
            creationTime = listCreation,
            expirationTime = listCreation + 2.hours,
            aggregationUri = aggUri,
        ).serializeAsCwt(fix.dsKey, idListUri)
        val manifestJson = """{"status_lists":["$cwtStatusUri","$jwtStatusUri","$idListUri"]}""".encodeToByteString()

        var cwtCallCount = 0
        val engine = RevocationProxyHttpClientEngine(
            fetcher = { req ->
                when (req.url) {
                    cwtStatusUri -> {
                        cwtCallCount++
                        if (req.ifNoneMatch == "\"etag-1\"") {
                            RevocationProxyFetchResponse(status = HttpStatusCode.NotModified.value, etag = "\"etag-1\"")
                        } else {
                            RevocationProxyFetchResponse(
                                status = HttpStatusCode.OK.value,
                                contentType = "application/statuslist+cwt",
                                etag = "\"etag-1\"",
                                bodyBase64 = cwtStatusBytes.toBase64(),
                            )
                        }
                    }
                    jwtStatusUri -> RevocationProxyFetchResponse(
                        status = HttpStatusCode.OK.value,
                        contentType = "application/statuslist+jwt",
                        bodyBase64 = jwtStatusBytes.toBase64(),
                    )
                    idListUri -> RevocationProxyFetchResponse(
                        status = HttpStatusCode.OK.value,
                        contentType = "application/identifierlist+cwt",
                        bodyBase64 = idListBytes.toBase64(),
                    )
                    aggUri -> RevocationProxyFetchResponse(
                        status = HttpStatusCode.OK.value,
                        contentType = "application/json",
                        bodyBase64 = manifestJson.toBase64(),
                    )
                    else -> RevocationProxyFetchResponse(status = HttpStatusCode.NotFound.value)
                }
            }
        )
        val checker = CachingRevocationChecker(
            storage = EphemeralStorage(),
            httpClient = HttpClient(engine),
            useETag = true,
            useLastModified = false,
        )

        // 1. Untrusted TrustResult must NEVER yield a trusted issuer root or aggregation URI
        val untrustedTrust = TrustResult(
            isTrusted = false,
            trustPoints = listOf(
                TrustPoint(
                    certificate = fix.iacaCert,
                    metadata = TrustMetadata(displayName = "Spoof"),
                    trustManager = fix.trustManager,
                )
            ),
        )
        assertNull(resolveTrustedIssuerRootCert(null))
        assertNull(resolveTrustedIssuerRootCert(untrustedTrust))
        assertNull(extractTrustedIssuerAggregationUri(untrustedTrust))

        val trustedTrust = TrustResult(
            isTrusted = true,
            trustPoints = listOf(
                TrustPoint(
                    certificate = fix.iacaCert,
                    metadata = TrustMetadata(displayName = "Test IACA"),
                    trustManager = fix.trustManager,
                    isIaca = true,
                )
            ),
        )
        assertEquals(fix.iacaCert, resolveTrustedIssuerRootCert(trustedTrust))
        assertEquals(aggUri, extractTrustedIssuerAggregationUri(trustedTrust))

        // 2. Trusted CWT StatusList check + ETag 304 revalidation
        val validCwt = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = cwtStatusUri, certificate = null),
            issuerCert = resolveTrustedIssuerRootCert(trustedTrust),
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.VALID, validCwt.state, "err=${validCwt.error}")
        assertTrue(validCwt.isTrusted)
        assertEquals(aggUri, validCwt.aggregationUri)

        val revokedCwt = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 1, uri = cwtStatusUri, certificate = null),
            issuerCert = resolveTrustedIssuerRootCert(trustedTrust),
            onlyTrusted = true,
            atTime = now,
            preferJwt = false,
        )
        assertEquals(RevocationCheckState.INVALID, revokedCwt.state)
        assertTrue(revokedCwt.isTrusted)
        assertEquals(2, cwtCallCount)

        // 3. Trusted JWT StatusList (SD-JWT / OpenID4VP path)
        val suspendedJwt = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = jwtStatusUri, certificate = null),
            issuerCert = resolveTrustedIssuerRootCert(trustedTrust),
            onlyTrusted = true,
            atTime = now,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.SUSPENDED, suspendedJwt.state)
        assertTrue(suspendedJwt.isTrusted)

        // 4. Advisory check for untrusted issuer must never report isTrusted = true
        val advisoryJwt = checker.check(
            revocationStatus = RevocationStatus.StatusList(idx = 0, uri = jwtStatusUri, certificate = null),
            issuerCert = resolveTrustedIssuerRootCert(untrustedTrust),
            onlyTrusted = false,
            atTime = now,
            preferJwt = true,
        )
        assertEquals(RevocationCheckState.SUSPENDED, advisoryJwt.state)
        assertFalse(advisoryJwt.isTrusted)

        // 5. Prefetch via aggregation URI caches CWT status, JWT status, and IdentifierList
        val prefetchRes = checker.prefetchFromAggregationUri(
            aggregationUri = aggUri,
            issuerCert = resolveTrustedIssuerRootCert(trustedTrust),
            onlyTrusted = true,
            atTime = now,
            bypassCache = true,
        )
        assertNull(prefetchRes.error)
        assertEquals(listOf(cwtStatusUri, jwtStatusUri, idListUri), prefetchRes.fetchedUris)
        assertTrue(prefetchRes.failedUris.isEmpty())

        val idCheck = checker.check(
            revocationStatus = RevocationStatus.IdentifierList(id = revokedId, uri = idListUri, certificate = null),
            issuerCert = resolveTrustedIssuerRootCert(trustedTrust),
            onlyTrusted = true,
            atTime = now,
        )
        assertEquals(RevocationCheckState.INVALID, idCheck.state)
        assertTrue(idCheck.isTrusted)
    }

    @Test
    fun openId4VpBannerReactsSymmetricallyToLiveTrustAndRevocationChanges() = runTest {
        val fix = buildMdlFixture()
        val prodTrust = TrustResult(
            isTrusted = true,
            trustPoints = listOf(
                TrustPoint(
                    certificate = fix.iacaCert,
                    metadata = TrustMetadata(displayName = "Production IACA", testOnly = false),
                    trustManager = fix.trustManager,
                    isIaca = true,
                )
            ),
        )
        val untrustedTrust = TrustResult(isTrusted = false)
        val presentation = JsonVerifiedPresentation(
            documentSignerCertChain = fix.dsKey.certChain,
            issuerSignedClaims = emptyList(),
            deviceSignedClaims = emptyList(),
            zkpUsed = false,
            validFrom = validFrom,
            validUntil = validUntil,
            signedAt = signedAt,
            expectedUpdate = null,
            vct = "https://example.com/pid",
            transactionResponses = null,
            vpTokenIdentifier = "cred-1",
            transactionData = emptyList(),
        )
        val verifiedResult = OpenId4VpVerificationResult(
            status = OpenId4VpVerificationStatus.VERIFIED,
            protocolLabel = "OpenID4VP",
            responseModeWire = "direct_post.jwt",
            wasEncrypted = true,
            jweDecrypted = true,
            encryptionSummary = "ECDH-ES",
            apvVerified = true,
            stateVerified = true,
            rawResponseText = "{}",
            verifiedPresentations = listOf(
                OpenId4VpVerifiedCredentialResult(
                    credentialQueryId = "cred-1",
                    format = "dc+sd-jwt",
                    presentation = presentation,
                    trustResult = prodTrust,
                    rawEncodedPresentation = "eyJ.e30.sig~",
                    claimsVerified = true,
                    keyBound = true,
                    zkpUsed = false,
                )
            ),
            checkedAt = signedAt,
            durationMs = 12L,
        )

        // 1. Trusted non-test issuer -> VERIFIED
        assertEquals(
            "VERIFIED",
            resolveOpenId4VpBannerStyle(
                result = verifiedResult,
                dynamicTrustResults = mapOf("0-cred-1" to prodTrust),
                revocationStates = emptyMap(),
                hasTrustedIssuers = true,
                trustEvalReady = true,
            ).label,
        )

        // 2. Trusted issuer removed while status was originally VERIFIED -> downgrades to CHECK TRUST
        assertEquals(
            "VERIFIED • CHECK TRUST",
            resolveOpenId4VpBannerStyle(
                result = verifiedResult,
                dynamicTrustResults = mapOf("0-cred-1" to untrustedTrust),
                revocationStates = emptyMap(),
                hasTrustedIssuers = true,
                trustEvalReady = true,
            ).label,
        )
        assertEquals(
            "VERIFIED • CHECK TRUST",
            resolveOpenId4VpBannerStyle(
                result = verifiedResult,
                dynamicTrustResults = emptyMap(),
                revocationStates = emptyMap(),
                hasTrustedIssuers = false,
                trustEvalReady = true,
            ).label,
        )
        assertEquals(
            "VERIFIED • CHECK TRUST",
            resolveOpenId4VpBannerStyle(
                result = verifiedResult,
                dynamicTrustResults = emptyMap(),
                revocationStates = emptyMap(),
                hasTrustedIssuers = true,
                trustEvalReady = false,
            ).label,
        )

        // 3. Initially WARNING upgrades symmetrically when dynamicTrustResults marks issuer trusted
        val warningResult = verifiedResult.copy(
            status = OpenId4VpVerificationStatus.WARNING,
            verifiedPresentations = listOf(
                verifiedResult.verifiedPresentations.first().copy(trustResult = untrustedTrust)
            ),
        )
        assertEquals(
            "VERIFIED",
            resolveOpenId4VpBannerStyle(
                result = warningResult,
                dynamicTrustResults = mapOf("0-cred-1" to prodTrust),
                revocationStates = emptyMap(),
                hasTrustedIssuers = true,
                trustEvalReady = true,
            ).label,
        )

        // 4. Trusted REVOKED / SUSPENDED elevate banner priority above trust status
        assertEquals(
            "CREDENTIAL REVOKED",
            resolveOpenId4VpBannerStyle(
                result = verifiedResult,
                dynamicTrustResults = mapOf("0-cred-1" to prodTrust),
                revocationStates = mapOf(
                    "0-cred-1" to LiveRevocationCheckState(
                        result = RevocationCheckResult(RevocationCheckState.INVALID, isTrusted = true),
                    )
                ),
                hasTrustedIssuers = true,
                trustEvalReady = true,
            ).label,
        )
        assertEquals(
            "CREDENTIAL SUSPENDED",
            resolveOpenId4VpBannerStyle(
                result = verifiedResult,
                dynamicTrustResults = mapOf("0-cred-1" to prodTrust),
                revocationStates = mapOf(
                    "0-cred-1" to LiveRevocationCheckState(
                        result = RevocationCheckResult(RevocationCheckState.SUSPENDED, isTrusted = true),
                    )
                ),
                hasTrustedIssuers = true,
                trustEvalReady = true,
            ).label,
        )
    }

    @Test
    fun revocationArtifactStoreClassificationDiagnosticsAndDisplayCollection() = runTest {
        val fix = buildMdlFixture()
        val dsCert = fix.dsKey.certChain.certificates.first()
        val listCreation = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
        val aggUri = "https://issuer.example/aggregation"
        val cwtStatusUri = "https://issuer.example/status/mdl.cwt"
        val jwtStatusUri = "https://issuer.example/status/sdjwt.jwt"
        val idListUri = "https://issuer.example/idlist/mdl.cwt"
        val revokedId = ByteString(0x0A, 0x0B, 0x0C, 0x0D)

        val cwtStatusBytes = StatusList.Builder(2).apply {
            addStatus(0, 0)
            addStatus(1, 1)
        }.build().compress(aggregationUri = aggUri).serializeAsCwt(fix.dsKey, cwtStatusUri)
        val jwtStatusBytes = StatusList.Builder(2).apply {
            addStatus(0, 2)
        }.build().compress(aggregationUri = aggUri).serializeAsJwt(fix.dsKey, jwtStatusUri).encodeToByteString()
        val idListBytes = IdentifierList(
            identifiers = setOf(revokedId),
            creationTime = listCreation,
            expirationTime = listCreation + 2.hours,
            aggregationUri = aggUri,
        ).serializeAsCwt(fix.dsKey, idListUri)
        val manifestBytes = """{"status_lists":["$cwtStatusUri","$jwtStatusUri","$idListUri"]}""".encodeToByteString()

        var tick = listCreation
        val store = RevocationArtifactStore(maxEntries = 3, nowProvider = { tick })

        // 1. 200 OK followed by 304 Not Modified preserves bodyBytes/contentType/kind and refreshes etag/timestamp
        val firstFetch = store.record(
            uri = cwtStatusUri,
            acceptHeader = "application/statuslist+cwt",
            response = RevocationProxyFetchResponse(
                status = 200,
                contentType = "application/statuslist+cwt",
                etag = "\"etag-1\"",
                lastModified = "Mon, 01 Dec 2026 00:00:00 GMT",
                bodyBase64 = cwtStatusBytes.toBase64(),
            ),
            decodedBody = cwtStatusBytes,
        )
        assertEquals(RevocationArtifactKind.STATUS_LIST_CWT, firstFetch.kind)
        assertFalse(firstFetch.wasNotModified)
        assertEquals(cwtStatusBytes.size, firstFetch.totalByteCount)

        tick = listCreation + 30.seconds
        val notModifiedAfter200 = store.record(
            uri = cwtStatusUri,
            acceptHeader = "application/statuslist+cwt",
            response = RevocationProxyFetchResponse(
                status = 304,
                etag = "\"etag-2\"",
            ),
            decodedBody = ByteString(),
        )
        assertEquals(304, notModifiedAfter200.statusCode)
        assertTrue(notModifiedAfter200.wasNotModified)
        assertEquals(RevocationArtifactKind.STATUS_LIST_CWT, notModifiedAfter200.kind)
        assertEquals("application/statuslist+cwt", notModifiedAfter200.responseContentType)
        assertEquals("\"etag-2\"", notModifiedAfter200.etag)
        assertEquals("Mon, 01 Dec 2026 00:00:00 GMT", notModifiedAfter200.lastModified)
        assertEquals(cwtStatusBytes, notModifiedAfter200.bodyBytes)
        assertEquals(tick, notModifiedAfter200.fetchedAt)

        // 2. 304 without prior cached entry records empty body with actionable Bypass Cache warning
        val uncached304 = store.record(
            uri = "https://issuer.example/status/uncached-304",
            acceptHeader = "application/statuslist+cwt",
            response = RevocationProxyFetchResponse(status = 304),
            decodedBody = ByteString(),
        )
        assertTrue(uncached304.wasNotModified)
        assertEquals(0, uncached304.bodyBytes.size)
        val diag304 = decodeRevocationArtifactDiagnostic(uncached304)
        assertTrue(diag304.warningMessage.orEmpty().contains("Bypass Cache"))

        // 3. HTTP 404 error JSON body must remain UNKNOWN (never AGGREGATION_MANIFEST)
        val errJson = """{"status_lists":["https://ignored.example/x"],"error":"not found"}""".encodeToByteString()
        val errArtifact = store.record(
            uri = "https://issuer.example/status/missing",
            acceptHeader = "application/json",
            response = RevocationProxyFetchResponse(
                status = 404,
                contentType = "application/json",
                bodyBase64 = errJson.toBase64(),
            ),
            decodedBody = errJson,
        )
        assertEquals(RevocationArtifactKind.UNKNOWN, errArtifact.kind)

        // 4. LRU eviction with maxEntries = 3: touching cwtStatusUri before 4th insert keeps cwtStatusUri
        store.record(
            uri = cwtStatusUri,
            acceptHeader = "application/statuslist+cwt",
            response = RevocationProxyFetchResponse(
                status = 200,
                contentType = "application/statuslist+cwt",
                bodyBase64 = cwtStatusBytes.toBase64(),
            ),
            decodedBody = cwtStatusBytes,
        )
        store.record(
            uri = jwtStatusUri,
            acceptHeader = "application/statuslist+jwt",
            response = RevocationProxyFetchResponse(
                status = 200,
                contentType = "application/statuslist+jwt",
                bodyBase64 = jwtStatusBytes.toBase64(),
            ),
            decodedBody = jwtStatusBytes,
        )
        assertNull(store.get("https://issuer.example/status/uncached-304"))
        assertNotNull(store.get(cwtStatusUri))
        assertNotNull(store.get(jwtStatusUri))
        assertEquals(3, store.snapshot().size)

        // 5. Generic application/octet-stream classification & > 2 MiB truncation guard
        assertEquals(
            RevocationArtifactKind.IDENTIFIER_LIST_CWT,
            classifyRevocationArtifact("application/octet-stream", null, idListBytes),
        )
        assertEquals(
            RevocationArtifactKind.STATUS_LIST_CWT,
            classifyRevocationArtifact("application/octet-stream", null, cwtStatusBytes),
        )
        assertEquals(
            RevocationArtifactKind.STATUS_LIST_JWT,
            classifyRevocationArtifact("text/plain", null, jwtStatusBytes),
        )
        assertEquals(
            RevocationArtifactKind.AGGREGATION_MANIFEST,
            classifyRevocationArtifact("text/plain", null, manifestBytes),
        )
        val hugeBytes = ByteString(ByteArray(MAX_REVOCATION_ARTIFACT_BYTES + 128) { 0x41 })
        val truncatedArtifact = store.record(
            uri = "https://issuer.example/huge",
            acceptHeader = "application/statuslist+cwt",
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/statuslist+cwt"),
            decodedBody = hugeBytes,
        )
        assertTrue(truncatedArtifact.bodyTruncated)
        assertEquals(MAX_REVOCATION_ARTIFACT_BYTES, truncatedArtifact.bodyBytes.size)
        assertEquals(MAX_REVOCATION_ARTIFACT_BYTES + 128, truncatedArtifact.totalByteCount)
        assertTrue(
            decodeRevocationArtifactDiagnostic(truncatedArtifact).warningMessage.orEmpty().contains("2 MiB"),
        )
        store.clear()
        assertTrue(store.snapshot().isEmpty())

        // 6. Diagnostic decoding for StatusList CWT, IdentifierList CWT, StatusList JWT, Manifest, Embedded Cert,
        // oversized CWT (>256 KiB), and malformed payloads
        val storeFull = RevocationArtifactStore(maxEntries = 16, nowProvider = { tick })
        val cwtArt = storeFull.record(
            uri = cwtStatusUri,
            acceptHeader = null,
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/statuslist+cwt"),
            decodedBody = cwtStatusBytes,
        )
        val cwtDiag = decodeRevocationArtifactDiagnostic(cwtArt)
        assertTrue(cwtDiag.isCborDiagnostic)
        assertTrue(cwtDiag.summaryLines.any { it.contains("COSE typ: application/statuslist+cwt") })
        assertTrue(cwtDiag.summaryLines.any { it.contains("status_list: bits=2") })
        assertTrue(cwtDiag.summaryLines.any { it.contains("aggregation_uri: $aggUri") })
        assertTrue(cwtDiag.diagnosticText.contains("# CWT Claims Payload (decoded)"))
        assertTrue(cwtDiag.diagnosticText.contains("# Full COSE_Sign1 Envelope"))
        assertNotNull(cwtDiag.signerCertChain)
        assertEquals(dsCert, cwtDiag.signerCertChain!!.certificates.first())

        val idArt = storeFull.record(
            uri = idListUri,
            acceptHeader = null,
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/identifierlist+cwt"),
            decodedBody = idListBytes,
        )
        val idDiag = decodeRevocationArtifactDiagnostic(idArt)
        assertTrue(idDiag.isCborDiagnostic)
        assertTrue(idDiag.summaryLines.any { it.contains("identifier_list: 1 revoked identifier(s)") })
        assertTrue(idDiag.summaryLines.any { it.contains("aggregation_uri: $aggUri") })
        assertNotNull(idDiag.signerCertChain)

        val jwtArt = storeFull.record(
            uri = jwtStatusUri,
            acceptHeader = null,
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/statuslist+jwt"),
            decodedBody = jwtStatusBytes,
        )
        val jwtDiag = decodeRevocationArtifactDiagnostic(jwtArt)
        assertFalse(jwtDiag.isCborDiagnostic)
        assertTrue(jwtDiag.summaryLines.any { it.contains("typ: statuslist+jwt") })
        assertTrue(jwtDiag.summaryLines.any { it.contains("status_list: bits=2") })
        assertTrue(jwtDiag.diagnosticText.contains("// JWT Protected Header"))
        assertTrue(jwtDiag.diagnosticText.contains("// JWT Claims Payload"))
        assertNotNull(jwtDiag.signerCertChain)
        assertEquals(dsCert, jwtDiag.signerCertChain!!.certificates.first())

        val aggArt = storeFull.record(
            uri = aggUri,
            acceptHeader = "application/json",
            response = RevocationProxyFetchResponse(status = 200, contentType = "application/json"),
            decodedBody = manifestBytes,
        )
        val aggDiag = decodeRevocationArtifactDiagnostic(aggArt)
        assertTrue(aggDiag.summaryLines.any { it == "Advertised lists: 3" })
        assertTrue(aggDiag.diagnosticText.contains(idListUri))

        val oversizedCborArt = RevocationFetchedArtifact(
            uri = "https://issuer.example/oversized.cwt",
            statusCode = 200,
            responseContentType = "application/statuslist+cwt",
            bodyBytes = ByteString(ByteArray(MAX_REVOCATION_DIAGNOSTIC_CBOR_BYTES + 1) { 0x01 }),
            fetchedAt = tick,
            kind = RevocationArtifactKind.STATUS_LIST_CWT,
        )
        assertTrue(
            decodeRevocationArtifactDiagnostic(oversizedCborArt).warningMessage.orEmpty().contains("256 KiB"),
        )
        val badCborArt = RevocationFetchedArtifact(
            uri = "https://issuer.example/bad.cwt",
            statusCode = 200,
            responseContentType = "application/statuslist+cwt",
            bodyBytes = ByteString(0xFF.toByte(), 0xFE.toByte()),
            fetchedAt = tick,
            kind = RevocationArtifactKind.STATUS_LIST_CWT,
        )
        assertTrue(
            decodeRevocationArtifactDiagnostic(badCborArt).warningMessage.orEmpty().contains("Failed to decode CBOR/CWT"),
        )

        // 7. collectRevocationArtifactsForDisplay deduplication, embedded cert synthesis, and distinct uncaptured notices
        val col = collectRevocationArtifactsForDisplay(
            references = listOf(
                RevocationArtifactReference(
                    sourceLabel = "Doc #1",
                    statusUri = cwtStatusUri,
                    aggregationUri = aggUri,
                    prefetchedListUris = listOf("https://issuer.example/prefetched-missing"),
                    embeddedCertificate = dsCert,
                    liveState = LiveRevocationCheckState(
                        result = RevocationCheckResult(RevocationCheckState.VALID, isTrusted = true, aggregationUri = aggUri),
                        aggregationResult = RevocationAggregationResult(aggregationUri = aggUri, listUris = listOf("https://issuer.example/prefetched-missing")),
                    ),
                ),
                RevocationArtifactReference(
                    sourceLabel = "Doc #2",
                    statusUri = cwtStatusUri, // shared with Doc #1
                    aggregationUri = "https://issuer.example/agg-not-prefetched",
                    liveState = LiveRevocationCheckState(
                        result = RevocationCheckResult(RevocationCheckState.VALID, isTrusted = true),
                    ),
                ),
                RevocationArtifactReference(
                    sourceLabel = "Doc #3",
                    statusUri = "https://issuer.example/cached-before-capture",
                    liveState = LiveRevocationCheckState(
                        result = RevocationCheckResult(RevocationCheckState.VALID, isTrusted = true),
                    ),
                ),
                RevocationArtifactReference(
                    sourceLabel = "Doc #4",
                    statusUri = "https://issuer.example/in-progress",
                    liveState = LiveRevocationCheckState(isLoading = true, result = null),
                ),
            ),
            store = storeFull,
        )
        val cwtItem = col.items.firstOrNull { it.artifact.uri == cwtStatusUri }
        assertNotNull(cwtItem)
        assertEquals(listOf("Doc #1", "Doc #2"), cwtItem.referencedBy)
        assertTrue(col.items.any { it.artifact.kind == RevocationArtifactKind.EMBEDDED_CERTIFICATE && it.artifact.embeddedCert == dsCert })

        val noticeByUri = col.uncapturedUris.associateBy { it.uri }
        assertTrue(noticeByUri["https://issuer.example/cached-before-capture"]!!.reason.contains("Bypass Cache"))
        assertTrue(noticeByUri["https://issuer.example/in-progress"]!!.reason.contains("in progress or failed"))
        assertTrue(noticeByUri["https://issuer.example/agg-not-prefetched"]!!.reason.contains("Prefetch Aggregated Lists"))
        assertTrue(noticeByUri["https://issuer.example/prefetched-missing"]!!.reason.contains("during prefetch"))

        // 8. RevocationStatus.Combined exposes both URIs and embedded certificates for display/collection.
        val combinedStatusUri = "https://issuer.example/status/combined"
        val combinedIdUri = "https://issuer.example/idlist/combined"
        val combined = RevocationStatus.Combined(
            statusList = RevocationStatus.StatusList(idx = 3, uri = combinedStatusUri, certificate = dsCert),
            identifierList = RevocationStatus.IdentifierList(id = ByteString(1, 2, 3, 4), uri = combinedIdUri, certificate = dsCert),
        )
        assertEquals(listOf(combinedStatusUri, combinedIdUri), revocationStatusUris(combined))
        assertEquals(listOf(dsCert, dsCert), revocationStatusEmbeddedCerts(combined))
        val combinedCol = collectRevocationArtifactsForDisplay(
            references = listOf(
                RevocationArtifactReference(
                    sourceLabel = "Combined Doc",
                    statusUri = combinedStatusUri,
                    additionalStatusUris = listOf(combinedIdUri),
                    embeddedCertificate = dsCert,
                    additionalEmbeddedCertificates = listOf(dsCert),
                    liveState = LiveRevocationCheckState(
                        result = RevocationCheckResult(RevocationCheckState.VALID, isTrusted = true),
                    ),
                ),
            ),
            store = storeFull,
        )
        val combinedMissing = combinedCol.uncapturedUris.map { it.uri }.toSet()
        assertTrue(combinedStatusUri in combinedMissing, "Expected status URI tracked in uncaptured list")
        assertTrue(combinedIdUri in combinedMissing, "Expected identifier-list URI tracked in uncaptured list")
    }

    @Test
    fun useCasePurposeHintsValidationSummaryAndRoundTrip() = runTest {
        val docTypeRepo = DocumentTypeRepository().apply { addDocumentType(DrivingLicense.getDocumentType()) }

        // 1. Preset toggle helper preserves custom controller IDs and toggles ISO preset cleanly
        val customHint = PurposeHintConfig("com.example.verifier", 7)
        val afterEnable = toggleIsoPurposeHint(listOf(customHint), 2)
        assertEquals(
            listOf(PurposeHintConfig(ISO_18013_PURPOSE_CONTROLLER_ID, 2), customHint),
            afterEnable,
        )
        val afterSwitch = toggleIsoPurposeHint(afterEnable, 3)
        assertEquals(
            listOf(PurposeHintConfig(ISO_18013_PURPOSE_CONTROLLER_ID, 3), customHint),
            afterSwitch,
        )
        val afterToggleOff = toggleIsoPurposeHint(afterSwitch, 3)
        assertEquals(listOf(customHint), afterToggleOff)

        // 2. Describe and duplicate detection
        assertEquals(
            "Driving Privileges (org.iso.jtc1.sc17:2)",
            describePurposeHint(ISO_18013_PURPOSE_CONTROLLER_ID, 2),
        )
        assertEquals(
            "org.iso.jtc1.sc17:99",
            describePurposeHint(ISO_18013_PURPOSE_CONTROLLER_ID, 99),
        )
        assertEquals(
            setOf("org.iso.jtc1.sc17"),
            findDuplicatePurposeHintControllerIds(
                listOf(
                    PurposeHintConfig(" org.iso.jtc1.sc17 ", 1),
                    PurposeHintConfig("org.iso.jtc1.sc17", 2),
                    PurposeHintConfig("com.example.a", 4),
                )
            ),
        )

        // 3. Build + CBOR round-trip + Summary formatting
        val baseConfig = DeviceRequestConfig(
            title = "Purpose Hints Roundtrip",
            versionMode = "1.1",
            docRequests = listOf(
                DocRequestConfig(
                    docType = DrivingLicense.MDL_DOCTYPE,
                    namespaces = listOf(
                        NamespaceConfig(
                            name = DrivingLicense.MDL_NAMESPACE,
                            elements = listOf(DataElementConfig("family_name", false)),
                        )
                    ),
                )
            ),
            deviceRequestInfoEnabled = true,
            useCases = listOf(
                UseCaseConfig(
                    mandatory = true,
                    documentSets = listOf(DocumentSetConfig(listOf(0))),
                    purposeHints = listOf(
                        PurposeHintConfig(" org.iso.jtc1.sc17 ", 2),
                        PurposeHintConfig("com.example.verifier", 9),
                    ),
                )
            ),
            readerAuthAllKeyRefs = emptyList(),
        )
        assertTrue(formatPurposeHintsSummaryText(baseConfig).contains("Driving Privileges (org.iso.jtc1.sc17:2)"))
        assertTrue(formatPurposeHintsSummaryText(baseConfig).contains("com.example.verifier:9"))
        assertEquals("None", formatPurposeHintsSummaryText(baseConfig.copy(versionMode = "1.0")))
        assertEquals("None", formatPurposeHintsSummaryText(baseConfig.copy(deviceRequestInfoEnabled = false)))

        val st = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(ByteString(1, 2, 3)) }
        val built = buildSignedDeviceRequest(
            config = baseConfig,
            sessionTranscript = st,
            allZkSpecs = emptyList(),
            resolveSigningKey = { error("unsigned") },
        )
        try {
            val parsed = DeviceRequest.fromDataItem(built.deviceRequest.toDataItem())
            val cborHints = parsed.deviceRequestInfo?.useCases?.single()?.purposeHints
            assertEquals(
                mapOf("org.iso.jtc1.sc17" to 2, "com.example.verifier" to 9),
                cborHints,
            )
            val roundTripped = configFromDeviceRequest(parsed, "Roundtrip", docTypeRepo, null)
            assertEquals(
                listOf(
                    PurposeHintConfig("org.iso.jtc1.sc17", 2),
                    PurposeHintConfig("com.example.verifier", 9),
                ),
                roundTripped.useCases.single().purposeHints,
            )
        } finally {
            built.docEncryptionPrivateKeys.values.forEach { runCatching { it.close() } }
        }

        // 4. Duplicate controllerId rejection (including trimmed duplicates)
        assertFailsWith<IllegalArgumentException> {
            buildDeviceRequestInfoFromConfig(
                baseConfig.copy(
                    useCases = listOf(
                        UseCaseConfig(
                            mandatory = true,
                            documentSets = listOf(DocumentSetConfig(listOf(0))),
                            purposeHints = listOf(
                                PurposeHintConfig("org.iso.jtc1.sc17", 1),
                                PurposeHintConfig(" org.iso.jtc1.sc17 ", 3),
                            ),
                        )
                    )
                )
            )
        }

        // 5. JSON template round-trip + max 16 purposeHints bound
        val templateJson = deviceRequestConfigToJsonString(baseConfig)
        val imported = deviceRequestConfigFromJsonString(templateJson)
        assertEquals(baseConfig.useCases.single().purposeHints, imported.useCases.single().purposeHints)

        val oversizedHintsConfig = baseConfig.copy(
            useCases = listOf(
                UseCaseConfig(
                    mandatory = true,
                    documentSets = listOf(DocumentSetConfig(listOf(0))),
                    purposeHints = (1..17).map { PurposeHintConfig("com.example.h$it", it) },
                )
            )
        )
        val oversizedJson = deviceRequestConfigToJsonString(oversizedHintsConfig)
        assertFailsWith<IllegalArgumentException> {
            deviceRequestConfigFromJsonString(oversizedJson)
        }
    }
}
