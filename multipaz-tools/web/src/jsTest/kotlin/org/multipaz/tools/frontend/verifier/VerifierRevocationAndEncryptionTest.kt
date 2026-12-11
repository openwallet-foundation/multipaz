@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
)

package org.multipaz.tools.frontend.verifier

import io.ktor.client.HttpClient
import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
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
        mdlCred.certify(ByteString(issuerData))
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

        val st = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }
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
        val nonceHex = Crypto.secureRandom.nextBytes(16).toHex()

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
            assertEquals(nonceHex, parsedEnc.nonce?.toByteArray()?.toHex())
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
        val st = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(9, 8, 7)) }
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

        val revokedId = ByteString(byteArrayOf(0x0A, 0x0B, 0x0C, 0x0D))
        val cwtStatusBytes = StatusList.Builder(2).apply {
            addStatus(0, 0)
            addStatus(1, 1)
            addStatus(2, 2)
        }.build().compress(aggregationUri = aggUri).serializeAsCwt(fix.dsKey, cwtStatusUri)
        val jwtStatusBytes = StatusList.Builder(2).apply {
            addStatus(0, 2)
        }.build().compress(aggregationUri = aggUri).serializeAsJwt(fix.dsKey, jwtStatusUri).encodeToByteArray()
        val idListBytes = IdentifierList(
            identifiers = setOf(revokedId),
            creationTime = listCreation,
            expirationTime = listCreation + 2.hours,
            aggregationUri = aggUri,
        ).serializeAsCwt(fix.dsKey, idListUri)
        val manifestJson = """{"status_lists":["$cwtStatusUri","$jwtStatusUri","$idListUri"]}""".encodeToByteArray()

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
}
