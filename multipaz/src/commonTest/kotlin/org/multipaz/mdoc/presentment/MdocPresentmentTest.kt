package org.multipaz.mdoc.presentment

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.toDataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.crypto.buildX509Cert
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.EUPersonalID
import org.multipaz.documenttype.knowntypes.SampleData
import org.multipaz.mdoc.request.DeviceRequestInfo
import org.multipaz.mdoc.request.DocRequestInfo
import org.multipaz.mdoc.request.DocumentSet
import org.multipaz.mdoc.request.EncryptionParameters
import org.multipaz.mdoc.request.UseCase
import org.multipaz.mdoc.request.ZkRequest
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.Iso18015ResponseException
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkDocumentData
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.openid.OpenID4VP
import org.multipaz.presentment.DocumentStoreTestHarness
import org.multipaz.presentment.PresentmentData
import org.multipaz.presentment.PresentmentSelection
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.mdocPresentment
import org.multipaz.presentment.mdocPresentmentGenerateResponse
import org.multipaz.presentment.mdocPresentmentObtainConsent
import org.multipaz.presentment.prettyPrint
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.request.RequestedClaim
import org.multipaz.sdjwt.SdJwtKb
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import org.multipaz.util.truncateToWholeSeconds
import org.multipaz.util.zlibInflate
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Instant

class MdocPresentmentTest {

    @Test
    fun testClearNamesAndEncryptedPortrait() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harness.provisionStandardDocuments()

        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }

        val encryptionKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now()
        val encryptionKeyCertification = buildX509Cert(
            publicKey = encryptionKey.publicKey,
            signingKey = AsymmetricKey.anonymous(encryptionKey, encryptionKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Encrypted Document Receiver"),
            issuer = X500Name.fromName("CN=Encrypted Document Receiver"),
            validFrom = (now - 1.hours).truncateToWholeSeconds(),
            validUntil = (now + 1.hours).truncateToWholeSeconds()
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }
        harness.readerTrustManager.addX509Cert(
            certificate = encryptionKeyCertification,
            metadata = TrustMetadata(
                displayName = "Encrypted Document Receiver"
            )
        )
        val encryptionParameters = EncryptionParameters.fromValues(
            recipientPublicKey = encryptionKey.publicKey,
            recipientCertificates = listOf(X509CertChain(listOf(encryptionKeyCertification)))
        )

        val deviceRequest = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = DeviceRequestInfo.fromValues(useCases = listOf(UseCase(
                mandatory = true,
                documentSets = listOf(DocumentSet(docRequestIds = listOf(0, 1))),
                purposeHints = mapOf()
            )))
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(
                    DrivingLicense.MDL_NAMESPACE to mapOf(
                        "given_name" to false,
                        "family_name" to false
                    )
                )
            )
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(
                    DrivingLicense.MDL_NAMESPACE to mapOf(
                        "portrait" to false,
                    )
                ),
                docRequestInfo = DocRequestInfo(
                    docResponseEncryption = encryptionParameters
                )
            )
        }
        val (dr, _) = mdocPresentment(
            deviceRequest = deviceRequest,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = harness.presentmentSource,
            keyAgreementPossible = listOf(),
            requesterAppId = null,
            requesterOrigin = "https://verifier.example.com",
            preselectedDocuments = listOf(),
            onWaitingForUserInput = {},
            onDocumentsInFocus = {}
        )

        dr.verify(sessionTranscript = sessionTranscript)
        assertEquals(1, dr.documents.size)
        assertEquals(1, dr.documents[0].issuerNamespaces.data.size)
        assertEquals(2, dr.documents[0].issuerNamespaces.data[DrivingLicense.MDL_NAMESPACE]!!.size)
        assertEquals(
            "Erika",
            dr.documents[0].issuerNamespaces.data[DrivingLicense.MDL_NAMESPACE]!!["given_name"]!!.dataElementValue.asTstr
        )
        assertEquals(
            "Mustermann",
            dr.documents[0].issuerNamespaces.data[DrivingLicense.MDL_NAMESPACE]!!["family_name"]!!.dataElementValue.asTstr
        )

        assertEquals(1, dr.encryptedDocuments.size)
        val decryptedDocuments = dr.encryptedDocuments[0].decrypt(
            recipientPrivateKey = AsymmetricKey.AnonymousExplicit(encryptionKey, Algorithm.ECDH_P256),
            encryptionParameters = encryptionParameters,
            sessionTranscript = sessionTranscript
        )
        assertEquals(1, decryptedDocuments.documents.size)
        assertEquals(1, decryptedDocuments.documents[0].issuerNamespaces.data.size)
        assertEquals(1, decryptedDocuments.documents[0].issuerNamespaces.data[DrivingLicense.MDL_NAMESPACE]!!.size)
        assertContentEquals(
            SampleData.PORTRAIT_BASE64URL.fromBase64Url(),
            decryptedDocuments.documents[0].issuerNamespaces.data[DrivingLicense.MDL_NAMESPACE]!!["portrait"]!!.dataElementValue.asBstr
        )

        // Check that PresentmentData includes the Encrypted Receiver...
        val cd = deviceRequest.execute(
            presentmentSource = harness.presentmentSource,
        )
        assertEquals(
            """
                useCases:
                  useCase:
                    optional: false
                      solution:
                        credential:
                          encryptionRequested: false
                          encryptionTargetTrustMetadata:
                            displayName: null
                          match:
                            credential:
                              type: KeyBoundMdocCredential
                              docId: mDL
                              claims:
                                claim:
                                  nameSpace: org.iso.18013.5.1
                                  dataElement: given_name
                                  displayName: Given names
                                  value: Erika
                                claim:
                                  nameSpace: org.iso.18013.5.1
                                  dataElement: family_name
                                  displayName: Family name
                                  value: Mustermann
                        credential:
                          encryptionRequested: true
                          encryptionTargetTrustMetadata:
                            displayName: Encrypted Document Receiver
                          match:
                            credential:
                              type: KeyBoundMdocCredential
                              docId: mDL
                              claims:
                                claim:
                                  nameSpace: org.iso.18013.5.1
                                  dataElement: portrait
                                  displayName: Photo of holder
                                  value: Image (5318 bytes)
            """.trimIndent().trim(),
            cd.prettyPrint().trim()
        )
    }

    enum class ReaderAuthType {
        NONE,
        READER_AUTH,
        READER_AUTH_ALL,
        READER_AUTH_AND_READER_AUTH_ALL
    }

    @Test fun testSdJwtVcWithoutReaderAuth() = runTest { testSdJwtVc(ReaderAuthType.NONE) }
    @Test fun testSdJwtVcWithReaderAuth() = runTest { testSdJwtVc(ReaderAuthType.READER_AUTH) }
    @Test fun testSdJwtVcWithReaderAuthAll() = runTest { testSdJwtVc(ReaderAuthType.READER_AUTH_ALL) }
    @Test fun testSdJwtVcWithReaderAuthAndReaderAuthAll() = runTest { testSdJwtVc(ReaderAuthType.READER_AUTH_AND_READER_AUTH_ALL) }

    suspend fun testSdJwtVc(readerAuthType: ReaderAuthType) {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harness.provisionStandardDocuments()

        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }

        val readerKeyPrivate = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = harness.readerRootKey,
            readerKey = readerKeyPrivate.publicKey,
            subject = X500Name.fromName("CN=Reader Key"),
            dnsName = null,
            serial = ASN1Integer.fromRandom(128),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            extensions = emptyList()
        )
        val readerKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(readerCert) + harness.readerRootKey.certChain.certificates),
            privateKey = readerKeyPrivate
        )

        val singleDocRequestInfo = DeviceRequestInfo.fromValues(
            useCases = listOf(
                UseCase(
                    mandatory = true,
                    documentSets = listOf(DocumentSet(listOf(0))),
                    purposeHints = emptyMap()
                )
            )
        )
        val deviceRequest = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = singleDocRequestInfo,
        ) {
            addDocRequest(
                docType = EUPersonalID.EUPID_VCT,
                nameSpaces = mapOf(
                    "_" to mapOf(
                        "sdjwtvc_given_name" to false,
                        "sdjwtvc_family_name" to false
                    )
                ),
                docRequestInfo = DocRequestInfo(
                    docFormat = "dc+sd-jwt",
                    dataElementIdentifierMapping = mapOf(
                        "sdjwtvc_given_name" to buildJsonArray { add("given_name") },
                        "sdjwtvc_family_name" to buildJsonArray { add("family_name") },
                    )
                ),
                readerKey =
                    if (readerAuthType == ReaderAuthType.READER_AUTH || readerAuthType == ReaderAuthType.READER_AUTH_AND_READER_AUTH_ALL) {
                        readerKey
                    } else {
                        null
                    }
            )
            if (readerAuthType == ReaderAuthType.READER_AUTH_ALL || readerAuthType == ReaderAuthType.READER_AUTH_AND_READER_AUTH_ALL) {
                addReaderAuthAll(readerKey)
            }
        }
        val creationTime = Clock.System.now()
        val (dr, _) = mdocPresentment(
            deviceRequest = deviceRequest,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = harness.presentmentSource,
            keyAgreementPossible = listOf(),
            requesterAppId = null,
            requesterOrigin = "https://verifier.example.com",
            creationTime = creationTime,
            preselectedDocuments = listOf(),
            onWaitingForUserInput = {},
            onDocumentsInFocus = {}
        )

        dr.verify(
            sessionTranscript = sessionTranscript,
            deviceRequest = deviceRequest,
        )
        // Per ISO/IEC 18013-5 Second Edition Annex H.2, both `nonce` and `aud` in the Key Binding
        // JWT are `base64url(SHA-256(SessionTranscriptBytes))`, so verifying against the same
        // SessionTranscript succeeds without `deviceRequest` and fails on a different transcript.
        dr.verify(sessionTranscript = sessionTranscript)
        assertFailsWith<IllegalStateException> {
            dr.verify(
                sessionTranscript = buildCborArray {
                    add(Simple.NULL)
                    add(Simple.NULL)
                    add(byteArrayOf(9, 9, 9))
                }
            )
        }
        assertEquals(0, dr.documents.size)

        assertEquals(1, dr.otherDocuments.size)
        assertEquals("dc+sd-jwt", dr.otherDocuments[0].docFormat)
        val decompressedData = dr.otherDocuments[0].data.toByteArray().zlibInflate()
        val sdJwtKb = SdJwtKb.fromCompactSerialization(decompressedData.decodeToString())
        val sessionTranscriptBytes = Tagged(
            tagNumber = Tagged.ENCODED_CBOR,
            taggedItem = Bstr(Cbor.encode(sessionTranscript))
        )
        val expectedNonce = Crypto.digest(Algorithm.SHA256, Cbor.encode(sessionTranscriptBytes)).toBase64Url()

        val processedPayload = sdJwtKb.verify(
            issuerKey = harness.dsKey.publicKey,
            checkNonce = { nonce ->
                expectedNonce == nonce
            },
            checkAudience = { aud ->
                expectedNonce == aud
            },
            checkCreationTime = { creationTimeInSdJwtKb ->
                (creationTimeInSdJwtKb - creationTime).absoluteValue.inWholeSeconds < 5
            }
        )
        assertEquals("Erika", processedPayload["given_name"]?.jsonPrimitive?.content)
        assertEquals("Mustermann", processedPayload["family_name"]?.jsonPrimitive?.content)
        assertNull(processedPayload["portrait"]?.jsonPrimitive?.content)
    }

    @Test
    fun testObtainConsentAndGenerateResponse() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harness.provisionStandardDocuments()

        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }
        val deviceRequest = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = null
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(
                    DrivingLicense.MDL_NAMESPACE to mapOf(
                        "given_name" to false,
                        "family_name" to false
                    )
                )
            )
        }

        val selection = mdocPresentmentObtainConsent(
            deviceRequest = deviceRequest,
            source = harness.presentmentSource,
            keyAgreementPossible = listOf(),
            requesterAppId = null,
            requesterOrigin = "https://verifier.example.com"
        )

        val mdocResponse = mdocPresentmentGenerateResponse(
            selection = selection,
            deviceRequest = deviceRequest,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = harness.presentmentSource,
            requesterAppId = null,
            requesterOrigin = "https://verifier.example.com"
        )

        val dr = mdocResponse.deviceResponse
        dr.verify(sessionTranscript = sessionTranscript)
        assertEquals(1, dr.documents.size)
        assertEquals(
            "Erika",
            dr.documents[0].issuerNamespaces.data[DrivingLicense.MDL_NAMESPACE]!!["given_name"]!!.dataElementValue.asTstr
        )
    }

    @Test
    fun testZkSpecSelectionPrefersHighestVersionAcrossMdocAndOpenId4Vp() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harness.provisionStandardDocuments()

        val v6Spec = ZkSystemSpec(id = "mock_v6", system = "mock_zk").apply {
            addParam("version", 6)
            addParam("num_attributes", 1)
        }
        val v7Spec = ZkSystemSpec(id = "mock_v7", system = "mock_zk").apply {
            addParam("version", 7)
            addParam("num_attributes", 1)
        }
        val mockZkSystem = object : ZkSystem {
            override val name = "mock_zk"
            override val systemSpecs = listOf(v7Spec, v6Spec)

            override fun generateProof(
                zkSystemSpec: ZkSystemSpec,
                document: MdocDocument,
                sessionTranscript: DataItem,
                timestamp: Instant,
            ): ZkDocument = ZkDocument(
                documentData = ZkDocumentData(
                    zkSystemSpecId = zkSystemSpec.id,
                    docType = document.docType,
                    timestamp = timestamp.truncateToWholeSeconds(),
                    issuerSigned = document.issuerNamespaces.data.mapValues { (_, items) ->
                        items.mapValues { (_, item) -> item.dataElementValue }
                    },
                    deviceSigned = emptyMap(),
                    msoX5chain = document.issuerCertChain,
                ),
                proof = ByteString(1, 2, 3),
            )

            override fun verifyProof(
                zkDocument: ZkDocument,
                zkSystemSpec: ZkSystemSpec,
                sessionTranscript: DataItem,
                atTime: Instant,
                maxTimestampDrift: Duration,
            ) {}

            override fun getMatchingSystemSpec(
                zkSystemSpecs: List<ZkSystemSpec>,
                requestedClaims: List<RequestedClaim>,
            ): ZkSystemSpec? = zkSystemSpecs
                .filter {
                    it.system == name &&
                        it.getParam<Long>("num_attributes") == requestedClaims.size.toLong()
                }
                .maxByOrNull { it.getParam<Long>("version") ?: Long.MIN_VALUE }
        }

        val autoConsentSource = SimplePresentmentSource(
            documentStore = harness.documentStore,
            documentTypeRepository = harness.documentTypeRepository,
            zkSystemRepository = ZkSystemRepository().add(mockZkSystem),
            resolveTrustFn = { _ -> null },
            showConsentPromptFn = ::promptModelSilentConsent,
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = listOf("mdoc"),
            domainsMdocKeyAgreement = listOf("mdoc_key_agreement"),
            domainsKeylessMdoc = listOf("mdoc_keyless"),
            domainsKeyBoundSdJwt = listOf("sdjwt"),
            domainsKeylessSdJwt = listOf("sdjwt_keyless"),
        )
        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }

        // ISO 18013-5: requester lists v6 before v7 -> mdocPresentment must select v7.
        val deviceRequest = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(
                        mandatory = true,
                        documentSets = listOf(DocumentSet(docRequestIds = listOf(0))),
                        purposeHints = emptyMap(),
                    )
                )
            ),
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("age_over_18" to false)),
                docRequestInfo = DocRequestInfo(
                    zkRequest = ZkRequest(
                        systemSpecs = listOf(v6Spec, v7Spec),
                        zkRequired = true,
                    )
                ),
            )
        }
        val selection = mdocPresentmentObtainConsent(
            deviceRequest = deviceRequest,
            source = autoConsentSource,
            keyAgreementPossible = emptyList(),
            requesterAppId = null,
            requesterOrigin = "https://verifier.example.com",
        )
        val mdocResponse = mdocPresentmentGenerateResponse(
            selection = selection,
            deviceRequest = deviceRequest,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = autoConsentSource,
            requesterAppId = null,
            requesterOrigin = "https://verifier.example.com",
        )
        assertEquals("mock_v7", mdocResponse.deviceResponse.zkDocuments.single().documentData.zkSystemSpecId)

        // OpenID4VP DCQL: requester lists v6 before v7 -> OpenID4VP.generateResponse must select v7.
        val dcql = Json.parseToJsonElement(
            """
                {
                  "credentials": [{
                    "id": "mdl_zk",
                    "format": "mso_mdoc_zk",
                    "meta": {
                      "doctype_value": "${DrivingLicense.MDL_DOCTYPE}",
                      "zk_system_type": [
                        {"system": "mock_zk", "id": "mock_v6", "version": 6, "num_attributes": 1},
                        {"system": "mock_zk", "id": "mock_v7", "version": 7, "num_attributes": 1}
                      ]
                    },
                    "claims": [
                      {"path": ["${DrivingLicense.MDL_NAMESPACE}", "age_over_18"]}
                    ]
                  }]
                }
            """.trimIndent()
        ).jsonObject
        val openIdRequest = OpenID4VP.generateRequest(
            origin = "https://verifier.example.com",
            nonce = "nonce-zk-v7",
            responseEncryptionKey = null,
            verifierIdentities = emptyList(),
            responseMode = OpenID4VP.ResponseMode.DC_API,
            responseUri = null,
            dcqlQuery = dcql,
        )
        val openIdResponse = OpenID4VP.generateResponse(
            preselectedDocuments = emptyList(),
            source = autoConsentSource,
            appId = null,
            origin = "https://verifier.example.com",
            request = openIdRequest,
            requesterIdentities = emptyList(),
            expectedResponseMode = OpenID4VP.ResponseMode.DC_API,
        )
        val encodedDr = openIdResponse.vpToken["vp_token"]!!.jsonObject["mdl_zk"]!!
            .jsonArray[0].jsonPrimitive.content.fromBase64Url()
        val openIdDr = DeviceResponse.fromDataItem(Cbor.decode(encodedDr))
        assertEquals("mock_v7", openIdDr.zkDocuments.single().documentData.zkSystemSpecId)
    }

    @Test
    fun testDeviceResponseVersionAccordingToExtendedRequestProcessing() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harness.provisionStandardDocuments()

        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }

        // 1. v1.0 request without deviceRequestInfo -> DeviceResponse v1.0, docRequestIds omitted
        val req10 = buildDeviceRequest(sessionTranscript = sessionTranscript, version = "1.0") {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false))
            )
        }
        val resp10 = mdocPresentment(
            deviceRequest = req10,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = harness.presentmentSource,
            keyAgreementPossible = emptyList(),
            requesterAppId = null,
            requesterOrigin = "https://verifier.example.com",
            creationTime = harness.signedAt,
            preselectedDocuments = emptyList(),
            onWaitingForUserInput = {},
            onDocumentsInFocus = {},
        ).deviceResponse
        resp10.verify(sessionTranscript = sessionTranscript, deviceRequest = req10, atTime = harness.signedAt)
        assertEquals("1.0", resp10.version)
        assertNull(resp10.documents.single().docRequestIds)

        // 2. v1.1 request WITH useCases -> extended request processing applied -> DeviceResponse v1.1 & docRequestIds set;
        //    verifier also accepts a "1.0" DeviceResponse to a "1.1" DeviceRequest (Clause 9.3.2).
        val reqWithUseCases = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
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
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false))
            )
        }
        val respWithUseCases = mdocPresentment(
            deviceRequest = reqWithUseCases,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = harness.presentmentSource,
            keyAgreementPossible = emptyList(),
            requesterAppId = null,
            requesterOrigin = "https://verifier.example.com",
            creationTime = harness.signedAt,
            preselectedDocuments = emptyList(),
            onWaitingForUserInput = {},
            onDocumentsInFocus = {},
        ).deviceResponse
        respWithUseCases.verify(
            sessionTranscript = sessionTranscript,
            deviceRequest = reqWithUseCases,
            atTime = harness.signedAt,
        )
        assertEquals("1.1", respWithUseCases.version)
        assertEquals(listOf(0), respWithUseCases.documents.single().docRequestIds)

        // Verifier accepts a "1.0" DeviceResponse (e.g., produced when extended processing is omitted) against v1.1 request.
        val v10ResponseForV11Request = DeviceResponse.fromDataItem(resp10.toDataItem())
        v10ResponseForV11Request.verify(
            sessionTranscript = sessionTranscript,
            deviceRequest = reqWithUseCases,
            atTime = harness.signedAt,
        )
    }

    @Test
    fun testMatchSameDocumentsEnforcement() = runTest {
        val harness = DocumentStoreTestHarness()
        harness.initialize()
        harness.provisionStandardDocuments()

        // Create a second mDL issued under a distinct IACA so issuerIdentifiers uniquely target doc1 vs doc2.
        val iaca2PrivKey = Crypto.createEcPrivateKey(EcCurve.P384)
        val iaca2Cert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(iaca2PrivKey),
            subject = X500Name.fromName("C=US,CN=Second Test IACA"),
            serial = ASN1Integer(99L),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            issuerAltNameUrl = "https://iaca2.example.com",
            crlUrl = "https://iaca2.example.com/crl",
        )
        val iaca2Key = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(iaca2Cert)),
            privateKey = iaca2PrivKey,
        )
        val ds2PrivKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val ds2Cert = MdocUtil.generateDsCertificate(
            iacaKey = iaca2Key,
            dsKey = ds2PrivKey.publicKey,
            subject = X500Name.fromName("C=US,CN=Second Test DS"),
            serial = ASN1Integer(100L),
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
        )
        val ds2Key = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(ds2Cert, iaca2Cert)),
            privateKey = ds2PrivKey,
        )
        val doc2 = harness.documentStore.createDocument()
        DrivingLicense.getDocumentType().createMdocCredentialWithSampleData(
            document = doc2,
            secureArea = harness.softwareSecureArea,
            createKeySettings = CreateKeySettings(),
            dsKey = ds2Key,
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            domain = "mdoc",
        )

        val aki1 = ByteString(harness.iacaCert.subjectKeyIdentifier!!)
        val aki2 = ByteString(iaca2Cert.subjectKeyIdentifier!!)

        val sessionTranscript = buildCborArray { add(Simple.NULL); add(Simple.NULL); add(byteArrayOf(1, 2, 3)) }
        val encryptionKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now()
        val certValidEnd = (if (now > harness.signedAt) now else harness.signedAt) + 2.hours
        val encCert = buildX509Cert(
            publicKey = encryptionKey.publicKey,
            signingKey = AsymmetricKey.anonymous(encryptionKey, encryptionKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=MatchSameDocuments Receiver"),
            issuer = X500Name.fromName("CN=MatchSameDocuments Receiver"),
            validFrom = (harness.signedAt - 1.hours).truncateToWholeSeconds(),
            validUntil = certValidEnd.truncateToWholeSeconds(),
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_ENCIPHERMENT))
        }
        val encParamsCoupled = EncryptionParameters.fromValues(
            recipientPublicKey = encryptionKey.publicKey,
            recipientCertificates = listOf(X509CertChain(listOf(encCert))),
            matchSameDocuments = 0,
        )
        val encParamsPlain = EncryptionParameters.fromValues(
            recipientPublicKey = encryptionKey.publicKey,
            recipientCertificates = listOf(X509CertChain(listOf(encCert))),
        )

        fun buildCoupledRequest(useCases: List<UseCase>?) = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = useCases?.let { DeviceRequestInfo.fromValues(useCases = it) },
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)),
            )
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("family_name" to false)),
                docRequestInfo = DocRequestInfo(
                    issuerIdentifiers = listOf(aki2),
                    docResponseEncryption = encParamsCoupled,
                ),
            )
        }

        // 1. Positive control WITH UseCases: request 0 matches both docs, request 1 only doc2 + matchSameDocuments=0
        val coupledUseCaseReq = buildCoupledRequest(
            listOf(UseCase(mandatory = true, documentSets = listOf(DocumentSet(listOf(0, 1))), purposeHints = emptyMap()))
        )
        val presentmentUseCase = coupledUseCaseReq.execute(harness.presentmentSource)
        assertEquals(1, presentmentUseCase.useCases.single().solutions.size)
        assertEquals(
            setOf(doc2.identifier),
            presentmentUseCase.useCases.single().solutions.single().matches.map { it.credential.document.identifier }.toSet(),
        )
        val respUseCase = mdocPresentment(
            deviceRequest = coupledUseCaseReq,
            eReaderKey = null,
            sessionTranscript = sessionTranscript,
            source = harness.presentmentSource,
            keyAgreementPossible = emptyList(),
            requesterAppId = null,
            requesterOrigin = "https://verifier.example.com",
            creationTime = harness.signedAt,
            preselectedDocuments = emptyList(),
            onWaitingForUserInput = {},
            onDocumentsInFocus = {},
        ).deviceResponse
        respUseCase.verify(
            sessionTranscript = sessionTranscript,
            deviceRequest = coupledUseCaseReq,
            atTime = harness.signedAt,
        )
        assertEquals("1.1", respUseCase.version)
        assertEquals(ds2Cert, respUseCase.documents.single().issuerCertChain.certificates.first())
        val decryptedUseCase = respUseCase.encryptedDocuments.single().decrypt(
            recipientPrivateKey = AsymmetricKey.AnonymousExplicit(encryptionKey, Algorithm.ECDH_P256),
            encryptionParameters = encParamsCoupled,
            sessionTranscript = sessionTranscript,
            atTime = harness.signedAt,
            deviceRequest = coupledUseCaseReq,
        )
        assertEquals(ds2Cert, decryptedUseCase.documents.single().issuerCertChain.certificates.first())

        // 2. Cross-UseCase and optional UseCase matchSameDocuments checks
        val optionalTargetMandatorySourceReq = buildCoupledRequest(
            listOf(
                UseCase(mandatory = false, documentSets = listOf(DocumentSet(listOf(0))), purposeHints = emptyMap()),
                UseCase(mandatory = true, documentSets = listOf(DocumentSet(listOf(1))), purposeHints = emptyMap()),
            )
        )
        assertFailsWith<Iso18015ResponseException> {
            optionalTargetMandatorySourceReq.execute(harness.presentmentSource)
        }

        val impossibleOptionalReq = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(mandatory = true, documentSets = listOf(DocumentSet(listOf(0))), purposeHints = emptyMap()),
                    UseCase(mandatory = false, documentSets = listOf(DocumentSet(listOf(1))), purposeHints = emptyMap()),
                )
            ),
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)),
                docRequestInfo = DocRequestInfo(issuerIdentifiers = listOf(aki1)),
            )
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("family_name" to false)),
                docRequestInfo = DocRequestInfo(
                    issuerIdentifiers = listOf(aki2),
                    docResponseEncryption = encParamsCoupled,
                ),
            )
        }
        val optionalOmittedData = impossibleOptionalReq.execute(harness.presentmentSource)
        assertEquals(1, optionalOmittedData.useCases.size)

        // 3. Impossible matchSameDocuments (request 0 -> docMdl only, request 1 -> doc2 only) throws Iso18015ResponseException
        val impossibleMandatoryReq = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(mandatory = true, documentSets = listOf(DocumentSet(listOf(0, 1))), purposeHints = emptyMap())
                )
            ),
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)),
                docRequestInfo = DocRequestInfo(issuerIdentifiers = listOf(aki1)),
            )
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("family_name" to false)),
                docRequestInfo = DocRequestInfo(
                    issuerIdentifiers = listOf(aki2),
                    docResponseEncryption = encParamsCoupled,
                ),
            )
        }
        assertFailsWith<Iso18015ResponseException> {
            impossibleMandatoryReq.execute(harness.presentmentSource)
        }

        // 4. Crafted PresentmentSelection violating matchSameDocuments is rejected by mdocPresentmentGenerateResponse
        val uncoupledReq = buildDeviceRequest(
            sessionTranscript = sessionTranscript,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(mandatory = true, documentSets = listOf(DocumentSet(listOf(0, 1))), purposeHints = emptyMap())
                )
            ),
        ) {
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("given_name" to false)),
                docRequestInfo = DocRequestInfo(issuerIdentifiers = listOf(aki1)),
            )
            addDocRequest(
                docType = DrivingLicense.MDL_DOCTYPE,
                nameSpaces = mapOf(DrivingLicense.MDL_NAMESPACE to mapOf("family_name" to false)),
                docRequestInfo = DocRequestInfo(
                    issuerIdentifiers = listOf(aki2),
                    docResponseEncryption = encParamsPlain,
                ),
            )
        }
        val mismatchedMatches = uncoupledReq.execute(harness.presentmentSource).useCases.single().solutions.first().matches
        assertFailsWith<Iso18015ResponseException> {
            mdocPresentmentGenerateResponse(
                selection = PresentmentSelection(matches = mismatchedMatches),
                deviceRequest = coupledUseCaseReq,
                eReaderKey = null,
                sessionTranscript = sessionTranscript,
                source = harness.presentmentSource,
                creationTime = harness.signedAt,
                requesterAppId = null,
                requesterOrigin = "https://verifier.example.com",
            )
        }
    }
}