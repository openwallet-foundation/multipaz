package org.multipaz.mdoc.zkp.longfellow

import kotlinx.coroutines.test.runTest
import kotlinx.datetime.LocalDateTime
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toInstant
import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKeyOkp
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.devicesigned.buildDeviceNamespaces
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.zkp.ProofVerificationFailureException
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.request.MdocRequestedClaim
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

class LongfellowZkSystemValidationTest {

    private fun createV6OneAttrSpec(system: LongfellowZkSystem): ZkSystemSpec =
        ZkSystemSpec(
            id = "one_v6_${system.name}",
            system = system.name,
        ).apply {
            addParam(
                "circuit_hash",
                "137e5a75ce72735a37c8a72da1a8a0a5df8d13365c2ae3d2c2bd6a0e7197c7c6"
            )
            addParam("num_attributes", 1L)
            addParam("version", 6L)
            addParam("block_enc_hash", 4096L)
            addParam("block_enc_sig", 2945L)
        }

    private fun createV7OneAttrSpec(system: LongfellowZkSystem): ZkSystemSpec =
        ZkSystemSpec(
            id = "one_v7_${system.name}",
            system = system.name,
        ).apply {
            addParam(
                "circuit_hash",
                "8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121"
            )
            addParam("num_attributes", 1L)
            addParam("version", 7L)
            addParam("block_enc_hash", 4151L)
            addParam("block_enc_sig", 4096L)
        }

    private fun createV6TwoAttrSpec(system: LongfellowZkSystem): ZkSystemSpec =
        ZkSystemSpec(
            id = "two_v6_${system.name}",
            system = system.name,
        ).apply {
            addParam(
                "circuit_hash",
                "b4bb6f01b7043f4f51d8302a30b36e3d4d2d0efc3c24557ab9212ad524a9764e"
            )
            addParam("num_attributes", 2L)
            addParam("version", 6L)
            addParam("block_enc_hash", 4025L)
            addParam("block_enc_sig", 2945L)
        }

    private suspend fun createCertWithPublicKey(publicKey: PublicKey, now: Instant): X509Cert {
        val signingKey = Crypto.createEcPrivateKey(EcCurve.P256)
        return X509Cert.Builder(
            publicKey = publicKey,
            signingKey = AsymmetricKey.anonymous(
                privateKey = signingKey,
                algorithm = EcCurve.P256.defaultSigningAlgorithm
            ),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Test"),
            issuer = X500Name.fromName("CN=Test"),
            validFrom = now - 1.days,
            validUntil = now + 10.days
        ).build()
    }

    @Test
    fun verifyProofRejectsEmptyTruncatedAndOversizedProofs() = runTest {
        val system = LongfellowZkSystem()
        system.addDefaultCircuits()

        val testTime = MdocTestDataProvider.getProofGenerationDate().toInstant(TimeZone.UTC)
        val spec = createV6OneAttrSpec(system)
        val sessionTranscript = Cbor.decode(MdocTestDataProvider.getTranscript().toByteArray())
        val document = MdocDocument.fromDataItem(Cbor.decode(MdocTestDataProvider.getMdocBytes().toByteArray()))

        val validDoc = system.generateProof(spec, document, sessionTranscript, testTime)
        system.verifyProof(validDoc, spec, sessionTranscript, atTime = testTime)

        for (badProof in listOf(
            ByteString(),
            ByteString(byteArrayOf(0x01)),
            ByteString(ByteArray(16)),
            ByteString(ByteArray(64)),
            ByteString(ByteArray(159)),
            ByteString(ByteArray(160)),
            ByteString(ByteArray(1000)),
            ByteString(validDoc.proof.toByteArray().copyOfRange(0, validDoc.proof.size / 2)),
            ByteString(validDoc.proof.toByteArray().copyOfRange(0, validDoc.proof.size - 1)),
            ByteString(validDoc.proof.toByteArray() + byteArrayOf(0x00)),
            ByteString(ByteArray(16 * 1024 * 1024 + 1))
        )) {
            val tampered = validDoc.copy(proof = badProof)
            assertFailsWith<ProofVerificationFailureException> {
                system.verifyProof(tampered, spec, sessionTranscript, atTime = testTime)
            }
        }
    }

    @Test
    fun verifyProofRejectsMismatchedAttributeCountsAndNamespaces() = runTest {
        val system = LongfellowZkSystem()
        system.addDefaultCircuits()

        val testTime = MdocTestDataProvider.getProofGenerationDate().toInstant(TimeZone.UTC)
        val spec1 = createV6OneAttrSpec(system)
        val spec2 = createV6TwoAttrSpec(system)
        val sessionTranscript = Cbor.decode(MdocTestDataProvider.getTranscript().toByteArray())
        val document = MdocDocument.fromDataItem(Cbor.decode(MdocTestDataProvider.getMdocBytes().toByteArray()))
        val validDoc = system.generateProof(spec1, document, sessionTranscript, testTime)

        // 0 attributes
        val emptyAttrs = validDoc.copy(
            documentData = validDoc.documentData.copy(issuerSigned = emptyMap())
        )
        assertFailsWith<ProofVerificationFailureException> {
            system.verifyProof(emptyAttrs, spec1, sessionTranscript, atTime = testTime)
        }

        // 2 attributes against 1-attribute spec
        val twoAttrs = validDoc.copy(
            documentData = validDoc.documentData.copy(
                issuerSigned = mapOf(
                    "org.iso.18013.5.1" to mapOf(
                        "age_over_18" to Simple.TRUE,
                        "age_over_21" to Simple.TRUE
                    )
                )
            )
        )
        assertFailsWith<ProofVerificationFailureException> {
            system.verifyProof(twoAttrs, spec1, sessionTranscript, atTime = testTime)
        }

        // 2 attributes from different namespaces against 2-attribute spec
        val mixedNamespaces = validDoc.copy(
            documentData = validDoc.documentData.copy(
                issuerSigned = mapOf(
                    "org.iso.18013.5.1" to mapOf("age_over_18" to Simple.TRUE),
                    "org.example.other" to mapOf("extra" to Simple.TRUE)
                )
            )
        )
        assertFailsWith<ProofVerificationFailureException> {
            system.verifyProof(mixedNamespaces, spec2, sessionTranscript, atTime = testTime)
        }

        // generateProof rejects mismatched spec attribute count
        assertFailsWith<IllegalArgumentException> {
            system.generateProof(spec2, document, sessionTranscript, testTime)
        }
    }

    @Test
    fun verifyProofRejectsOversizedUtf8AttributeLengthsAndNonP256Cert() = runTest {
        val system = LongfellowZkSystem()
        system.addDefaultCircuits()

        val testTime = MdocTestDataProvider.getProofGenerationDate().toInstant(TimeZone.UTC)
        val specV6 = createV6OneAttrSpec(system)
        val specV7 = createV7OneAttrSpec(system)
        val sessionTranscript = Cbor.decode(MdocTestDataProvider.getTranscript().toByteArray())
        val document = MdocDocument.fromDataItem(Cbor.decode(MdocTestDataProvider.getMdocBytes().toByteArray()))
        val validDoc = system.generateProof(specV6, document, sessionTranscript, testTime)

        // 16 chars ('ä' = 2 UTF-8 bytes) => 32 UTF-8 bytes => CBOR tstr is 34 bytes > v7 32-byte limit.
        val multiByteKeyV7 = "\u00e4".repeat(16)
        assertEquals(16, multiByteKeyV7.length)
        assertEquals(32, multiByteKeyV7.encodeToByteArray().size)
        val docWithMultiByteKey = validDoc.copy(
            documentData = validDoc.documentData.copy(
                issuerSigned = mapOf("org.iso.18013.5.1" to mapOf(multiByteKeyV7 to Simple.TRUE))
            )
        )
        assertFailsWith<ProofVerificationFailureException> {
            system.verifyProof(docWithMultiByteKey, specV7, sessionTranscript, atTime = testTime)
        }

        // 20 chars ('ä' = 2 UTF-8 bytes) => 40 UTF-8 bytes > 32-byte attribute id limit.
        val oversizedKey = "\u00e4".repeat(20)
        assertFailsWith<ProofVerificationFailureException> {
            system.verifyProof(
                validDoc.copy(
                    documentData = validDoc.documentData.copy(
                        issuerSigned = mapOf("org.iso.18013.5.1" to mapOf(oversizedKey to Simple.TRUE))
                    )
                ),
                specV6,
                sessionTranscript,
                atTime = testTime
            )
        }

        // 33 chars ('ä' = 2 UTF-8 bytes) => 66 UTF-8 bytes > 64-byte namespace limit.
        val oversizedNamespace = "\u00e4".repeat(33)
        assertFailsWith<ProofVerificationFailureException> {
            system.verifyProof(
                validDoc.copy(
                    documentData = validDoc.documentData.copy(
                        issuerSigned = mapOf(oversizedNamespace to mapOf("a" to Simple.TRUE))
                    )
                ),
                specV6,
                sessionTranscript,
                atTime = testTime
            )
        }

        // Large CBOR value exceeding v6 combined 96-byte budget and 64-byte value cap.
        assertFailsWith<ProofVerificationFailureException> {
            system.verifyProof(
                validDoc.copy(
                    documentData = validDoc.documentData.copy(
                        issuerSigned = mapOf("org.iso.18013.5.1" to mapOf("age_over_18" to Tstr("x".repeat(70))))
                    )
                ),
                specV6,
                sessionTranscript,
                atTime = testTime
            )
        }

        // Non-P-256 certificate keys (Ed25519 OKP / P-384) must fail cleanly instead of ClassCastException.
        // Sign test certificates with P-256 so this runs on platforms (such as iOS) whose Crypto provider
        // does not support Ed25519 key generation or signing.
        val nonP256Keys: List<PublicKey> = listOf(
            EcPublicKeyOkp(EcCurve.ED25519, ByteString(ByteArray(32) { 1 })),
            Crypto.createEcPrivateKey(EcCurve.P384).publicKey
        )
        for (publicKey in nonP256Keys) {
            val nonP256Cert = createCertWithPublicKey(publicKey, testTime)
            val nonP256Doc = validDoc.copy(
                documentData = validDoc.documentData.copy(msoX5chain = X509CertChain(listOf(nonP256Cert)))
            )
            assertFailsWith<ProofVerificationFailureException> {
                system.verifyProof(nonP256Doc, specV6, sessionTranscript, atTime = testTime)
            }
        }

        // Extreme year timestamp produces > 20-byte ISO string and must be rejected before FFI.
        val year10000 = LocalDateTime(10000, 1, 1, 0, 0, 0).toInstant(TimeZone.UTC)
        assertFailsWith<ProofVerificationFailureException> {
            system.verifyProof(
                validDoc.copy(documentData = validDoc.documentData.copy(timestamp = year10000)),
                specV6,
                sessionTranscript,
                atTime = year10000
            )
        }
    }

    @Test
    fun nativeWrapperRejectsEmptyInputsAndOversizedUtf8Attributes() = runTest {
        val system = LongfellowZkSystem()
        system.addDefaultCircuits()
        val spec = LongfellowZkSystemSpec(
            system = system.name,
            circuitHash = "137e5a75ce72735a37c8a72da1a8a0a5df8d13365c2ae3d2c2bd6a0e7197c7c6",
            numAttributes = 1,
            version = 6,
            blockEncHash = 4096,
            blockEncSig = 2945
        )
        val nonEmpty = ByteString(byteArrayOf(1, 2, 3))
        val validAttr = NativeAttribute(key = "k", namespace = "ns", value = ByteString(0x01))

        assertFailsWith<IllegalArgumentException> {
            LongfellowNatives.runMdocVerifier(
                circuit = ByteString(),
                circuitSize = 0,
                pkx = MdocTestDataProvider.x(),
                pky = MdocTestDataProvider.y(),
                transcript = nonEmpty,
                transcriptSize = nonEmpty.size,
                now = "2025-07-03T00:00:00Z",
                proof = nonEmpty,
                proofSize = nonEmpty.size,
                docType = "org.iso.18013.5.1.mDL",
                zkSpec = spec,
                statements = arrayOf(validAttr)
            )
        }

        assertFailsWith<IllegalArgumentException> {
            LongfellowNatives.runMdocVerifier(
                circuit = nonEmpty,
                circuitSize = nonEmpty.size,
                pkx = MdocTestDataProvider.x(),
                pky = MdocTestDataProvider.y(),
                transcript = nonEmpty,
                transcriptSize = nonEmpty.size,
                now = "2025-07-03T00:00:00Z",
                proof = ByteString(),
                proofSize = 0,
                docType = "org.iso.18013.5.1.mDL",
                zkSpec = spec,
                statements = arrayOf(validAttr)
            )
        }

        // 20 UTF-16 chars < 32, but 40 UTF-8 bytes > 32
        val oversizedKeyAttr = NativeAttribute(
            key = "\u00e4".repeat(20),
            namespace = "org.iso.18013.5.1",
            value = ByteString(0xF5.toByte())
        )
        assertFailsWith<IllegalArgumentException> {
            LongfellowNatives.runMdocVerifier(
                circuit = nonEmpty,
                circuitSize = nonEmpty.size,
                pkx = MdocTestDataProvider.x(),
                pky = MdocTestDataProvider.y(),
                transcript = nonEmpty,
                transcriptSize = nonEmpty.size,
                now = "2025-07-03T00:00:00Z",
                proof = ByteString(ByteArray(160)),
                proofSize = 160,
                docType = "org.iso.18013.5.1.mDL",
                zkSpec = spec,
                statements = arrayOf(oversizedKeyAttr)
            )
        }

        // VerifierCodeEnum maps all native codes 0..11
        assertEquals(VerifierCodeEnum.MDOC_VERIFIER_INVALID_CBOR, VerifierCodeEnum.fromInt(11))
    }

    @Test
    fun generateProofValidatesCoseHeadersDeviceAuthAndKeyAuthorizations() = runTest {
        LongfellowZkSystem.initialize()
        val system = LongfellowZkSystem().apply { addDefaultCircuits() }

        // Default circuits advertise v7 ahead of v6, and getMatchingSystemSpec prefers v7 even when v6 comes first.
        assertEquals(7L, system.systemSpecs.first().getParam<Long>("version"))
        val specV6 = createV6OneAttrSpec(system)
        val specV7 = createV7OneAttrSpec(system)
        val requestedClaim = MdocRequestedClaim(
            docType = "eu.europa.ec.av.1",
            namespaceName = "eu.europa.ec.av.1",
            dataElementName = "age_over_18",
            intentToRetain = false,
        )
        val preferred = assertNotNull(
            system.getMatchingSystemSpec(
                zkSystemSpecs = listOf(specV6, specV7),
                requestedClaims = listOf(requestedClaim),
            )
        )
        assertEquals(specV7.id, preferred.id)

        val now = LocalDateTime(2025, 7, 3, 0, 0, 0).toInstant(TimeZone.UTC)
        val dsPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = createCertWithPublicKey(dsPrivateKey.publicKey, now)
        val dsKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(dsCert)),
            privateKey = dsPrivateKey,
            algorithm = Algorithm.ESP256,
        )
        val devicePrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val deviceKey = AsymmetricKey.anonymous(devicePrivateKey, Algorithm.ESP256)
        val deviceMacPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val deviceMacKey = AsymmetricKey.anonymous(deviceMacPrivateKey, Algorithm.ECDH_P256)
        val eReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)

        // Build an Age Verification-shaped credential (13 age_over_NN elements -> ~764-byte MSO).
        val allIssuerNamespaces = buildIssuerNamespaces {
            addNamespace("eu.europa.ec.av.1") {
                for (age in listOf(13, 15, 16, 18, 21, 23, 25, 27, 28, 40, 60, 65, 67)) {
                    addDataElement("age_over_$age", (age <= 21).toDataItem())
                }
            }
        }
        val disclosedNamespaces = allIssuerNamespaces.filter(listOf(requestedClaim))
        val sessionTranscript = buildCborArray {
            add(Simple.NULL)
            add(Simple.NULL)
            add(buildCborArray { add("TestHandover"); add(ByteArray(32) { 0x42 }) })
        }

        suspend fun mintDocument(
            issuerProtectedHeaders: Map<CoseLabel, DataItem> = mapOf(
                CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem(),
            ),
            authorizedNamespaces: List<String> = emptyList(),
            useMacDeviceAuth: Boolean = false,
            deviceSignatureAlgorithm: Algorithm? = null,
            includeDeviceSignedData: Boolean = false,
        ): MdocDocument {
            val mso = MobileSecurityObject(
                version = "1.0",
                docType = "eu.europa.ec.av.1",
                signedAt = now - 1.days,
                validFrom = now - 1.days,
                validUntil = now + 10.days,
                expectedUpdate = null,
                digestAlgorithm = Algorithm.SHA256,
                valueDigests = allIssuerNamespaces.getValueDigests(Algorithm.SHA256),
                deviceKey = if (useMacDeviceAuth) deviceMacPrivateKey.publicKey else devicePrivateKey.publicKey,
                deviceKeyAuthorizedNamespaces = authorizedNamespaces,
            )
            val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
            val issuerAuth = Cose.coseSign1Sign(
                signingKey = dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = issuerProtectedHeaders,
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsKey.certChain.toCoseX5Chain(),
                ),
            )
            val deviceNamespaces = if (includeDeviceSignedData) {
                buildDeviceNamespaces {
                    addNamespace("eu.europa.ec.av.1") {
                        addDataElement("extra", Simple.TRUE)
                    }
                }
            } else {
                buildDeviceNamespaces {}
            }
            return MdocDocument.fromNamespaces(
                sessionTranscript = sessionTranscript,
                eReaderKey = if (useMacDeviceAuth) eReaderKey.publicKey else null,
                docType = "eu.europa.ec.av.1",
                issuerAuth = issuerAuth,
                issuerNamespaces = disclosedNamespaces,
                deviceNamespaces = deviceNamespaces,
                deviceKey = if (useMacDeviceAuth) deviceMacKey else deviceKey,
                deviceSignatureAlgorithm = deviceSignatureAlgorithm,
            )
        }

        // Positive control: ZKP-friendly credential with {1: -7} succeeds on both v6 and v7.
        val validDoc = mintDocument()
        for (spec in listOf(specV6, specV7)) {
            val zkDoc = system.generateProof(spec, validDoc, sessionTranscript, now)
            system.verifyProof(zkDoc, spec, sessionTranscript, atTime = now)
        }

        // Negative 1: issuerAuth protectedHeaders with COSE x5t (label 34) is rejected before FFI.
        val docWithX5t = mintDocument(
            issuerProtectedHeaders = mapOf(
                CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem(),
                CoseNumberLabel(Cose.COSE_LABEL_X5T) to dsKey.certChain.toCoseX5t(),
            )
        )
        val x5tErr = assertFailsWith<IllegalArgumentException> {
            system.generateProof(specV7, docWithX5t, sessionTranscript, now)
        }
        assertTrue(x5tErr.message!!.contains("issuerAuth"), "Expected issuerAuth in message: ${x5tErr.message}")

        // Negative 2: issuerAuth protectedHeaders using ESP256 (-9) instead of ES256 (-7) is rejected.
        val docWithIssuerEsp256 = mintDocument(
            issuerProtectedHeaders = mapOf(
                CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ESP256.coseAlgorithmIdentifier!!.toDataItem(),
            )
        )
        assertFailsWith<IllegalArgumentException> {
            system.generateProof(specV7, docWithIssuerEsp256, sessionTranscript, now)
        }

        // Negative 3: deviceSignature protectedHeaders using ESP256 (-9) instead of ES256 (-7) is rejected.
        val docWithDeviceEsp256 = mintDocument(deviceSignatureAlgorithm = Algorithm.ESP256)
        val devAlgErr = assertFailsWith<IllegalArgumentException> {
            system.generateProof(specV7, docWithDeviceEsp256, sessionTranscript, now)
        }
        assertTrue(devAlgErr.message!!.contains("deviceSignature"), "Expected deviceSignature in message: ${devAlgErr.message}")

        // Negative 4: MAC deviceAuth is rejected before FFI.
        val docWithMac = mintDocument(useMacDeviceAuth = true)
        assertFailsWith<IllegalArgumentException> {
            system.generateProof(specV7, docWithMac, sessionTranscript, now)
        }

        // Negative 5: non-empty deviceNamespaces is rejected before FFI.
        val docWithDeviceSigned = mintDocument(includeDeviceSignedData = true)
        assertFailsWith<IllegalArgumentException> {
            system.generateProof(specV7, docWithDeviceSigned, sessionTranscript, now)
        }

        // Negative 6: MSO deviceKeyInfo with keyAuthorizations is rejected before FFI.
        val docWithKeyAuth = mintDocument(authorizedNamespaces = listOf("org.example.tx"))
        val keyAuthErr = assertFailsWith<IllegalArgumentException> {
            system.generateProof(specV7, docWithKeyAuth, sessionTranscript, now)
        }
        assertTrue(keyAuthErr.message!!.contains("deviceKeyInfo"), "Expected deviceKeyInfo in message: ${keyAuthErr.message}")
    }
}
