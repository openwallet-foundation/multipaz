package org.multipaz.mdoc.zkp.longfellow

import kotlinx.coroutines.test.runTest
import kotlinx.datetime.LocalDateTime
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toInstant
import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tstr
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKeyOkp
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.zkp.ProofVerificationFailureException
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkSystemSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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
            EcPublicKeyOkp(EcCurve.ED25519, ByteArray(32) { 1 }),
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
        val validAttr = NativeAttribute(key = "k", namespace = "ns", value = byteArrayOf(0x01))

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
            value = byteArrayOf(0xF5.toByte())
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
}
