package org.multipaz.mdoc.credential

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.OID
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.toCoseLabel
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
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.presentment.DocumentStoreTestHarness
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days

class MdocCredentialValidationTest {

    private lateinit var harness: DocumentStoreTestHarness
    private lateinit var storage: EphemeralStorage
    private lateinit var secureArea: SoftwareSecureArea
    private lateinit var documentStore: DocumentStore

    @BeforeTest
    fun setup() = runTest {
        harness = DocumentStoreTestHarness()
        harness.initialize()

        storage = EphemeralStorage()
        secureArea = SoftwareSecureArea.create(storage)
        val secureAreaRepository = SecureAreaRepository.Builder()
            .add(secureArea)
            .build()
        documentStore = buildDocumentStore(storage = storage, secureAreaRepository = secureAreaRepository) {}
    }

    @Test
    fun testUncertifiedCredential() = runTest {
        val document = documentStore.createDocument()
        val credential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = "org.iso.18013.5.1.mDL",
            createKeySettings = SoftwareCreateKeySettings.Builder().build()
        )
        val result = credential.validate()
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("not certified") })
    }

    @Test
    fun testValidateCandidateDataBeforeCertify() = runTest {
        val document = documentStore.createDocument()
        val credential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = "org.iso.18013.5.1.mDL",
            createKeySettings = SoftwareCreateKeySettings.Builder().build()
        )

        val namespaces = buildIssuerNamespaces {
            addNamespace("org.iso.18013.5.1") {
                addDataElement("given_name", "John".toDataItem())
            }
        }
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = "org.iso.18013.5.1.mDL",
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = credential.getAttestation().ecPublicKey
        )
        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        val issuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = harness.dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()),
                unprotectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to harness.dsKey.certChain.toDataItem())
            ).toDataItem()
        )
        val candidateData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", namespaces.toDataItem())
                put("issuerAuth", RawCbor(issuerAuth))
            }
        )

        // Validate candidate data BEFORE certifying
        val preCertifyResult = credential.validate(candidateData, now = harness.validFrom + 1.days)
        assertFalse(preCertifyResult.hasErrors)

        // Now certify and validate certified credential
        credential.certify(candidateData)
        val postCertifyResult = credential.validate(now = harness.validFrom + 1.days)
        assertFalse(postCertifyResult.hasErrors)
    }

    @Test
    fun testValidCertifiedCredential() = runTest {
        harness.provisionStandardDocuments()
        val credential = harness.docMdl.getCredentials().first() as MdocCredential
        val result = credential.validate(now = harness.validFrom + 10.days)
        assertFalse(result.hasErrors)
        assertFalse(result.hasWarnings)
    }

    @Test
    fun testDocTypeMismatch() = runTest {
        val document = documentStore.createDocument()
        val credential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = "org.iso.18013.5.1.mDL",
            createKeySettings = SoftwareCreateKeySettings.Builder().build()
        )

        // Create MSO with different docType
        val namespaces = buildIssuerNamespaces {
            addNamespace("org.iso.18013.5.1") {
                addDataElement("given_name", "John".toDataItem())
            }
        }
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = "different.doc.type", // mismatch!
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = credential.getAttestation().ecPublicKey
        )

        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        val issuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = harness.dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()),
                unprotectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to harness.dsKey.certChain.toDataItem())
            ).toDataItem()
        )
        val issuerProvidedData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", namespaces.toDataItem())
                put("issuerAuth", RawCbor(issuerAuth))
            }
        )

        credential.certify(issuerProvidedData)
        val result = credential.validate(now = harness.validFrom + 1.days)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("Credential docType") && it.message.contains("does not match MSO docType") })
    }

    @Test
    fun testDeviceKeyMismatch() = runTest {
        val document = documentStore.createDocument()
        val credential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = "org.iso.18013.5.1.mDL",
            createKeySettings = SoftwareCreateKeySettings.Builder().build()
        )

        // Create MSO bound to a different public key
        val namespaces = buildIssuerNamespaces {
            addNamespace("org.iso.18013.5.1") {
                addDataElement("given_name", "John".toDataItem())
            }
        }
        val differentPrivateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = "org.iso.18013.5.1.mDL",
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = differentPrivateKey.publicKey // mismatch!
        )

        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        val issuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = harness.dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()),
                unprotectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to harness.dsKey.certChain.toDataItem())
            ).toDataItem()
        )
        val issuerProvidedData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", namespaces.toDataItem())
                put("issuerAuth", RawCbor(issuerAuth))
            }
        )

        credential.certify(issuerProvidedData)
        val result = credential.validate(now = harness.validFrom + 1.days)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("does not match deviceKey in MSO") })
    }

    @Test
    fun testCorruptedMsoSignature() = runTest {
        val document = documentStore.createDocument()
        val credential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = "org.iso.18013.5.1.mDL",
            createKeySettings = SoftwareCreateKeySettings.Builder().build()
        )
        val namespaces = buildIssuerNamespaces {
            addNamespace("org.iso.18013.5.1") {
                addDataElement("given_name", "John".toDataItem())
            }
        }
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = "org.iso.18013.5.1.mDL",
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = credential.getAttestation().ecPublicKey
        )

        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        val coseSign1 = Cose.coseSign1Sign(
            signingKey = harness.dsKey,
            message = taggedMso,
            includeMessageInPayload = true,
            protectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()),
            unprotectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to harness.dsKey.certChain.toDataItem())
        )
        // Corrupt signature bytes
        val badSignatureBytes = coseSign1.signature.toByteArray().copyOf().apply { this[0] = (this[0] + 1).toByte() }
        val badCoseSign1 = Cose.coseSign1Sign(
            signingKey = harness.dsKey,
            message = taggedMso,
            includeMessageInPayload = true,
            protectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()),
            unprotectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to harness.dsKey.certChain.toDataItem())
        )
        val badIssuerAuth = Cbor.encode(
            org.multipaz.cbor.buildCborArray {
                add(badCoseSign1.toDataItem().asArray[0])
                add(badCoseSign1.toDataItem().asArray[1])
                add(badCoseSign1.toDataItem().asArray[2])
                add(ByteString(badSignatureBytes))
            }
        )
        val issuerProvidedData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", namespaces.toDataItem())
                put("issuerAuth", RawCbor(badIssuerAuth))
            }
        )

        credential.certify(issuerProvidedData)
        val result = credential.validate(now = harness.validFrom + 1.days)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("Signature on MSO failed to verify") })
    }

    @Test
    fun testDsCertMissingDigitalSignatureKeyUsage() = runTest {
        val document = documentStore.createDocument()
        val credential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = "org.iso.18013.5.1.mDL",
            createKeySettings = SoftwareCreateKeySettings.Builder().build()
        )
        val namespaces = buildIssuerNamespaces {
            addNamespace("org.iso.18013.5.1") {
                addDataElement("given_name", "John".toDataItem())
            }
        }
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = "org.iso.18013.5.1.mDL",
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = credential.getAttestation().ecPublicKey
        )

        // Generate DS cert with KEY_AGREEMENT instead of DIGITAL_SIGNATURE
        val dsKeyPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val badDsCert = X509Cert.Builder(
            publicKey = dsKeyPriv.publicKey,
            signingKey = harness.iacaKey,
            serialNumber = ASN1Integer(12345L),
            subject = X500Name.fromName("CN=Bad DS"),
            issuer = harness.iacaCert.subject,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil
        )
            .setKeyUsage(setOf(X509KeyUsage.KEY_AGREEMENT)) // Missing DIGITAL_SIGNATURE!
            .build()

        val badDsKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(badDsCert, harness.iacaCert)),
            privateKey = dsKeyPriv
        )

        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        val issuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = badDsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()),
                unprotectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to badDsKey.certChain.toDataItem())
            ).toDataItem()
        )
        val issuerProvidedData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", namespaces.toDataItem())
                put("issuerAuth", RawCbor(issuerAuth))
            }
        )

        credential.certify(issuerProvidedData)
        val result = credential.validate(now = harness.validFrom + 1.days)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("DIGITAL_SIGNATURE") })
    }

    @Test
    fun testMsoSignedTimestampOutsideDsCertValidity() = runTest {
        val document = documentStore.createDocument()
        val credential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = "org.iso.18013.5.1.mDL",
            createKeySettings = SoftwareCreateKeySettings.Builder().build()
        )
        val namespaces = buildIssuerNamespaces {
            addNamespace("org.iso.18013.5.1") {
                addDataElement("given_name", "John".toDataItem())
            }
        }
        // MSO signedAt is earlier than DS cert validFrom
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = "org.iso.18013.5.1.mDL",
            signedAt = harness.validFrom - 10.days, // Earlier than DS cert validFrom!
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = credential.getAttestation().ecPublicKey
        )

        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        val issuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = harness.dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()),
                unprotectedHeaders = mapOf(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to harness.dsKey.certChain.toDataItem())
            ).toDataItem()
        )
        val issuerProvidedData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", namespaces.toDataItem())
                put("issuerAuth", RawCbor(issuerAuth))
            }
        )

        credential.certify(issuerProvidedData)
        val result = credential.validate(now = harness.validFrom + 1.days)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("before DS certificate validity period") })
    }

    @Test
    fun testCreateMdocCredentialWithSampleDataDsAlgorithms() = runTest {
        for (curve in EcCurve.entries) {
            if (!curve.supportsSigning || !Crypto.supportedCurves.contains(curve)) {
                continue
            }
            val dsKeyPriv = Crypto.createEcPrivateKey(curve)
            val dsCert = MdocUtil.generateDsCertificate(
                iacaKey = harness.iacaKey,
                dsKey = dsKeyPriv.publicKey,
                subject = X500Name.fromName("C=US,CN=OWF Multipaz TEST DS ($curve)"),
                serial = ASN1Integer(12345L),
                validFrom = harness.validFrom,
                validUntil = harness.validUntil
            )
            val dsKey = AsymmetricKey.X509CertifiedExplicit(
                certChain = X509CertChain(listOf(dsCert, harness.iacaCert)),
                privateKey = dsKeyPriv
            )
            val document = documentStore.createDocument()
            val credential = DrivingLicense.getDocumentType().createMdocCredentialWithSampleData(
                document = document,
                secureArea = secureArea,
                createKeySettings = CreateKeySettings(),
                dsKey = dsKey,
                signedAt = harness.signedAt,
                validFrom = harness.validFrom,
                validUntil = harness.validUntil
            )
            assertEquals(
                curve.defaultSigningAlgorithm.coseAlgorithmIdentifier,
                credential.issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]!!.asNumber.toInt()
            )
            val result = credential.validate(now = harness.validFrom + 1.days)
            assertFalse(result.hasErrors, "Unexpected errors for $curve: ${result.errors}")
            assertFalse(result.hasWarnings, "Unexpected warnings for $curve: ${result.warnings}")
        }
    }

    @Test
    fun testDsCertBasicConstraintsCaFalseAndNonMdlNoEkuWarning() = runTest {
        val dsKeyPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        val dsCert = X509Cert.Builder(
            publicKey = dsKeyPriv.publicKey,
            signingKey = harness.iacaKey,
            serialNumber = ASN1Integer(12345L),
            subject = X500Name.fromName("CN=PID DS"),
            issuer = harness.iacaCert.subject,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil
        )
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            .setBasicConstraints(ca = false, pathLenConstraint = null)
            .build()

        val dsKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(dsCert, harness.iacaCert)),
            privateKey = dsKeyPriv
        )

        val pidDocType = "eu.europa.ec.eudi.pid.1"
        val document = documentStore.createDocument()
        val credential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = pidDocType,
            createKeySettings = SoftwareCreateKeySettings.Builder().build()
        )
        val namespaces = buildIssuerNamespaces {
            addNamespace(pidDocType) {
                addDataElement("family_name", "Mustermann".toDataItem())
            }
        }
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = pidDocType,
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = credential.getAttestation().ecPublicKey
        )
        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        val issuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsKey.certChain.toDataItem()
                )
            ).toDataItem()
        )
        val issuerProvidedData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", namespaces.toDataItem())
                put("issuerAuth", RawCbor(issuerAuth))
            }
        )

        val result = credential.validate(issuerProvidedData, now = harness.validFrom + 1.days)
        assertFalse(result.hasErrors, "Unexpected errors: ${result.errors}")
        assertFalse(result.hasWarnings, "Unexpected warnings: ${result.warnings}")
    }

    @Test
    fun testDsCertMalformedExtensionReportsErrorInsteadOfThrowing() = runTest {
        val dsKeyPriv = Crypto.createEcPrivateKey(EcCurve.P256)
        // Add a malformed BasicConstraints extension (truncated/invalid ASN.1 bytes instead of a SEQUENCE)
        val dsCert = X509Cert.Builder(
            publicKey = dsKeyPriv.publicKey,
            signingKey = harness.iacaKey,
            serialNumber = ASN1Integer(12345L),
            subject = X500Name.fromName("CN=Malformed DS"),
            issuer = harness.iacaCert.subject,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil
        )
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            .addExtension(OID.X509_EXTENSION_BASIC_CONSTRAINTS.oid, true, ByteString(0x01, 0x01, 0x00))
            .build()

        val dsKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(dsCert, harness.iacaCert)),
            privateKey = dsKeyPriv
        )

        val document = documentStore.createDocument()
        val credential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = "org.iso.18013.5.1.mDL",
            createKeySettings = SoftwareCreateKeySettings.Builder().build()
        )
        val namespaces = buildIssuerNamespaces {
            addNamespace("org.iso.18013.5.1") {
                addDataElement("given_name", "John".toDataItem())
            }
        }
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = "org.iso.18013.5.1.mDL",
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = credential.getAttestation().ecPublicKey
        )
        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        val issuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to dsKey.certChain.toDataItem()
                )
            ).toDataItem()
        )
        val issuerProvidedData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", namespaces.toDataItem())
                put("issuerAuth", RawCbor(issuerAuth))
            }
        )

        val result = credential.validate(issuerProvidedData, now = harness.validFrom + 1.days)
        assertTrue(result.hasErrors)
        assertTrue(result.errors.any { it.message.contains("Failed to parse DS certificate") })
    }

    @Test
    fun testValidKeylessMdocCredential() = runTest {
        val document = documentStore.createDocument()
        val credential = KeylessMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc_keyless",
            docType = "org.multipaz.movieticket.1"
        )
        val namespaces = buildIssuerNamespaces {
            addNamespace("org.multipaz.movieticket.1") {
                addDataElement("ticket_id", "12345".toDataItem())
            }
        }
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = "org.multipaz.movieticket.1",
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = null
        )
        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
        val issuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = harness.dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to harness.dsKey.certChain.toDataItem()
                )
            ).toDataItem()
        )
        val candidateData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", namespaces.toDataItem())
                put("issuerAuth", RawCbor(issuerAuth))
            }
        )

        val preCertifyResult = credential.validate(candidateData, now = harness.validFrom + 1.days)
        assertFalse(preCertifyResult.hasErrors)
        assertFalse(preCertifyResult.hasWarnings)

        credential.certify(candidateData)
        val postCertifyResult = credential.validate(now = harness.validFrom + 1.days)
        assertFalse(postCertifyResult.hasErrors)
        assertFalse(postCertifyResult.hasWarnings)
    }

    @Test
    fun testKeylessAndKeyBoundMsoBindingMismatch() = runTest {
        val document = documentStore.createDocument()
        val keylessCredential = KeylessMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc_keyless",
            docType = "org.multipaz.movieticket.1"
        )
        val keyBoundCredential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = "org.multipaz.movieticket.1",
            createKeySettings = SoftwareCreateKeySettings.Builder().build()
        )
        val namespaces = buildIssuerNamespaces {
            addNamespace("org.multipaz.movieticket.1") {
                addDataElement("ticket_id", "12345".toDataItem())
            }
        }

        // Key-bound MSO validated against KeylessMdocCredential -> must error
        val keyBoundMso = MobileSecurityObject(
            version = "1.0",
            docType = "org.multipaz.movieticket.1",
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = keyBoundCredential.getAttestation().ecPublicKey
        )
        val keyBoundIssuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = harness.dsKey,
                message = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(keyBoundMso.toDataItem())))),
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to harness.dsKey.certChain.toDataItem()
                ),
            ).toDataItem()
        )
        val keyBoundData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", namespaces.toDataItem())
                put("issuerAuth", RawCbor(keyBoundIssuerAuth))
            }
        )
        val keylessMismatchResult = keylessCredential.validate(keyBoundData, now = harness.validFrom + 1.days)
        assertTrue(keylessMismatchResult.hasErrors)
        assertTrue(keylessMismatchResult.errors.any { it.message.contains("unexpected 'deviceKeyInfo' in MSO") })

        // Keyless MSO validated against KeyBoundMdocCredential -> must error
        val keylessMso = MobileSecurityObject(
            version = "1.0",
            docType = "org.multipaz.movieticket.1",
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = null
        )
        val keylessIssuerAuth = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = harness.dsKey,
                message = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(keylessMso.toDataItem())))),
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to harness.dsKey.certChain.toDataItem()
                )
            ).toDataItem()
        )
        val keylessData = Cbor.encode(
            buildCborMap {
                put("nameSpaces", namespaces.toDataItem())
                put("issuerAuth", RawCbor(keylessIssuerAuth))
            }
        )
        val keyBoundMismatchResult = keyBoundCredential.validate(keylessData, now = harness.validFrom + 1.days)
        assertTrue(keyBoundMismatchResult.hasErrors)
        assertTrue(keyBoundMismatchResult.errors.any { it.message.contains("missing 'deviceKeyInfo' in MSO") })
    }

    @Test
    fun testIssuerAuthRejectsCritHeader() = runTest {
        val document = documentStore.createDocument()
        val credential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = "org.iso.18013.5.1.mDL",
            createKeySettings = SoftwareCreateKeySettings.Builder().build()
        )
        val namespaces = buildIssuerNamespaces {
            addNamespace("org.iso.18013.5.1") {
                addDataElement("given_name", "John".toDataItem())
            }
        }
        val mso = MobileSecurityObject(
            version = "1.0",
            docType = "org.iso.18013.5.1.mDL",
            signedAt = harness.signedAt,
            validFrom = harness.validFrom,
            validUntil = harness.validUntil,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = credential.getAttestation().ecPublicKey,
        )
        val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))

        // With x5chain present and crit in protected headers
        val issuerAuthWithX5Chain = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = harness.dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem(),
                    CoseNumberLabel(Cose.COSE_LABEL_CRIT) to buildCborArray { add(-65537L) },
                    (-65537L).toCoseLabel to true.toDataItem(),
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to harness.dsKey.certChain.toDataItem()
                ),
            ).toDataItem()
        )
        credential.certify(
            Cbor.encode(
                buildCborMap {
                    put("nameSpaces", namespaces.toDataItem())
                    put("issuerAuth", RawCbor(issuerAuthWithX5Chain))
                }
            )
        )
        val withX5ChainResult = credential.validate(now = harness.validFrom + 1.days)
        assertTrue(withX5ChainResult.hasErrors)
        assertTrue(
            withX5ChainResult.errors.any { it.message.contains("crit") },
            "Expected 'crit' error, got: ${withX5ChainResult.errors.map { it.message }}"
        )

        // Without x5chain in issuerAuth and crit in unprotected headers
        val issuerAuthNoX5Chain = Cbor.encode(
            Cose.coseSign1Sign(
                signingKey = harness.dsKey,
                message = taggedMso,
                includeMessageInPayload = true,
                protectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG) to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem(),
                ),
                unprotectedHeaders = mapOf(
                    CoseNumberLabel(Cose.COSE_LABEL_CRIT) to buildCborArray { add(Cose.COSE_LABEL_ALG) },
                ),
            ).toDataItem()
        )
        val noX5ChainResult = credential.validate(
            Cbor.encode(
                buildCborMap {
                    put("nameSpaces", namespaces.toDataItem())
                    put("issuerAuth", RawCbor(issuerAuthNoX5Chain))
                }
            ),
            now = harness.validFrom + 1.days
        )
        assertTrue(noX5ChainResult.hasErrors)
        assertTrue(
            noX5ChainResult.errors.any { it.message.contains("crit") },
            "Expected 'crit' error, got: ${noX5ChainResult.errors.map { it.message }}"
        )
    }

    @Test
    fun testCertifyThrowsIllegalArgumentExceptionWhenPayloadOrX5ChainMissing() = runTest {
        val mDLDocType = "org.iso.18013.5.1.mDL"
        val keylessDocType = "org.multipaz.movieticket.1"
        val namespaces = buildIssuerNamespaces {
            addNamespace("org.iso.18013.5.1") {
                addDataElement("given_name", "John".toDataItem())
            }
        }

        suspend fun buildIssuerSigned(
            docType: String,
            keyBoundCredential: KeyBoundMdocCredential?,
            includePayload: Boolean,
            includeX5Chain: Boolean,
            x5ChainInProtected: Boolean = false,
        ): ByteString {
            val mso = MobileSecurityObject(
                version = "1.0",
                docType = docType,
                signedAt = harness.signedAt,
                validFrom = harness.validFrom,
                validUntil = harness.validUntil,
                expectedUpdate = null,
                digestAlgorithm = Algorithm.SHA256,
                valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
                deviceKey = keyBoundCredential?.getAttestation()?.ecPublicKey,
            )
            val taggedMso = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem()))))
            val protectedHeaders = buildMap<CoseLabel, DataItem> {
                put(
                    CoseNumberLabel(Cose.COSE_LABEL_ALG),
                    Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem(),
                )
                if (includeX5Chain && x5ChainInProtected) {
                    put(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN), harness.dsKey.certChain.toDataItem())
                }
            }
            val unprotectedHeaders = buildMap<CoseLabel, DataItem> {
                if (includeX5Chain && !x5ChainInProtected) {
                    put(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN), harness.dsKey.certChain.toDataItem())
                }
            }
            val issuerAuth = Cbor.encode(
                Cose.coseSign1Sign(
                    signingKey = harness.dsKey,
                    message = taggedMso,
                    includeMessageInPayload = includePayload,
                    protectedHeaders = protectedHeaders,
                    unprotectedHeaders = unprotectedHeaders,
                ).toDataItem()
            )
            return Cbor.encode(
                buildCborMap {
                    put("nameSpaces", namespaces.toDataItem())
                    put("issuerAuth", RawCbor(issuerAuth))
                }
            )
        }

        suspend fun verifyCredential(keyBound: Boolean) {
            val docType = if (keyBound) mDLDocType else keylessDocType
            val document = documentStore.createDocument()
            val missingX5ChainCred = if (keyBound) {
                KeyBoundMdocCredential.create(
                    document = document,
                    asReplacementForIdentifier = null,
                    domain = "mdoc",
                    secureArea = secureArea,
                    docType = docType,
                    createKeySettings = SoftwareCreateKeySettings.Builder().build(),
                )
            } else {
                KeylessMdocCredential.create(
                    document = document,
                    asReplacementForIdentifier = null,
                    domain = "mdoc_keyless",
                    docType = docType,
                )
            }
            val missingX5ChainData = buildIssuerSigned(
                docType = docType,
                keyBoundCredential = missingX5ChainCred as? KeyBoundMdocCredential,
                includePayload = true,
                includeX5Chain = false,
            )
            val x5ChainError = assertFailsWith<IllegalArgumentException> {
                missingX5ChainCred.certify(missingX5ChainData)
            }
            assertTrue(
                x5ChainError.message?.contains("x5chain") == true,
                "Expected x5chain in message, got: ${x5ChainError.message}",
            )
            assertFalse(missingX5ChainCred.isCertified)

            val validUnprotectedData = buildIssuerSigned(
                docType = docType,
                keyBoundCredential = missingX5ChainCred as? KeyBoundMdocCredential,
                includePayload = true,
                includeX5Chain = true,
                x5ChainInProtected = false,
            )
            missingX5ChainCred.certify(validUnprotectedData)
            assertTrue(missingX5ChainCred.isCertified)
            assertEquals(harness.dsKey.certChain, (missingX5ChainCred as MdocCredential).issuerCertChain)

            val missingPayloadCred = if (keyBound) {
                KeyBoundMdocCredential.create(
                    document = document,
                    asReplacementForIdentifier = null,
                    domain = "mdoc",
                    secureArea = secureArea,
                    docType = docType,
                    createKeySettings = SoftwareCreateKeySettings.Builder().build(),
                )
            } else {
                KeylessMdocCredential.create(
                    document = document,
                    asReplacementForIdentifier = null,
                    domain = "mdoc_keyless",
                    docType = docType,
                )
            }
            val missingPayloadData = buildIssuerSigned(
                docType = docType,
                keyBoundCredential = missingPayloadCred as? KeyBoundMdocCredential,
                includePayload = false,
                includeX5Chain = true,
            )
            val payloadError = assertFailsWith<IllegalArgumentException> {
                missingPayloadCred.certify(missingPayloadData)
            }
            assertTrue(
                payloadError.message?.contains("payload") == true,
                "Expected payload in message, got: ${payloadError.message}",
            )
            assertFalse(missingPayloadCred.isCertified)

            val validProtectedData = buildIssuerSigned(
                docType = docType,
                keyBoundCredential = missingPayloadCred as? KeyBoundMdocCredential,
                includePayload = true,
                includeX5Chain = true,
                x5ChainInProtected = true,
            )
            missingPayloadCred.certify(validProtectedData)
            assertTrue(missingPayloadCred.isCertified)
            assertEquals(harness.dsKey.certChain, (missingPayloadCred as MdocCredential).issuerCertChain)
        }

        verifyCredential(keyBound = true)
        verifyCredential(keyBound = false)

        // Direct MdocCredentialCache.getParsed() check on both missing fields.
        val cache = MdocCredentialCache()
        assertFailsWith<IllegalArgumentException> {
            cache.getParsed(buildIssuerSigned(keylessDocType, null, includePayload = true, includeX5Chain = false))
        }
        assertFailsWith<IllegalArgumentException> {
            cache.getParsed(buildIssuerSigned(keylessDocType, null, includePayload = false, includeX5Chain = true))
        }
        val parsed = cache.getParsed(buildIssuerSigned(keylessDocType, null, includePayload = true, includeX5Chain = true))
        assertEquals(harness.dsKey.certChain, parsed.issuerCertChain)
    }
}
