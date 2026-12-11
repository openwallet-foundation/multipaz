package org.multipaz.trustmanagement

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Boolean
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1OctetString
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.OID
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509KeyUsage
import kotlin.time.Clock
import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509CertChainValidationException
import org.multipaz.cbor.toDataItem
import org.multipaz.crypto.buildX509Cert
import org.multipaz.mdoc.rical.Rical
import org.multipaz.mdoc.rical.RicalCertificateInfo
import org.multipaz.mdoc.rical.RicalTrustConstraint
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mdoc.rical.SignedRical
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.mdoc.vical.Vical
import org.multipaz.mdoc.vical.VicalCertificateInfo
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.toHex
import org.multipaz.util.truncateToWholeSeconds
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

class TrustManagerTest {

    lateinit var caCertificate: X509Cert
    lateinit var intermediateCertificate: X509Cert
    lateinit var dsCertificate: X509Cert

    lateinit var dsValidInThePastCertificate: X509Cert
    lateinit var dsValidInTheFutureCertificate: X509Cert

    lateinit var ca2Certificate: X509Cert
    lateinit var ds2Certificate: X509Cert

    // On Kotlin/JS, @BeforeTest using runTest is broken. Work around.
    private fun runTestWithSetup(block: suspend TestScope.() -> Unit) = runTest { setup(); block() }

    private suspend fun setup() {
        val now = Clock.System.now().truncateToWholeSeconds()

        val caKey = Crypto.createEcPrivateKey(EcCurve.P384)
        caCertificate = buildX509Cert(
            publicKey = caKey.publicKey,
            signingKey = AsymmetricKey.anonymous(caKey, caKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Test TrustManager CA"),
            issuer = X500Name.fromName("CN=Test TrustManager CA"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        val intermediateKey = Crypto.createEcPrivateKey(EcCurve.P384)
        intermediateCertificate = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = AsymmetricKey.anonymous(caKey, caKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Test TrustManager Intermediate CA"),
            issuer = caCertificate.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(caCertificate)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        val dsKey = Crypto.createEcPrivateKey(EcCurve.P384)
        dsCertificate = buildX509Cert(
            publicKey = dsKey.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediateKey, intermediateKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Test TrustManager DS"),
            issuer = intermediateCertificate.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediateCertificate)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val dsValidInThePastKey = Crypto.createEcPrivateKey(EcCurve.P384)
        dsValidInThePastCertificate = buildX509Cert(
            publicKey = dsValidInThePastKey.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediateKey, intermediateKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Test TrustManager DS Valid In The Past"),
            issuer = intermediateCertificate.subject,
            validFrom = now - 3.hours,
            validUntil = now - 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediateCertificate)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val dsValidInTheFutureKey = Crypto.createEcPrivateKey(EcCurve.P384)
        dsValidInTheFutureCertificate = buildX509Cert(
            publicKey = dsValidInTheFutureKey.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediateKey, intermediateKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Test TrustManager Valid In The Future"),
            issuer = intermediateCertificate.subject,
            validFrom = now + 1.hours,
            validUntil = now + 3.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediateCertificate)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val ca2Key = Crypto.createEcPrivateKey(EcCurve.P384)
        ca2Certificate = buildX509Cert(
            publicKey = ca2Key.publicKey,
            signingKey = AsymmetricKey.anonymous(ca2Key, ca2Key.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Test TrustManager CA2"),
            issuer = X500Name.fromName("CN=Test TrustManager CA2"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        val ds2Key = Crypto.createEcPrivateKey(EcCurve.P384)
        ds2Certificate = buildX509Cert(
            publicKey = ds2Key.publicKey,
            signingKey = AsymmetricKey.anonymous(ca2Key, ca2Key.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Test TrustManager DS2"),
            issuer = ca2Certificate.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(ca2Certificate)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }
    }

    @Test
    fun happyFlow() = runTestWithSetup {
        val trustManager = TrustManager(EphemeralStorage())

        trustManager.addX509Cert(intermediateCertificate, TrustMetadata())
        trustManager.addX509Cert(caCertificate, TrustMetadata())

        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(3, it.trustChain!!.certificates.size)
            assertEquals(caCertificate, it.trustChain.certificates.last())
        }
    }

    @Test
    fun validInThePast() = runTestWithSetup {
        val trustManager = TrustManager(EphemeralStorage())

        trustManager.addX509Cert(intermediateCertificate, TrustMetadata())
        trustManager.addX509Cert(caCertificate, TrustMetadata())

        trustManager.verify(listOf(dsValidInThePastCertificate)).let {
            assertIs<X509CertChainValidationException.Expired>(it.error)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
        }
    }

    @Test
    fun validInTheFuture() = runTestWithSetup {
        val trustManager = TrustManager(EphemeralStorage())

        trustManager.addX509Cert(intermediateCertificate, TrustMetadata())
        trustManager.addX509Cert(caCertificate, TrustMetadata())

        trustManager.verify(listOf(dsValidInTheFutureCertificate)).let {
            assertIs<X509CertChainValidationException.NotYetValid>(it.error)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
        }
    }

    @Test
    fun happyFlowWithOnlyIntermediateCertificate() = runTestWithSetup {
        val trustManager = TrustManager(EphemeralStorage())

        trustManager.addX509Cert(intermediateCertificate, TrustMetadata())

        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(intermediateCertificate, it.trustChain.certificates.last())
        }
    }

    @Test
    fun happyFlowWithChainOfTwo() = runTestWithSetup {
        val trustManager = TrustManager(EphemeralStorage())

        trustManager.addX509Cert(caCertificate, TrustMetadata())

        trustManager.verify(listOf(dsCertificate, intermediateCertificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(3, it.trustChain!!.certificates.size)
            assertEquals(caCertificate, it.trustChain.certificates.last())
        }
    }

    @Test
    fun happyFlowWithChainAlreadyContainingRoot() = runTestWithSetup {
        val trustManager = TrustManager(EphemeralStorage())

        trustManager.addX509Cert(caCertificate, TrustMetadata())

        trustManager.verify(listOf(dsCertificate, intermediateCertificate, caCertificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(3, it.trustChain!!.certificates.size)
            assertEquals(caCertificate, it.trustChain.certificates.last())
        }
    }

    @Test
    fun trustPointNotCaCert() = runTestWithSetup {
        val trustManager = TrustManager(EphemeralStorage())

        trustManager.addX509Cert(dsCertificate, TrustMetadata())

        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(1, it.trustChain!!.certificates.size)
            assertEquals(dsCertificate, it.trustChain.certificates.last())
        }
    }

    @Test
    fun happyFlowMultipleCerts() = runTestWithSetup {
        val trustManager = TrustManager(EphemeralStorage())

        trustManager.addX509Cert(intermediateCertificate, TrustMetadata())
        trustManager.addX509Cert(caCertificate, TrustMetadata())
        trustManager.addX509Cert(ca2Certificate, TrustMetadata())

        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(3, it.trustChain!!.certificates.size)
            assertEquals(caCertificate, it.trustChain.certificates.last())
        }

        trustManager.verify(listOf(ds2Certificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(ca2Certificate, it.trustChain.certificates.last())
        }
    }

    @Test
    fun noTrustPoints() = runTestWithSetup {
        val trustManager = TrustManager(EphemeralStorage())

        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }
    }

    @Test
    fun skiAlreadyExists() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)

        trustManager.addX509Cert(intermediateCertificate, TrustMetadata())
        trustManager.addX509Cert(caCertificate, TrustMetadata())
        val e = assertFailsWith(TrustEntryAlreadyExistsException::class) {
            trustManager.addX509Cert(caCertificate, TrustMetadata())
        }
        assertEquals("TrustPoint with given SubjectKeyIdentifier already exists", e.message)
    }

    private data class TestIaca(
        val elboniaIaca: X509Cert,
        val elboniaIacaKey: EcPrivateKey,
        val atlantisIaca: X509Cert,
        val atlantisIacaKey: EcPrivateKey,
        val encodedSignedVical: ByteString,
        val elboniaDs: X509Cert,
        val elboniaDsKey: EcPrivateKey,
    )

    private data class TestRical(
        val breweryReaderRootCert: X509Cert,
        val breweryReaderRootKey: EcPrivateKey,
        val breweryReaderCert: X509Cert,
        val breweryReaderKey: EcPrivateKey,
        val plumberReaderRootCert: X509Cert,
        val plumberReaderRootKey: EcPrivateKey,
        val encodedSignedRical: ByteString,
    )

    private suspend fun createTestIaca(
        now: Instant = Clock.System.now().truncateToWholeSeconds(),
    ): TestIaca {
        val validFrom = now - 10.minutes
        val validUntil = now + 10.minutes

        val elboniaIacaKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val elboniaIaca = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.anonymous(elboniaIacaKey),
            subject = X500Name.fromName("CN=Elbonia TrustManager CA"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = validFrom,
            validUntil = validUntil,
            issuerAltNameUrl = "https://example.com/elbonia/altname",
            crlUrl = "https://example.com/elbonia/crl"
        )
        val elboniaDsKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val elboniaDs = MdocUtil.generateDsCertificate(
            iacaKey = AsymmetricKey.X509CertifiedExplicit(
                privateKey = elboniaIacaKey,
                certChain = X509CertChain(listOf(elboniaIaca))
            ),
            dsKey = elboniaDsKey.publicKey,
            subject = X500Name.fromName("CN=Elbonia DS"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = validFrom,
            validUntil = validUntil
        )

        val atlantisIacaKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val atlantisIaca = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.anonymous(atlantisIacaKey),
            subject = X500Name.fromName("CN=Atlantis TrustManager CA"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = validFrom,
            validUntil = validUntil,
            issuerAltNameUrl = "https://example.com/atlantis/altname",
            crlUrl = "https://example.com/atlantis/crl"
        )

        val vical = Vical(
            version = "1",
            vicalProvider = "Test VICAL provider",
            date = now,
            nextUpdate = null,
            vicalIssueID = null,
            certificateInfos = listOf(
                VicalCertificateInfo(
                    certificate = elboniaIaca,
                    docTypes = listOf("org.iso.18013.5.1.mDL")
                ),
                VicalCertificateInfo(
                    certificate = atlantisIaca,
                    docTypes = listOf("org.iso.18013.5.1.mDL")
                )
            ),
            notAfter = null,
            vicalUrl = null,
            extensions = emptyMap(),
        )

        val vicalKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val vicalCert = buildX509Cert(
            publicKey = vicalKey.publicKey,
            signingKey = AsymmetricKey.anonymous(vicalKey, vicalKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Test VICAL provider"),
            issuer = X500Name.fromName("CN=Test VICAL provider"),
            validFrom = validFrom,
            validUntil = validUntil
        ) {
            includeSubjectKeyIdentifier()
        }

        val signedVical = SignedVical(vical, X509CertChain(listOf(vicalCert)))
        return TestIaca(
            elboniaIaca = elboniaIaca,
            elboniaIacaKey = elboniaIacaKey,
            atlantisIaca = atlantisIaca,
            atlantisIacaKey = atlantisIacaKey,
            encodedSignedVical = ByteString(
                signedVical.generate(AsymmetricKey.anonymous(vicalKey))
            ),
            elboniaDs = elboniaDs,
            elboniaDsKey = elboniaDsKey,
        )
    }

    private suspend fun createTestRical(
        now: Instant = Clock.System.now().truncateToWholeSeconds(),
    ): TestRical {
        val validFrom = now - 10.minutes
        val validUntil = now + 10.minutes

        val breweryReaderRootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val breweryReaderRootCert = MdocUtil.generateReaderRootCertificate(
            readerRootKey = AsymmetricKey.anonymous(breweryReaderRootKey),
            subject = X500Name.fromName("CN=Brewery TrustManager CA"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = validFrom,
            validUntil = validUntil,
            crlUrl = "https://example.com/brewery/crl"
        )
        val breweryReaderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val breweryReaderCert = MdocUtil.generateReaderCertificate(
            readerRootKey = AsymmetricKey.X509CertifiedExplicit(
                privateKey = breweryReaderRootKey,
                certChain = X509CertChain(listOf(breweryReaderRootCert))
            ),
            readerKey = breweryReaderKey.publicKey,
            dnsName = "brewery.multipaz.org",
            subject = X500Name.fromName("CN=Brewery"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = validFrom,
            validUntil = validUntil
        )

        val plumberReaderRootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val plumberReaderRootCert = MdocUtil.generateReaderRootCertificate(
            readerRootKey = AsymmetricKey.anonymous(plumberReaderRootKey),
            subject = X500Name.fromName("CN=Plumber TrustManager CA"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = validFrom,
            validUntil = validUntil,
            crlUrl = "https://example.com/plumber/crl"
        )

        val rical = Rical(
            type = Rical.RICAL_TYPE_READER_AUTHENTICATION,
            version = "1",
            provider = "Test RICAL provider",
            date = now,
            nextUpdate = null,
            notAfter = validUntil,
            certificateInfos = listOf(
                RicalCertificateInfo(
                    certificate = breweryReaderRootCert,
                ),
                RicalCertificateInfo(
                    certificate = plumberReaderRootCert,
                )
            ),
            id = 1L,
            latestRicalUrl = null,
            extensions = emptyMap(),
        )

        val ricalKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val ricalCert = buildX509Cert(
            publicKey = ricalKey.publicKey,
            signingKey = AsymmetricKey.anonymous(ricalKey, ricalKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Test RICAL provider"),
            issuer = X500Name.fromName("CN=Test RICAL provider"),
            validFrom = validFrom,
            validUntil = validUntil
        ) {
            includeSubjectKeyIdentifier()
        }

        val signedRical = SignedRical(rical, X509CertChain(listOf(ricalCert)))
        return TestRical(
            breweryReaderRootCert = breweryReaderRootCert,
            breweryReaderRootKey = breweryReaderRootKey,
            breweryReaderCert = breweryReaderCert,
            breweryReaderKey = breweryReaderKey,
            plumberReaderRootCert = plumberReaderRootCert,
            plumberReaderRootKey = plumberReaderRootKey,
            encodedSignedRical = ByteString(
                signedRical.generate(AsymmetricKey.anonymous(ricalKey))
            ),
        )
    }

    @Test
    fun updateMetadataX509() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)

        val entry = trustManager.addX509Cert(intermediateCertificate, TrustMetadata())
        assertEquals(setOf(
            intermediateCertificate.subjectKeyIdentifier!!.toHex(),
        ), trustManager.getTrustPoints().map { it.certificate.subjectKeyIdentifier!!.toHex() }.toSet())
        assertEquals(listOf(entry), trustManager.getEntries())

        val newEntry = trustManager.updateMetadata(entry,
            TrustMetadata(
                displayName = "New Display Name",
                displayIcon = ByteString(1, 2, 3),
                privacyPolicyUrl = "https://example.com/privacypolicy",
                testOnly = true
            )
        )
        assertNotEquals(newEntry, entry)
        assertEquals(listOf(newEntry), trustManager.getEntries())
        assertEquals("New Display Name", newEntry.metadata.displayName)
        assertEquals(ByteString(1, 2, 3), newEntry.metadata.displayIcon)
        assertEquals("https://example.com/privacypolicy", newEntry.metadata.privacyPolicyUrl)
        assertTrue(newEntry.metadata.testOnly)

        // Check verification now gets the new data...
        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(intermediateCertificate, it.trustChain.certificates.last())
            assertEquals(1, it.trustPoints.size)
            assertEquals(newEntry.metadata, it.trustPoints[0].metadata)
        }

        val otherTrustManager = TrustManager(storage)
        assertEquals(1, otherTrustManager.getEntries().size)
        val entryFromOtherTrustManager = otherTrustManager.getEntries().first()
        assertEquals(entryFromOtherTrustManager, newEntry)
    }

    @Test
    fun updateMetadataVical() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)

        val testIaca = createTestIaca()
        val entry = trustManager.addVical(testIaca.encodedSignedVical, TrustMetadata())

        val newEntry = trustManager.updateMetadata(entry,
            TrustMetadata(
                displayName = "New Display Name",
                displayIcon = ByteString(1, 2, 3),
                privacyPolicyUrl = "https://example.com/privacypolicy",
                testOnly = true
            )
        )
        assertNotEquals(newEntry, entry)
        assertEquals(listOf(newEntry), trustManager.getEntries())
        assertEquals("New Display Name", newEntry.metadata.displayName)
        assertEquals(ByteString(1, 2, 3), newEntry.metadata.displayIcon)
        assertEquals("https://example.com/privacypolicy", newEntry.metadata.privacyPolicyUrl)
        assertTrue(newEntry.metadata.testOnly)

        val otherTrustManager = TrustManager(storage)
        assertEquals(1, otherTrustManager.getEntries().size)
        val entryFromOtherTrustManager = otherTrustManager.getEntries().first()
        assertEquals(entryFromOtherTrustManager, newEntry)
    }

    @Test
    fun updateMetadataRical() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)

        val testRicalData = createTestRical()
        val entry = trustManager.addRical(testRicalData.encodedSignedRical, TrustMetadata())

        val newEntry = trustManager.updateMetadata(entry,
            TrustMetadata(
                displayName = "Updated RICAL Name",
                testOnly = true
            )
        )

        assertNotEquals(newEntry, entry)
        assertEquals(listOf(newEntry), trustManager.getEntries())
        assertEquals("Updated RICAL Name", newEntry.metadata.displayName)
        assertTrue(newEntry.metadata.testOnly)
    }

    @Test
    fun updateVicalBytes() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)

        // Generate two completely different signed VICALs
        val testIaca1 = createTestIaca()
        val testIaca2 = createTestIaca()

        val entry = trustManager.addVical(testIaca1.encodedSignedVical, TrustMetadata(displayName = "VICAL 1"))

        // Verify the original VICAL resolves trust correctly
        trustManager.verify(listOf(testIaca1.elboniaDs)).let {
            assertTrue(it.isTrusted)
        }
        trustManager.verify(listOf(testIaca2.elboniaDs)).let {
            assertFalse(it.isTrusted)
        }

        // Update the underlying bytes of the existing entry
        val updatedEntry = trustManager.updateVical(entry, testIaca2.encodedSignedVical)

        assertEquals(entry.identifier, updatedEntry.identifier)
        assertEquals("VICAL 1", updatedEntry.metadata.displayName) // Metadata should be preserved

        // Verify the new VICAL list now provides trust, and the old one no longer does
        trustManager.verify(listOf(testIaca1.elboniaDs)).let {
            assertFalse(it.isTrusted)
        }
        trustManager.verify(listOf(testIaca2.elboniaDs)).let {
            assertTrue(it.isTrusted)
        }

        // Verify updates are correctly persisted
        val otherTrustManager = TrustManager(storage)
        otherTrustManager.verify(listOf(testIaca2.elboniaDs)).let {
            assertTrue(it.isTrusted)
        }
    }

    @Test
    fun updateRicalBytes() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)

        // Generate two completely different signed RICALs
        val testRical1 = createTestRical()
        val testRical2 = createTestRical()

        val entry = trustManager.addRical(testRical1.encodedSignedRical, TrustMetadata(displayName = "RICAL 1"))

        // Verify the original RICAL resolves trust correctly
        trustManager.verify(listOf(testRical1.breweryReaderCert)).let {
            assertTrue(it.isTrusted)
        }
        trustManager.verify(listOf(testRical2.breweryReaderCert)).let {
            assertFalse(it.isTrusted)
        }

        // Update the underlying bytes of the existing entry
        val updatedEntry = trustManager.updateRical(entry, testRical2.encodedSignedRical)

        assertEquals(entry.identifier, updatedEntry.identifier)
        assertEquals("RICAL 1", updatedEntry.metadata.displayName) // Metadata should be preserved

        // Verify the new RICAL list now provides trust, and the old one no longer does
        trustManager.verify(listOf(testRical1.breweryReaderCert)).let {
            assertFalse(it.isTrusted)
        }
        trustManager.verify(listOf(testRical2.breweryReaderCert)).let {
            assertTrue(it.isTrusted)
        }

        // Verify updates are correctly persisted
        val otherTrustManager = TrustManager(storage)
        otherTrustManager.verify(listOf(testRical2.breweryReaderCert)).let {
            assertTrue(it.isTrusted)
        }
    }

    @Test
    fun deleteEntryX509() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)

        val entry = trustManager.addX509Cert(intermediateCertificate, TrustMetadata())
        assertEquals(setOf(
            intermediateCertificate.subjectKeyIdentifier!!.toHex(),
        ), trustManager.getTrustPoints().map { it.certificate.subjectKeyIdentifier!!.toHex() }.toSet())
        assertEquals(listOf(entry), trustManager.getEntries())

        // Check verification works
        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(intermediateCertificate, it.trustChain.certificates.last())
        }

        // Delete entry
        assertTrue(trustManager.deleteEntry(entry))

        // Check verification now fails
        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }

        // Check it's the same when reloading the TrustManager
        val otherTrustManager = TrustManager(storage)
        assertEquals(0, otherTrustManager.getEntries().size)

        otherTrustManager.verify(listOf(dsCertificate)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }
    }

    @Test
    fun deleteEntryVical() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)

        val testIaca = createTestIaca()
        val entry = trustManager.addVical(testIaca.encodedSignedVical, TrustMetadata())

        // Check verification works
        trustManager.verify(listOf(testIaca.elboniaDs)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(testIaca.elboniaIaca, it.trustChain.certificates.last())
        }

        // Delete entry
        assertTrue(trustManager.deleteEntry(entry))

        // Check verification now fails
        trustManager.verify(listOf(testIaca.elboniaDs)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }

        // Check it's the same when reloading the TrustManager
        val otherTrustManager = TrustManager(storage)
        assertEquals(0, otherTrustManager.getEntries().size)

        otherTrustManager.verify(listOf(testIaca.elboniaDs)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }
    }

    @Test
    fun addAndDeleteRical() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)

        val testRicalData = createTestRical()
        val entry = trustManager.addRical(testRicalData.encodedSignedRical, TrustMetadata())

        val entries = trustManager.getEntries()
        assertEquals(1, entries.size)
        assertTrue(entries[0] is TrustEntryRical)

        trustManager.verify(listOf(testRicalData.breweryReaderCert)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(testRicalData.breweryReaderRootCert, it.trustChain.certificates.last())
        }

        assertTrue(trustManager.deleteEntry(entry))
        assertEquals(0, trustManager.getEntries().size)

        trustManager.verify(listOf(testRicalData.breweryReaderCert)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
        }
    }

    @Test
    fun deleteAll() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)

        val entryX509 = trustManager.addX509Cert(intermediateCertificate, TrustMetadata())
        assertEquals(setOf(
            intermediateCertificate.subjectKeyIdentifier!!.toHex(),
        ), trustManager.getTrustPoints().map { it.certificate.subjectKeyIdentifier!!.toHex() }.toSet())

        val testIaca = createTestIaca()
        val entryVical = trustManager.addVical(testIaca.encodedSignedVical, TrustMetadata())

        assertEquals(setOf(entryX509, entryVical), trustManager.getEntries().toSet())

        // Check verification works
        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(intermediateCertificate, it.trustChain.certificates.last())
        }
        trustManager.verify(listOf(testIaca.elboniaDs)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(testIaca.elboniaIaca, it.trustChain.certificates.last())
        }

        trustManager.deleteAll()
        assertEquals(0, trustManager.getEntries().size)

        // Check verification now fails
        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }
        trustManager.verify(listOf(testIaca.elboniaDs)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }

        // Check it's the same when reloading the TrustManager
        val otherTrustManager = TrustManager(storage)
        assertEquals(0, otherTrustManager.getEntries().size)

        otherTrustManager.verify(listOf(dsCertificate)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }
        otherTrustManager.verify(listOf(testIaca.elboniaDs)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }
    }

    @Test
    fun persistence() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)

        val intermediaCertificateEntry = trustManager.addX509Cert(intermediateCertificate, TrustMetadata())
        val caCertificateEntry = trustManager.addX509Cert(caCertificate, TrustMetadata())
        val ca2CertificateEntry = trustManager.addX509Cert(ca2Certificate, TrustMetadata())
        assertEquals(setOf(
            caCertificate.subjectKeyIdentifier!!.toHex(),
            ca2Certificate.subjectKeyIdentifier!!.toHex(),
            intermediateCertificate.subjectKeyIdentifier!!.toHex(),
        ), trustManager.getTrustPoints().map { it.certificate.subjectKeyIdentifier!!.toHex() }.toSet())

        assertEquals(setOf(
            intermediaCertificateEntry,
            caCertificateEntry,
            ca2CertificateEntry
        ), trustManager.getEntries().toSet())

        assertTrue(trustManager.deleteEntry(ca2CertificateEntry))

        assertEquals(setOf(
            intermediaCertificateEntry,
            caCertificateEntry,
        ), trustManager.getEntries().toSet())

        assertEquals(setOf(
            caCertificate.subjectKeyIdentifier!!.toHex(),
            intermediateCertificate.subjectKeyIdentifier!!.toHex(),
        ), trustManager.getTrustPoints().map { it.certificate.subjectKeyIdentifier!!.toHex() }.toSet())
        assertFalse(trustManager.deleteEntry(ca2CertificateEntry))

        assertEquals(setOf(
            intermediaCertificateEntry,
            caCertificateEntry,
        ), trustManager.getEntries().toSet())

        // Now add the VICAL into the mix...
        val testIaca = createTestIaca()
        val vicalEntry = trustManager.addVical(testIaca.encodedSignedVical, TrustMetadata())
        assertEquals(setOf(
            caCertificate.subjectKeyIdentifier!!.toHex(),
            intermediateCertificate.subjectKeyIdentifier!!.toHex(),
            testIaca.elboniaIaca.subjectKeyIdentifier!!.toHex(),
            testIaca.atlantisIaca.subjectKeyIdentifier!!.toHex(),
        ), trustManager.getTrustPoints().map { it.certificate.subjectKeyIdentifier!!.toHex() }.toSet())

        assertEquals(setOf(
            intermediaCertificateEntry,
            caCertificateEntry,
            vicalEntry
        ), trustManager.getEntries().toSet())

        // Check we can remove the VICAL
        assertTrue(trustManager.deleteEntry(vicalEntry))
        assertFalse(trustManager.deleteEntry(vicalEntry))
        assertEquals(setOf(
            caCertificate.subjectKeyIdentifier!!.toHex(),
            intermediateCertificate.subjectKeyIdentifier!!.toHex(),
        ), trustManager.getTrustPoints().map { it.certificate.subjectKeyIdentifier!!.toHex() }.toSet())

        assertEquals(setOf(
            intermediaCertificateEntry,
            caCertificateEntry,
        ), trustManager.getEntries().toSet())

        // Add the VICAL back to check persistence...
        val vicalEntry2 = trustManager.addVical(testIaca.encodedSignedVical, TrustMetadata())
        assertEquals(setOf(
            caCertificate.subjectKeyIdentifier!!.toHex(),
            intermediateCertificate.subjectKeyIdentifier!!.toHex(),
            testIaca.elboniaIaca.subjectKeyIdentifier!!.toHex(),
            testIaca.atlantisIaca.subjectKeyIdentifier!!.toHex(),
        ), trustManager.getTrustPoints().map { it.certificate.subjectKeyIdentifier!!.toHex() }.toSet())

        assertEquals(setOf(
            intermediaCertificateEntry,
            caCertificateEntry,
            vicalEntry2
        ), trustManager.getEntries().toSet())

        val otherTrustManager = TrustManager(storage)
        assertEquals(setOf(
            caCertificate.subjectKeyIdentifier!!.toHex(),
            intermediateCertificate.subjectKeyIdentifier!!.toHex(),
            testIaca.elboniaIaca.subjectKeyIdentifier!!.toHex(),
            testIaca.atlantisIaca.subjectKeyIdentifier!!.toHex(),
        ), otherTrustManager.getTrustPoints().map { it.certificate.subjectKeyIdentifier!!.toHex() }.toSet())

        assertEquals(setOf(
            intermediaCertificateEntry,
            caCertificateEntry,
            vicalEntry2
        ), otherTrustManager.getEntries().toSet())

        val otherStorage = EphemeralStorage()
        val yetAnotherTrustManager = TrustManager(otherStorage)
        assertEquals(emptySet(), yetAnotherTrustManager.getTrustPoints().map { it.certificate.subjectKeyIdentifier!!.toHex() }.toSet())
    }

    @Test
    fun testVicalTrustManager() = runTestWithSetup {
        val now = Clock.System.now().truncateToWholeSeconds()
        val validFrom = now - 10.minutes
        val validUntil = now + 10.minutes

        val vicalKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val vicalCert = buildX509Cert(
            publicKey = vicalKey.publicKey,
            signingKey = AsymmetricKey.anonymous(vicalKey, vicalKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Test VICAL provider"),
            issuer = X500Name.fromName("CN=Test VICAL provider"),
            validFrom = validFrom,
            validUntil = validUntil
        ) {
            includeSubjectKeyIdentifier()
        }

        val vical = Vical(
            version = "1",
            vicalProvider = "Test VICAL provider",
            date = now,
            nextUpdate = null,
            vicalIssueID = null,
            certificateInfos = listOf(
                VicalCertificateInfo(
                    certificate = caCertificate,
                    docTypes = listOf("org.iso.18013.5.1.mDL")
                ),
                VicalCertificateInfo(
                    certificate = ca2Certificate,
                    docTypes = listOf("org.iso.18013.5.1.mDL")
                )
            ),
            notAfter = null,
            vicalUrl = null,
            extensions = emptyMap(),
        )
        val signedVical = SignedVical(vical, X509CertChain(listOf(vicalCert)))
        val trustManager = VicalTrustManager(signedVical)

        // Happy flow
        //
        trustManager.verify(listOf(dsCertificate, intermediateCertificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(3, it.trustChain!!.certificates.size)
            assertEquals(caCertificate, it.trustChain.certificates.last())
        }
        trustManager.verify(listOf(ds2Certificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(ca2Certificate, it.trustChain.certificates.last())
        }

        // DocType authorization checks (ISO/IEC 18013-5 clause 12.8.1)
        trustManager.verify(
            listOf(dsCertificate, intermediateCertificate),
            docType = "org.iso.18013.5.1.mDL"
        ).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(listOf("org.iso.18013.5.1.mDL"), it.authorizedDocTypes)
        }
        trustManager.verify(
            listOf(dsCertificate, intermediateCertificate),
            docType = "com.example.unauthorized"
        ).let {
            assertFalse(it.isTrusted)
            assertEquals(
                "DocType 'com.example.unauthorized' is not authorized by VICAL for certificate '${dsCertificate.subject.name}'",
                it.error?.message
            )
        }
        trustManager.verify(listOf(ds2Certificate), docType = "org.iso.18013.5.1.mDL").let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(listOf("org.iso.18013.5.1.mDL"), it.authorizedDocTypes)
        }
        trustManager.verify(listOf(ds2Certificate), docType = "com.example.unauthorized").let {
            assertFalse(it.isTrusted)
            assertEquals(
                "DocType 'com.example.unauthorized' is not authorized by VICAL for certificate '${ds2Certificate.subject.name}'",
                it.error?.message
            )
        }

        // Valid in the past
        //
        trustManager.verify(listOf(dsValidInThePastCertificate, intermediateCertificate)).let {
            assertIs<X509CertChainValidationException.Expired>(it.error)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
        }

        // Valid in the future
        //
        trustManager.verify(listOf(dsValidInTheFutureCertificate, intermediateCertificate)).let {
            assertIs<X509CertChainValidationException.NotYetValid>(it.error)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
        }

        // No trust point
        //
        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }

        val encodedSignedVical = ByteString(
            signedVical.generate(
                signingKey = AsymmetricKey.X509CertifiedExplicit(
                    certChain = X509CertChain(certificates = listOf(vicalCert)),
                    privateKey = vicalKey
                )
            )
        )

        // Check that when a VICAL is put into a TrustManager, the TrustPoint we get back is for the TrustManager
        // we put it into, not the VicalTrustManager used in the implementation of TrustManager
        val tm = TrustManager(
            storage = EphemeralStorage()
        )
        tm.addVical(
            encodedSignedVical = encodedSignedVical,
            metadata = TrustMetadata(displayName = "Our VICAL")
        )
        tm.verify(listOf(ds2Certificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(ca2Certificate, it.trustChain.certificates.last())
            assertEquals(1, it.trustPoints.size)
            assertEquals(tm, it.trustPoints.first().trustManager)
        }
    }

    @Test
    fun testRicalTrustManager() = runTestWithSetup {
        val testRical = createTestRical()

        val trustManager = RicalTrustManager(
            signedRical = SignedRical.parse(encodedSignedRical = testRical.encodedSignedRical.toByteArray())
        )

        // Happy flow
        //
        trustManager.verify(listOf(testRical.breweryReaderCert)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(testRical.breweryReaderRootCert, it.trustChain.certificates.last())
        }

        // No trust point
        //
        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }

        // Check that when a RICAL is put into a TrustManager, the TrustPoint we get back is for the TrustManager
        // we put it into, not the RicalTrustManager used in the implementation of TrustManager
        val tm = TrustManager(
            storage = EphemeralStorage()
        )
        tm.addRical(
            encodedSignedRical = testRical.encodedSignedRical,
            metadata = TrustMetadata(displayName = "Our RICAL")
        )
        tm.verify(listOf(testRical.breweryReaderCert)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(testRical.breweryReaderRootCert, it.trustChain.certificates.last())
            assertEquals(1, it.trustPoints.size)
            assertEquals(tm, it.trustPoints.first().trustManager)
        }
    }

    @Test
    fun testCompositeTrustManager() = runTestWithSetup {
        val tm1 = TrustManager(EphemeralStorage()).apply { addX509Cert(caCertificate, TrustMetadata()) }
        val tm2 = TrustManager(EphemeralStorage()).apply { addX509Cert(ca2Certificate, TrustMetadata()) }
        val trustManager = CompositeTrustManager(listOf(tm1, tm2))

        // Happy flow
        //
        trustManager.verify(listOf(dsCertificate, intermediateCertificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(3, it.trustChain!!.certificates.size)
            assertEquals(caCertificate, it.trustChain.certificates.last())
            assertEquals(1, it.trustPoints.size)
            // Check that TrustPoint.trustManager isn't rewritten.
            assertEquals(tm1, it.trustPoints.first().trustManager)
        }
        trustManager.verify(listOf(ds2Certificate)).let {
            assertEquals(null, it.error)
            assertTrue(it.isTrusted)
            assertEquals(2, it.trustChain!!.certificates.size)
            assertEquals(ca2Certificate, it.trustChain.certificates.last())
            assertEquals(1, it.trustPoints.size)
            // Check that TrustPoint.trustManager isn't rewritten.
            assertEquals(tm2, it.trustPoints.first().trustManager)
        }

        // No trust point
        //
        trustManager.verify(listOf(dsCertificate)).let {
            assertEquals("No trusted root certificate could not be found", it.error?.message)
            assertFalse(it.isTrusted)
            assertNull(it.trustChain)
            assertEquals(0, it.trustPoints.size)
        }
    }

    @Test
    fun concurrentReadsAndWrites() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)
        val coroutineCount = 50

        val testIaca = createTestIaca()

        // Launch multiple coroutines simultaneously on Default dispatcher
        withContext(Dispatchers.Default) {
            val deferreds = (0 until coroutineCount).map { index ->
                async {
                    if (index % 2 == 0) {
                        // Readers hitting the locked collections
                        val entries = trustManager.getEntries()
                        assertNotNull(entries)
                        trustManager.getTrustPoints()
                    } else {
                        // Writers dynamically appending entries under load
                        trustManager.addVical(testIaca.encodedSignedVical, TrustMetadata(displayName = "Concurrent Vical $index"))
                    }
                }
            }
            deferreds.awaitAll()
        }

        // Check state integrity
        val finalEntries = trustManager.getEntries()
        assertEquals(coroutineCount / 2, finalEntries.size)
    }

    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun eventFlowEmissions() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)
        var numEvents = 0

        val job = launch(UnconfinedTestDispatcher(testScheduler)) {
            trustManager.eventFlow.collect { event ->
                numEvents += 1
            }
        }

        // 1. Add Entry
        val entry = trustManager.addX509Cert(intermediateCertificate, TrustMetadata())
        assertEquals(1, numEvents)

        // 2. Update Entry
        val updatedEntry = trustManager.updateMetadata(entry, TrustMetadata(displayName = "Updated Name"))
        assertEquals(2, numEvents)

        // 3. Delete Entry
        val deleted = trustManager.deleteEntry(updatedEntry)
        assertTrue(deleted) // Ensure it actually found and deleted the entry
        assertEquals(3, numEvents)

        job.cancel()
    }

    @Test
    fun readerCertificateWithoutSki() = runTestWithSetup {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now().truncateToWholeSeconds()
        val cert = buildX509Cert(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.anonymous(key, key.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=No SKI Reader"),
            issuer = X500Name.fromName("CN=No SKI Reader Root"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }
        assertNull(cert.subjectKeyIdentifier)
        assertNull(cert.authorityKeyIdentifier)

        val trustManager = TrustManager(EphemeralStorage())
        val result = trustManager.verify(listOf(cert))
        assertFalse(result.isTrusted)
        assertEquals("No trusted root certificate could not be found", result.error?.message)
    }

    @Test
    fun readerCertificateWithSpoofedSkiRejected() = runTestWithSetup {
        val trustedKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now().truncateToWholeSeconds()
        val trustedCert = buildX509Cert(
            publicKey = trustedKey.publicKey,
            signingKey = AsymmetricKey.anonymous(trustedKey, trustedKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Trusted Reader"),
            issuer = X500Name.fromName("CN=Trusted Reader"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val trustManager = TrustManager(EphemeralStorage())
        trustManager.addX509Cert(trustedCert, TrustMetadata())

        // Attacker creates a separate key pair but copies the trusted certificate's SKI
        val attackerKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val attackerCert = buildX509Cert(
            publicKey = attackerKey.publicKey,
            signingKey = AsymmetricKey.anonymous(attackerKey, attackerKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=Attacker Reader"),
            issuer = X500Name.fromName("CN=Attacker Reader"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            addExtension(
                OID.X509_EXTENSION_SUBJECT_KEY_IDENTIFIER.oid,
                false,
                ASN1.encode(ASN1OctetString(trustedCert.subjectKeyIdentifier!!))
            )
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        assertContentEquals(trustedCert.subjectKeyIdentifier, attackerCert.subjectKeyIdentifier)
        assertNotEquals(trustedCert.ecPublicKey, attackerCert.ecPublicKey)

        val result = trustManager.verify(listOf(attackerCert))
        assertFalse(result.isTrusted)
        assertEquals("No trusted root certificate could not be found", result.error?.message)
    }

    @Test
    fun readerCertificateWithDifferentCertForSameKey() = runTestWithSetup {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now().truncateToWholeSeconds()
        val certInStore = buildX509Cert(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.anonymous(key, key.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Reader In Store"),
            issuer = X500Name.fromName("CN=Reader In Store"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val trustManager = TrustManager(EphemeralStorage())
        trustManager.addX509Cert(certInStore, TrustMetadata())

        // A different certificate (different serial number, subject name, validity) with the SAME public key
        val presentedCert = buildX509Cert(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.anonymous(key, key.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=Presented Reader"),
            issuer = X500Name.fromName("CN=Presented Reader"),
            validFrom = now - 2.hours,
            validUntil = now + 2.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        assertNotEquals(certInStore, presentedCert)
        assertEquals(certInStore.ecPublicKey, presentedCert.ecPublicKey)
        assertContentEquals(certInStore.subjectKeyIdentifier, presentedCert.subjectKeyIdentifier)

        val result = trustManager.verify(listOf(presentedCert))
        assertTrue(result.isTrusted)
        assertNull(result.error)
        assertEquals(1, result.trustPoints.size)
        assertEquals(certInStore, result.trustPoints[0].certificate)
    }

    @Test
    fun intermediateCaExpiredRejected() = runTestWithSetup {
        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val intermediateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now().truncateToWholeSeconds()

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Root CA"),
            issuer = X500Name.fromName("CN=Root CA"),
            validFrom = now - 10.hours,
            validUntil = now + 10.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        // Intermediate CA expired in the past
        val expiredIntermediateCert = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=Intermediate CA"),
            issuer = rootCert.subject,
            validFrom = now - 10.hours,
            validUntil = now - 2.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediateKey, intermediateKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(3L),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = expiredIntermediateCert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(expiredIntermediateCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val trustManager = TrustManager(EphemeralStorage())
        trustManager.addX509Cert(rootCert, TrustMetadata())

        // By default (validateCaValidity = true), verification fails because the intermediate CA is expired
        val resultDefault = trustManager.verify(listOf(leafCert, expiredIntermediateCert), now)
        assertFalse(resultDefault.isTrusted)
        assertIs<X509CertChainValidationException.Expired>(resultDefault.error)

        // When validateCaValidity = false, verification succeeds
        val resultNoCaValidity = trustManager.verify(
            listOf(leafCert, expiredIntermediateCert),
            now,
            validateCaValidity = false
        )
        assertTrue(resultNoCaValidity.isTrusted)
        assertNull(resultNoCaValidity.error)
    }

    @Test
    fun intermediateCaNotCaRejected() = runTestWithSetup {
        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val intermediateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now().truncateToWholeSeconds()

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Root CA"),
            issuer = X500Name.fromName("CN=Root CA"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        // Intermediate cert with basicConstraints cA = false
        val invalidIntermediateCert = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=Fake Intermediate"),
            issuer = rootCert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(false, null)
        }

        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediateKey, intermediateKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(3L),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = invalidIntermediateCert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(invalidIntermediateCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val trustManager = TrustManager(EphemeralStorage())
        trustManager.addX509Cert(rootCert, TrustMetadata())

        val result = trustManager.verify(listOf(leafCert, invalidIntermediateCert), now)
        assertFalse(result.isTrusted)
        assertIs<X509CertChainValidationException.BasicConstraintsNotCA>(result.error)
    }

    @Test
    fun intermediateCaPathLengthExceededRejected() = runTestWithSetup {
        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val intermediate1Key = Crypto.createEcPrivateKey(EcCurve.P256)
        val intermediate2Key = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now().truncateToWholeSeconds()

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Root CA"),
            issuer = X500Name.fromName("CN=Root CA"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        // Intermediate 1 has pathLenConstraint = 0 (can only sign end-entity certs, not further CAs)
        val intermediate1Cert = buildX509Cert(
            publicKey = intermediate1Key.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=Intermediate 1"),
            issuer = rootCert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, 0)
        }

        // Intermediate 2 is signed by Intermediate 1 (violating pathLenConstraint = 0 on Intermediate 1)
        val intermediate2Cert = buildX509Cert(
            publicKey = intermediate2Key.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediate1Key, intermediate1Key.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(3L),
            subject = X500Name.fromName("CN=Intermediate 2"),
            issuer = intermediate1Cert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediate1Cert)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediate2Key, intermediate2Key.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(4L),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = intermediate2Cert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediate2Cert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val trustManager = TrustManager(EphemeralStorage())
        trustManager.addX509Cert(rootCert, TrustMetadata())

        val result = trustManager.verify(listOf(leafCert, intermediate2Cert, intermediate1Cert), now)
        assertFalse(result.isTrusted)
        assertIs<X509CertChainValidationException.BasicConstraintsPathLength>(result.error)
    }

    @Test
    fun circularTrustPointsTerminates() = runTestWithSetup {
        val keyA = Crypto.createEcPrivateKey(EcCurve.P256)
        val keyB = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now().truncateToWholeSeconds()

        val certBTemp = buildX509Cert(
            publicKey = keyB.publicKey,
            signingKey = AsymmetricKey.anonymous(keyA, keyA.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=CA B"),
            issuer = X500Name.fromName("CN=CA A"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        // CA A is issued by CA B and has AKI pointing to CA B
        val certA = buildX509Cert(
            publicKey = keyA.publicKey,
            signingKey = AsymmetricKey.anonymous(keyB, keyB.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=CA A"),
            issuer = X500Name.fromName("CN=CA B"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(certBTemp)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        // CA B is issued by CA A and has AKI pointing to CA A
        val certB = buildX509Cert(
            publicKey = keyB.publicKey,
            signingKey = AsymmetricKey.anonymous(keyA, keyA.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=CA B"),
            issuer = X500Name.fromName("CN=CA A"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(certA)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(keyA, keyA.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(3L),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = certA.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(certA)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val trustManager = TrustManager(EphemeralStorage())
        trustManager.addX509Cert(certA, TrustMetadata())
        trustManager.addX509Cert(certB, TrustMetadata())

        // Verifying should terminate safely without hanging in an infinite loop
        val result = trustManager.verify(listOf(leafCert), now)
        assertTrue(result.isTrusted)
        assertEquals(2, result.trustPoints.size)
    }

    @Test
    fun intermediateCaMissingKeyUsageCertSignRejected() = runTestWithSetup {
        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val intermediateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now().truncateToWholeSeconds()

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Root CA"),
            issuer = X500Name.fromName("CN=Root CA"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        // Intermediate cert without KEY_CERT_SIGN
        val invalidIntermediateCert = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=Intermediate CA"),
            issuer = rootCert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            setBasicConstraints(true, null)
        }

        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediateKey, intermediateKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(3L),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = invalidIntermediateCert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(invalidIntermediateCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val trustManager = TrustManager(EphemeralStorage())
        trustManager.addX509Cert(rootCert, TrustMetadata())

        val result = trustManager.verify(listOf(leafCert, invalidIntermediateCert), now)
        assertFalse(result.isTrusted)
        assertIs<X509CertChainValidationException.KeyUsageMissing>(result.error)
    }

    @Test
    fun intermediateCaSubjectIssuerMismatchRejected() = runTestWithSetup {
        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val intermediateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now().truncateToWholeSeconds()

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Root CA"),
            issuer = X500Name.fromName("CN=Root CA"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        // Intermediate cert whose issuer does NOT match root cert subject
        val mismatchedIntermediateCert = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=Intermediate CA"),
            issuer = X500Name.fromName("CN=Different CA"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediateKey, intermediateKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(3L),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = mismatchedIntermediateCert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(mismatchedIntermediateCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val trustManager = TrustManager(EphemeralStorage())
        trustManager.addX509Cert(rootCert, TrustMetadata())

        val result = trustManager.verify(listOf(leafCert, mismatchedIntermediateCert), now)
        assertFalse(result.isTrusted)
        assertIs<X509CertChainValidationException.SubjectIssuerMismatch>(result.error)
    }

    @Test
    fun multiLevelCaChainValidation() = runTestWithSetup {
        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val intermediate1Key = Crypto.createEcPrivateKey(EcCurve.P256)
        val intermediate2Key = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now().truncateToWholeSeconds()

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Root CA"),
            issuer = X500Name.fromName("CN=Root CA"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, 2)
        }

        val intermediate1Cert = buildX509Cert(
            publicKey = intermediate1Key.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=Intermediate 1"),
            issuer = rootCert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, 1)
        }

        val intermediate2Cert = buildX509Cert(
            publicKey = intermediate2Key.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediate1Key, intermediate1Key.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(3L),
            subject = X500Name.fromName("CN=Intermediate 2"),
            issuer = intermediate1Cert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediate1Cert)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, 0)
        }

        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediate2Key, intermediate2Key.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(4L),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = intermediate2Cert.subject,
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediate2Cert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val trustManager = TrustManager(EphemeralStorage())
        trustManager.addX509Cert(rootCert, TrustMetadata())

        val result = trustManager.verify(listOf(leafCert, intermediate2Cert, intermediate1Cert), now)
        assertTrue(result.isTrusted)
        assertNull(result.error)
        assertEquals(1, result.trustPoints.size)
        assertEquals(rootCert, result.trustPoints[0].certificate)
        assertEquals(4, result.trustChain!!.certificates.size)
    }

    @Test
    fun leafCertificateExpiredWithValidateCaValidityFalseRejected() = runTestWithSetup {
        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val intermediateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now().truncateToWholeSeconds()

        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("CN=Root CA"),
            issuer = X500Name.fromName("CN=Root CA"),
            validFrom = now - 10.hours,
            validUntil = now + 10.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        val intermediateCert = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(2L),
            subject = X500Name.fromName("CN=Intermediate CA"),
            issuer = rootCert.subject,
            validFrom = now - 10.hours,
            validUntil = now + 10.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        // Leaf is expired
        val expiredLeafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediateKey, intermediateKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(3L),
            subject = X500Name.fromName("CN=Leaf"),
            issuer = intermediateCert.subject,
            validFrom = now - 10.hours,
            validUntil = now - 2.hours
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediateCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val trustManager = TrustManager(EphemeralStorage())
        trustManager.addX509Cert(rootCert, TrustMetadata())

        // Even with validateCaValidity = false, an expired leaf must be rejected
        val result = trustManager.verify(
            listOf(expiredLeafCert, intermediateCert),
            now,
            validateCaValidity = false
        )
        assertFalse(result.isTrusted)
        assertIs<X509CertChainValidationException.Expired>(result.error)
    }

    @Test
    fun testIacaSubjectDnMatching() = runTest {
        val now = Clock.System.now().truncateToWholeSeconds()
        val iacaKey = Crypto.createEcPrivateKey(EcCurve.P384)
        val iacaCert = buildX509Cert(
            publicKey = iacaKey.publicKey,
            signingKey = AsymmetricKey.anonymous(iacaKey, iacaKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("C=US,ST=California,CN=Test IACA"),
            issuer = X500Name.fromName("C=US,ST=California,CN=Test IACA"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        suspend fun createDsCert(subjectName: String): X509Cert {
            val dsKey = Crypto.createEcPrivateKey(EcCurve.P384)
            return buildX509Cert(
                publicKey = dsKey.publicKey,
                signingKey = AsymmetricKey.anonymous(iacaKey, iacaKey.curve.defaultSigningAlgorithm),
                serialNumber = ASN1Integer(1L),
                subject = X500Name.fromName(subjectName),
                issuer = iacaCert.subject,
                validFrom = now - 1.hours,
                validUntil = now + 1.hours
            ) {
                includeSubjectKeyIdentifier()
                setAuthorityKeyIdentifierToCertificate(iacaCert)
                setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            }
        }

        val trustManager = TrustManager(EphemeralStorage())
        trustManager.addX509Cert(iacaCert, TrustMetadata())

        val docType = "org.iso.18013.5.1.mDL"

        // 1. Both countryName and stateOrProvinceName match -> OK
        val dsMatching = createDsCert("C=US,ST=California,CN=Test DS Matching")
        trustManager.verify(listOf(dsMatching), now, docType = docType).let {
            assertTrue(it.isTrusted)
            assertNull(it.error)
        }

        // 2. State omitted on target cert -> OK (per 12.8.3 "if this element is present in both certificates")
        val dsStateOmitted = createDsCert("C=US,CN=Test DS State Omitted")
        trustManager.verify(listOf(dsStateOmitted), now, docType = docType).let {
            assertTrue(it.isTrusted)
            assertNull(it.error)
        }

        // 3. Country mismatch -> rejected when verifying an IACA/docType chain
        val dsCountryMismatch = createDsCert("C=CA,ST=California,CN=Test DS Country Mismatch")
        trustManager.verify(listOf(dsCountryMismatch), now, docType = docType).let {
            assertFalse(it.isTrusted)
            assertEquals(
                "Target certificate countryName 'CA' does not match IACA certificate countryName 'US'",
                it.error?.message
            )
        }

        // 4. State mismatch -> rejected when verifying an IACA/docType chain
        val dsStateMismatch = createDsCert("C=US,ST=Massachusetts,CN=Test DS State Mismatch")
        trustManager.verify(listOf(dsStateMismatch), now, docType = docType).let {
            assertFalse(it.isTrusted)
            assertEquals(
                "Target certificate stateOrProvinceName 'Massachusetts' does not match IACA certificate stateOrProvinceName 'California'",
                it.error?.message
            )
        }

        // 5. When docType is null (e.g. reader auth where root CA is not an IACA), DN checks do not apply
        trustManager.verify(listOf(dsCountryMismatch), now, docType = null).let {
            assertTrue(it.isTrusted)
            assertNull(it.error)
        }
    }

    @Test
    fun testReaderCaCrossBorderCertificates() = runTest {
        val now = Clock.System.now().truncateToWholeSeconds()
        val readerCaKey = Crypto.createEcPrivateKey(EcCurve.P384)
        val readerCaCert = buildX509Cert(
            publicKey = readerCaKey.publicKey,
            signingKey = AsymmetricKey.anonymous(readerCaKey, readerCaKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1L),
            subject = X500Name.fromName("C=US,ST=Virginia,O=International Reader Authority,CN=Reader CA Root"),
            issuer = X500Name.fromName("C=US,ST=Virginia,O=International Reader Authority,CN=Reader CA Root"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        suspend fun createReaderCert(subjectName: String): X509Cert {
            val readerKey = Crypto.createEcPrivateKey(EcCurve.P384)
            return buildX509Cert(
                publicKey = readerKey.publicKey,
                signingKey = AsymmetricKey.anonymous(readerCaKey, readerCaKey.curve.defaultSigningAlgorithm),
                serialNumber = ASN1Integer(1L),
                subject = X500Name.fromName(subjectName),
                issuer = readerCaCert.subject,
                validFrom = now - 1.hours,
                validUntil = now + 1.hours
            ) {
                includeSubjectKeyIdentifier()
                setAuthorityKeyIdentifierToCertificate(readerCaCert)
                setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            }
        }

        val readerTrustManager = TrustManager(EphemeralStorage())
        readerTrustManager.addX509Cert(readerCaCert, TrustMetadata())

        // A Reader CA (e.g. an international or commercial verifier authority) can legitimately
        // issue reader certificates to organizations across different states or countries.
        // Verifies that ISO/IEC 18013-5 12.8.3 IACA DN matching is not enforced for reader authentication.

        // 1. Cross-country reader certificate (Root CA: C=US, Reader cert: C=DE)
        val germanReaderCert = createReaderCert("C=DE,O=German Relying Party,CN=Reader Terminal DE")
        readerTrustManager.verify(listOf(germanReaderCert), now).let {
            assertTrue(it.isTrusted)
            assertNull(it.error)
            assertEquals(2, it.trustChain!!.certificates.size)
        }

        // 2. Cross-state reader certificate (Root CA: ST=Virginia, Reader cert: ST=California)
        val caliReaderCert = createReaderCert("C=US,ST=California,O=US Relying Party,CN=Reader Terminal CA")
        readerTrustManager.verify(listOf(caliReaderCert), now).let {
            assertTrue(it.isTrusted)
            assertNull(it.error)
            assertEquals(2, it.trustChain!!.certificates.size)
        }
    }

    @Test
    fun testVicalNotAfterEnforced() = runTestWithSetup {
        val now = Clock.System.now().truncateToWholeSeconds()
        val vicalNotAfter = now + 5.minutes

        val vicalKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val vicalCert = buildX509Cert(
            publicKey = vicalKey.publicKey,
            signingKey = AsymmetricKey.anonymous(vicalKey, vicalKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Test VICAL provider"),
            issuer = X500Name.fromName("CN=Test VICAL provider"),
            validFrom = now - 1.hours,
            validUntil = now + 1.hours
        ) {
            includeSubjectKeyIdentifier()
        }

        val vical = Vical(
            version = "1.0",
            vicalProvider = "Test VICAL provider",
            date = now,
            nextUpdate = null,
            notAfter = vicalNotAfter,
            vicalIssueID = 1L,
            certificateInfos = listOf(
                VicalCertificateInfo(
                    certificate = ca2Certificate,
                    docTypes = listOf("org.iso.18013.5.1.mDL")
                )
            ),
            vicalUrl = null,
            extensions = emptyMap(),
        )
        val signedVical = SignedVical(vical, X509CertChain(listOf(vicalCert)))
        val encodedSignedVical = ByteString(
            signedVical.generate(AsymmetricKey.anonymous(vicalKey, vicalKey.curve.defaultSigningAlgorithm))
        )
        val parsedVical = SignedVical.parse(encodedSignedVical.toByteArray())
        val vicalTrustManager = VicalTrustManager(parsedVical)

        // Direct VicalTrustManager: trusted before and at notAfter, untrusted after notAfter
        // (even though ds2Certificate and ca2Certificate are valid for another ~55 minutes).
        assertTrue(vicalTrustManager.verify(listOf(ds2Certificate), atTime = now).isTrusted)
        assertTrue(vicalTrustManager.verify(listOf(ds2Certificate), atTime = vicalNotAfter).isTrusted)
        vicalTrustManager.verify(listOf(ds2Certificate), atTime = vicalNotAfter + 1.minutes).let {
            assertFalse(it.isTrusted)
            assertNotNull(it.error)
        }

        // Persistent TrustManager (including after reload from storage)
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)
        trustManager.addVical(encodedSignedVical, TrustMetadata(displayName = "Expiring VICAL"))
        assertTrue(trustManager.verify(listOf(ds2Certificate), atTime = now).isTrusted)
        assertFalse(trustManager.verify(listOf(ds2Certificate), atTime = vicalNotAfter + 1.minutes).isTrusted)

        val reloadedTrustManager = TrustManager(storage)
        assertTrue(reloadedTrustManager.verify(listOf(ds2Certificate), atTime = now).isTrusted)
        assertFalse(reloadedTrustManager.verify(listOf(ds2Certificate), atTime = vicalNotAfter + 1.minutes).isTrusted)

        // If a standalone X509 trust point is also present, verification still succeeds via fallback
        reloadedTrustManager.addX509Cert(ca2Certificate, TrustMetadata(displayName = "Fallback CA2"))
        assertTrue(reloadedTrustManager.verify(listOf(ds2Certificate), atTime = vicalNotAfter + 1.minutes).isTrusted)
    }

    @Test
    fun testRicalNotAfterEnforced() = runTestWithSetup {
        val now = Clock.System.now().truncateToWholeSeconds()
        val ricalNotAfter = now + 5.minutes
        val validFrom = now - 1.hours
        val validUntil = now + 1.hours

        val readerRootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerRootCert = MdocUtil.generateReaderRootCertificate(
            readerRootKey = AsymmetricKey.anonymous(readerRootKey),
            subject = X500Name.fromName("CN=Expiring RICAL Reader Root"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = validFrom,
            validUntil = validUntil,
            crlUrl = "https://example.com/crl"
        )
        val readerKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val readerCert = MdocUtil.generateReaderCertificate(
            readerRootKey = AsymmetricKey.X509CertifiedExplicit(
                privateKey = readerRootKey,
                certChain = X509CertChain(listOf(readerRootCert))
            ),
            readerKey = readerKey.publicKey,
            dnsName = "reader.multipaz.org",
            subject = X500Name.fromName("CN=Reader"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = validFrom,
            validUntil = validUntil
        )

        val ricalKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val ricalCert = buildX509Cert(
            publicKey = ricalKey.publicKey,
            signingKey = AsymmetricKey.anonymous(ricalKey, ricalKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Test RICAL provider"),
            issuer = X500Name.fromName("CN=Test RICAL provider"),
            validFrom = validFrom,
            validUntil = validUntil
        ) {
            includeSubjectKeyIdentifier()
        }

        val rical = Rical(
            type = Rical.RICAL_TYPE_READER_AUTHENTICATION,
            version = "1.0",
            provider = "Test RICAL provider",
            date = now,
            nextUpdate = null,
            notAfter = ricalNotAfter,
            certificateInfos = listOf(RicalCertificateInfo(certificate = readerRootCert)),
            id = 1L,
            latestRicalUrl = null,
            extensions = emptyMap(),
        )
        val signedRical = SignedRical(rical, X509CertChain(listOf(ricalCert)))
        val encodedSignedRical = ByteString(
            signedRical.generate(AsymmetricKey.anonymous(ricalKey, ricalKey.curve.defaultSigningAlgorithm))
        )
        val parsedRical = SignedRical.parse(encodedSignedRical.toByteArray())
        val ricalTrustManager = RicalTrustManager(parsedRical)

        assertTrue(ricalTrustManager.verify(listOf(readerCert), atTime = now).isTrusted)
        assertTrue(ricalTrustManager.verify(listOf(readerCert), atTime = ricalNotAfter).isTrusted)
        ricalTrustManager.verify(listOf(readerCert), atTime = ricalNotAfter + 1.minutes).let {
            assertFalse(it.isTrusted)
            assertNotNull(it.error)
        }

        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)
        trustManager.addRical(encodedSignedRical, TrustMetadata(displayName = "Expiring RICAL"))
        assertTrue(trustManager.verify(listOf(readerCert), atTime = now).isTrusted)
        assertFalse(trustManager.verify(listOf(readerCert), atTime = ricalNotAfter + 1.minutes).isTrusted)

        val reloadedTrustManager = TrustManager(storage)
        assertTrue(reloadedTrustManager.verify(listOf(readerCert), atTime = now).isTrusted)
        assertFalse(reloadedTrustManager.verify(listOf(readerCert), atTime = ricalNotAfter + 1.minutes).isTrusted)
    }

    @Test
    fun testRicalBottomUpTrustConstraintsAndDateValidation() = runTest {
        val now = Clock.System.now().truncateToWholeSeconds()
        val validFrom = now - 5.minutes
        val validUntil = now + 30.minutes

        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer.fromRandom(numBits = 128),
            subject = X500Name.fromName("CN=Reader Root CA"),
            issuer = X500Name.fromName("CN=Reader Root CA"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setBasicConstraints(ca = true, pathLenConstraint = 1)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN, X509KeyUsage.CRL_SIGN))
        }
        val intermediateKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val intermediateCert = buildX509Cert(
            publicKey = intermediateKey.publicKey,
            signingKey = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer.fromRandom(numBits = 128),
            subject = X500Name.fromName("CN=Reader Intermediate CA"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            setBasicConstraints(ca = true, pathLenConstraint = 0)
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN, X509KeyUsage.CRL_SIGN))
        }
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(intermediateKey, intermediateKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer.fromRandom(numBits = 128),
            subject = X500Name.fromName("CN=Reader Leaf"),
            issuer = intermediateCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(intermediateCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val ricalKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val ricalCert = buildX509Cert(
            publicKey = ricalKey.publicKey,
            signingKey = AsymmetricKey.anonymous(ricalKey, ricalKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Test RICAL provider"),
            issuer = X500Name.fromName("CN=Test RICAL provider"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
        }

        val subCaConstraint = RicalTrustConstraint(
            extensions = mapOf("org.example.allowedSector" to "retail".toDataItem())
        )
        val rootCaConstraint = RicalTrustConstraint(
            extensions = mapOf("org.example.allowedSector" to "government".toDataItem())
        )
        val rical = Rical(
            type = Rical.RICAL_TYPE_READER_AUTHENTICATION,
            version = "1.0",
            provider = "Test RICAL provider",
            date = now,
            nextUpdate = null,
            notAfter = validUntil,
            certificateInfos = listOf(
                RicalCertificateInfo(
                    certificate = intermediateCert,
                    trustConstraints = listOf(subCaConstraint)
                ),
                RicalCertificateInfo(
                    certificate = rootCert,
                    trustConstraints = listOf(rootCaConstraint)
                ),
            ),
            id = 2L,
            latestRicalUrl = null,
            extensions = emptyMap(),
        )
        val signedRical = SignedRical(rical, X509CertChain(listOf(ricalCert)))
        val encodedSignedRical = signedRical.generate(
            AsymmetricKey.anonymous(ricalKey, ricalKey.curve.defaultSigningAlgorithm)
        )
        val parsedRical = SignedRical.parse(encodedSignedRical)

        // Default evaluator fails closed on unrecognized non-empty trustConstraints.
        val defaultTm = RicalTrustManager(parsedRical)
        assertEquals(2, defaultTm.getTrustPoints().size)
        assertFalse(defaultTm.verify(listOf(leafCert), atTime = now).isTrusted)

        // Annex F.3.2.7: Only the first (bottom-up) matching CertificateInfo's trustConstraints
        // (intermediateCert -> "retail") apply; rootCert's ("government") must not be combined/used.
        val evaluatedConstraints = mutableListOf<RicalTrustConstraint>()
        val retailTm = RicalTrustManager(parsedRical) { constraint, _ ->
            evaluatedConstraints.add(constraint)
            constraint.extensions["org.example.allowedSector"]?.asTstr == "retail"
        }
        val trustedResult = retailTm.verify(listOf(leafCert), atTime = now)
        assertTrue(trustedResult.isTrusted)
        assertEquals(listOf(subCaConstraint), evaluatedConstraints)

        val govOnlyTm = RicalTrustManager(parsedRical) { constraint, _ ->
            constraint.extensions["org.example.allowedSector"]?.asTstr == "government"
        }
        assertFalse(govOnlyTm.verify(listOf(leafCert), atTime = now).isTrusted)

        // Annex F.3.2.6: RICAL date shall not be in the future.
        val futureCheckResult = retailTm.verify(listOf(leafCert), atTime = now - 1.minutes)
        assertFalse(futureCheckResult.isTrusted)
        assertNotNull(futureCheckResult.error)

        // Empty RicalTrustConstraint() is satisfied by default evaluator; unknown otherInfo fails closed.
        val emptyConstraintRical = SignedRical(
            rical.copy(
                certificateInfos = listOf(
                    RicalCertificateInfo(
                        certificate = intermediateCert,
                        trustConstraints = listOf(RicalTrustConstraint())
                    )
                )
            ),
            X509CertChain(listOf(ricalCert))
        )
        assertTrue(RicalTrustManager(emptyConstraintRical).verify(listOf(leafCert), atTime = now).isTrusted)

        val otherInfoConstraintRical = SignedRical(
            rical.copy(
                certificateInfos = listOf(
                    RicalCertificateInfo(
                        certificate = intermediateCert,
                        trustConstraints = listOf(
                            RicalTrustConstraint(otherInfo = mapOf("futureKey" to true.toDataItem()))
                        )
                    )
                )
            ),
            X509CertChain(listOf(ricalCert))
        )
        assertFalse(RicalTrustManager(otherInfoConstraintRical).verify(listOf(leafCert), atTime = now).isTrusted)
    }

    @Test
    fun vicalFutureDateAndTamperedSignatureRejected() = runTestWithSetup {
        val storage = EphemeralStorage()
        val trustManager = TrustManager(storage)
        val testIaca = createTestIaca()
        val parsedVical = SignedVical.parse(testIaca.encodedSignedVical.toByteArray())

        // VicalTrustManager rejects verification when atTime < vical.date
        val vicalTm = VicalTrustManager(parsedVical)
        val futureCheck = vicalTm.verify(
            listOf(testIaca.elboniaDs),
            atTime = parsedVical.vical.date - 1.minutes
        )
        assertFalse(futureCheck.isTrusted)
        assertNotNull(futureCheck.error)

        // TrustManager.addVical and TrustManager.addRical verify COSE_Sign1 signatures by default
        val tamperedVicalBytes = testIaca.encodedSignedVical.toByteArray().also {
            it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xff).toByte()
        }
        assertFailsWith<Exception> {
            trustManager.addVical(ByteString(tamperedVicalBytes), TrustMetadata())
        }

        val testRical = createTestRical()
        val tamperedRicalBytes = testRical.encodedSignedRical.toByteArray().also {
            it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0xff).toByte()
        }
        assertFailsWith<Exception> {
            trustManager.addRical(ByteString(tamperedRicalBytes), TrustMetadata())
        }
    }

    @Test
    fun trustManagersRejectUnknownCriticalExtensionsWrappedCaAndMalformedDer() = runTestWithSetup {
        val now = Clock.System.now().truncateToWholeSeconds()
        val validFrom = now - 1.hours
        val validUntil = now + 1.hours
        val unknownCriticalOid = "1.3.6.1.4.1.99999.1"

        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootSigner = AsymmetricKey.anonymous(rootKey, rootKey.curve.defaultSigningAlgorithm)
        val rootCert = buildX509Cert(
            publicKey = rootKey.publicKey,
            signingKey = rootSigner,
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Strict Root CA"),
            issuer = X500Name.fromName("CN=Strict Root CA"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
        }

        val critRootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val critRootSigner = AsymmetricKey.anonymous(critRootKey, critRootKey.curve.defaultSigningAlgorithm)
        val critRootCert = buildX509Cert(
            publicKey = critRootKey.publicKey,
            signingKey = critRootSigner,
            serialNumber = ASN1Integer(2),
            subject = X500Name.fromName("CN=Critical Root CA"),
            issuer = X500Name.fromName("CN=Critical Root CA"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setKeyUsage(setOf(X509KeyUsage.KEY_CERT_SIGN))
            setBasicConstraints(true, null)
            addExtension(unknownCriticalOid, true, byteArrayOf(0x05, 0x00))
        }

        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val validLeafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootSigner,
            serialNumber = ASN1Integer(3),
            subject = X500Name.fromName("CN=Valid Leaf"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val nonCritLeafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootSigner,
            serialNumber = ASN1Integer(4),
            subject = X500Name.fromName("CN=NonCrit Leaf"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            addExtension(unknownCriticalOid, false, byteArrayOf(0x05, 0x00))
        }

        val critLeafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = rootSigner,
            serialNumber = ASN1Integer(5),
            subject = X500Name.fromName("CN=Crit Leaf"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            addExtension(unknownCriticalOid, true, byteArrayOf(0x05, 0x00))
        }

        val nonMinimalLeafCert = X509Cert(
            ByteString(wrapTbsWithNonMinimalLength(validLeafCert.encoded.toByteArray()))
        )

        val wrappedSubKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val wrappedSubCert = buildX509Cert(
            publicKey = wrappedSubKey.publicKey,
            signingKey = rootSigner,
            serialNumber = ASN1Integer(6),
            subject = X500Name.fromName("CN=Wrapped Subscriber"),
            issuer = rootCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(rootCert)
            addExtension(
                "2.5.29.4294967315",
                false,
                ASN1.encode(ASN1Sequence(listOf(ASN1Boolean(true))))
            )
            addExtension(
                "2.5.29.4294967311",
                false,
                ASN1.encode(X509KeyUsage.encodeSet(setOf(X509KeyUsage.KEY_CERT_SIGN)))
            )
        }
        val forgedLeafCert = buildX509Cert(
            publicKey = leafKey.publicKey,
            signingKey = AsymmetricKey.anonymous(wrappedSubKey, wrappedSubKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(7),
            subject = X500Name.fromName("CN=Forged Leaf"),
            issuer = wrappedSubCert.subject,
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
            setAuthorityKeyIdentifierToCertificate(wrappedSubCert)
            setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        }

        val localTrustManager = TrustManager(EphemeralStorage()).apply {
            addX509Cert(rootCert, TrustMetadata(displayName = "Strict Root"))
            addX509Cert(critRootCert, TrustMetadata(displayName = "Crit Root"))
        }

        val vicalProviderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val vicalProviderCert = buildX509Cert(
            publicKey = vicalProviderKey.publicKey,
            signingKey = AsymmetricKey.anonymous(vicalProviderKey, vicalProviderKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(10),
            subject = X500Name.fromName("CN=VICAL Provider"),
            issuer = X500Name.fromName("CN=VICAL Provider"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
        }
        val signedVical = SignedVical(
            vical = Vical(
                version = "1.0",
                vicalProvider = "VICAL Provider",
                date = now,
                nextUpdate = null,
                vicalIssueID = null,
                certificateInfos = listOf(
                    VicalCertificateInfo(certificate = rootCert, docTypes = listOf("org.iso.18013.5.1.mDL")),
                    VicalCertificateInfo(certificate = critRootCert, docTypes = listOf("org.iso.18013.5.1.mDL")),
                ),
                notAfter = null,
                vicalUrl = null,
                extensions = emptyMap(),
            ),
            vicalProviderCertificateChain = X509CertChain(listOf(vicalProviderCert)),
        )
        val vicalTrustManager = VicalTrustManager(signedVical)

        val ricalProviderKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val ricalProviderCert = buildX509Cert(
            publicKey = ricalProviderKey.publicKey,
            signingKey = AsymmetricKey.anonymous(ricalProviderKey, ricalProviderKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(11),
            subject = X500Name.fromName("CN=RICAL Provider"),
            issuer = X500Name.fromName("CN=RICAL Provider"),
            validFrom = validFrom,
            validUntil = validUntil,
        ) {
            includeSubjectKeyIdentifier()
        }
        val signedRical = SignedRical(
            rical = Rical(
                type = Rical.RICAL_TYPE_READER_AUTHENTICATION,
                version = "1.0",
                provider = "RICAL Provider",
                date = now,
                nextUpdate = null,
                notAfter = validUntil,
                certificateInfos = listOf(
                    RicalCertificateInfo(certificate = rootCert),
                    RicalCertificateInfo(certificate = critRootCert),
                ),
                id = 1L,
                latestRicalUrl = null,
                extensions = emptyMap(),
            ),
            ricalProviderCertificateChain = X509CertChain(listOf(ricalProviderCert)),
        )
        val ricalTrustManager = RicalTrustManager(signedRical)

        val trustManagers: List<TrustManagerInterface> = listOf(
            localTrustManager,
            vicalTrustManager,
            ricalTrustManager,
        )
        for (tm in trustManagers) {
            assertTrue(tm.verify(listOf(validLeafCert), atTime = now).isTrusted)
            assertTrue(tm.verify(listOf(nonCritLeafCert), atTime = now).isTrusted)

            val wrappedRes = tm.verify(listOf(forgedLeafCert, wrappedSubCert), atTime = now)
            assertFalse(wrappedRes.isTrusted)
            assertNull(wrappedRes.trustChain)
            assertIs<X509CertChainValidationException.KeyUsageMissing>(wrappedRes.error)

            val critRes = tm.verify(listOf(critLeafCert), atTime = now)
            assertFalse(critRes.isTrusted)
            assertNull(critRes.trustChain)
            assertIs<X509CertChainValidationException.UnknownCriticalExtension>(critRes.error)

            val nonMinRes = tm.verify(listOf(nonMinimalLeafCert), atTime = now)
            assertFalse(nonMinRes.isTrusted)
            assertNull(nonMinRes.trustChain)
            assertIs<X509CertChainValidationException.MalformedCertificate>(nonMinRes.error)

            val singleCritRes = tm.verify(listOf(critRootCert), atTime = now)
            assertFalse(singleCritRes.isTrusted)
            assertNull(singleCritRes.trustChain)
            assertIs<X509CertChainValidationException.UnknownCriticalExtension>(singleCritRes.error)
        }
    }

    @Test
    fun vicalAndRicalPropagateTestOnlyMetadata() = runTestWithSetup {
        val now = Clock.System.now().truncateToWholeSeconds()

        val testIaca = createTestIaca(now)
        val testRical = createTestRical(now)

        val storage = EphemeralStorage()
        val tm = TrustManager(storage)
        val vicalEntry = tm.addVical(
            testIaca.encodedSignedVical,
            TrustMetadata(displayName = "Test VICAL", testOnly = true),
        )
        val ricalEntry = tm.addRical(
            testRical.encodedSignedRical,
            TrustMetadata(displayName = "Prod RICAL", testOnly = false),
        )

        val vicalVerify = tm.verify(
            listOf(testIaca.elboniaDs),
            atTime = now,
            docType = "org.iso.18013.5.1.mDL",
        )
        assertTrue(vicalVerify.isTrusted)
        assertTrue(vicalVerify.trustPoints.single().metadata.testOnly)
        assertTrue(tm.getTrustPoints().first { it.certificate == testIaca.elboniaIaca }.metadata.testOnly)

        val ricalVerifyBefore = tm.verify(listOf(testRical.breweryReaderCert), atTime = now)
        assertTrue(ricalVerifyBefore.isTrusted)
        assertFalse(ricalVerifyBefore.trustPoints.single().metadata.testOnly)

        // Updating entry metadata to testOnly = true propagates to both verify() and getTrustPoints(),
        // and updating VICAL entry back to false clears it.
        tm.updateMetadata(ricalEntry, TrustMetadata(displayName = "Test RICAL", testOnly = true))
        tm.updateMetadata(vicalEntry, TrustMetadata(displayName = "Prod VICAL", testOnly = false))

        val ricalVerifyAfter = tm.verify(listOf(testRical.breweryReaderCert), atTime = now)
        assertTrue(ricalVerifyAfter.isTrusted)
        assertTrue(ricalVerifyAfter.trustPoints.single().metadata.testOnly)
        assertTrue(tm.getTrustPoints().first { it.certificate == testRical.breweryReaderRootCert }.metadata.testOnly)

        val vicalVerifyUpdated = tm.verify(
            listOf(testIaca.elboniaDs),
            atTime = now,
            docType = "org.iso.18013.5.1.mDL",
        )
        assertTrue(vicalVerifyUpdated.isTrusted)
        assertFalse(vicalVerifyUpdated.trustPoints.single().metadata.testOnly)

        // Verify persistence after reloading TrustManager from storage.
        val reloaded = TrustManager(storage)
        assertTrue(
            reloaded.verify(listOf(testRical.breweryReaderCert), atTime = now)
                .trustPoints.single().metadata.testOnly
        )
        assertFalse(
            reloaded.verify(listOf(testIaca.elboniaDs), atTime = now, docType = "org.iso.18013.5.1.mDL")
                .trustPoints.single().metadata.testOnly
        )
    }

    @Test
    fun configurableTrustManagerPropagatesTestOnlyAndClearsOnSetEntries() = runTestWithSetup {
        val now = Clock.System.now().truncateToWholeSeconds()

        val testIaca = createTestIaca(now)
        val testRical = createTestRical(now)

        val ctm = ConfigurableTrustManager(
            identifier = "test-configurable",
            entries = listOf(
                TrustEntryVical(
                    identifier = "vical-0",
                    metadata = TrustMetadata(displayName = "Test VICAL", testOnly = true),
                    encodedSignedVical = testIaca.encodedSignedVical,
                ),
                TrustEntryRical(
                    identifier = "rical-0",
                    metadata = TrustMetadata(displayName = "Test RICAL", testOnly = true),
                    encodedSignedRical = testRical.encodedSignedRical,
                ),
            ),
        )

        val vicalVerify = ctm.verify(
            listOf(testIaca.elboniaDs),
            atTime = now,
            docType = "org.iso.18013.5.1.mDL",
        )
        assertTrue(vicalVerify.isTrusted)
        assertTrue(vicalVerify.trustPoints.single().metadata.testOnly)
        assertTrue(ctm.getTrustPoints().first { it.certificate == testIaca.elboniaIaca }.metadata.testOnly)

        val ricalVerify = ctm.verify(listOf(testRical.breweryReaderCert), atTime = now)
        assertTrue(ricalVerify.isTrusted)
        assertTrue(ricalVerify.trustPoints.single().metadata.testOnly)
        assertTrue(ctm.getTrustPoints().first { it.certificate == testRical.breweryReaderRootCert }.metadata.testOnly)

        // Updating entries replaces prior trust points cleanly rather than accumulating them.
        ctm.setEntries(emptyList())
        assertTrue(ctm.getTrustPoints().isEmpty())
        assertFalse(ctm.verify(listOf(testIaca.elboniaDs), atTime = now, docType = "org.iso.18013.5.1.mDL").isTrusted)
        assertFalse(ctm.verify(listOf(testRical.breweryReaderCert), atTime = now).isTrusted)

        // Duplicate X.509 SKI keeps the first entry (preserves testOnly = true instead of overwriting).
        ctm.setEntries(
            listOf(
                TrustEntryX509Cert(
                    identifier = "dup-test",
                    metadata = TrustMetadata(displayName = "First Test IACA", testOnly = true),
                    certificate = testIaca.elboniaIaca,
                ),
                TrustEntryX509Cert(
                    identifier = "dup-prod",
                    metadata = TrustMetadata(displayName = "Second Prod IACA", testOnly = false),
                    certificate = testIaca.elboniaIaca,
                ),
            )
        )
        assertEquals(2, ctm.getEntries().size)
        val dupVerify = ctm.verify(listOf(testIaca.elboniaDs), atTime = now)
        assertTrue(dupVerify.isTrusted)
        assertTrue(dupVerify.trustPoints.single().metadata.testOnly)
    }

    @Test
    fun ricalTrustManagerRejectsExpiredNotAfter() = runTestWithSetup {
        val now = Clock.System.now().truncateToWholeSeconds()
        val validFrom = now - 10.minutes
        val certValidUntil = now + 20.minutes
        val ricalNotAfter = now + 2.minutes

        val rootKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val rootCert = MdocUtil.generateReaderRootCertificate(
            readerRootKey = AsymmetricKey.anonymous(rootKey),
            subject = X500Name.fromName("CN=Short-Lived RICAL Reader CA"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = validFrom,
            validUntil = certValidUntil,
            crlUrl = "https://example.com/crl",
        )
        val leafKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val leafCert = MdocUtil.generateReaderCertificate(
            readerRootKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(rootCert)), rootKey),
            readerKey = leafKey.publicKey,
            dnsName = "reader.example.com",
            subject = X500Name.fromName("CN=Reader Leaf"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = validFrom,
            validUntil = certValidUntil,
        )
        val ricalKey = Crypto.createEcPrivateKey(EcCurve.P256)
        val ricalCert = buildX509Cert(
            publicKey = ricalKey.publicKey,
            signingKey = AsymmetricKey.anonymous(ricalKey, ricalKey.curve.defaultSigningAlgorithm),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Test RICAL Signer"),
            issuer = X500Name.fromName("CN=Test RICAL Signer"),
            validFrom = validFrom,
            validUntil = certValidUntil,
        ) {
            includeSubjectKeyIdentifier()
        }
        val signedRical = SignedRical(
            rical = Rical(
                type = Rical.RICAL_TYPE_READER_AUTHENTICATION,
                version = "1.0",
                provider = "Test RICAL",
                date = validFrom,
                nextUpdate = null,
                notAfter = ricalNotAfter,
                certificateInfos = listOf(RicalCertificateInfo(certificate = rootCert)),
                id = 42L,
                latestRicalUrl = null,
                extensions = emptyMap(),
            ),
            ricalProviderCertificateChain = X509CertChain(listOf(ricalCert)),
        )
        val encoded = signedRical.generate(AsymmetricKey.anonymous(ricalKey))
        val rtm = RicalTrustManager(SignedRical.parse(encoded), "test-rical")

        // Trusted at <= rical.notAfter
        assertTrue(rtm.verify(listOf(leafCert, rootCert), atTime = now).isTrusted)
        assertTrue(rtm.verify(listOf(leafCert, rootCert), atTime = ricalNotAfter).isTrusted)

        // Rejected once atTime > rical.notAfter even while leaf & root X.509 certificates remain valid
        val expiredResult = rtm.verify(listOf(leafCert, rootCert), atTime = ricalNotAfter + 1.minutes)
        assertFalse(expiredResult.isTrusted)
        assertNotNull(expiredResult.error)
    }
}

private fun wrapTbsWithNonMinimalLength(signedDer: ByteArray): ByteArray {
    val outerSeq = ASN1.decode(signedDer) as ASN1Sequence
    val tbsContent = ASN1.encode(outerSeq.elements[0] as ASN1Sequence)
    val sigAlgEncoded = ASN1.encode(outerSeq.elements[1])
    val sigBitStringEncoded = ASN1.encode(outerSeq.elements[2])
    val tbsHeaderLen = when {
        (tbsContent[1].toInt() and 0x80) == 0 -> 2
        else -> 2 + (tbsContent[1].toInt() and 0x7f)
    }
    val tbsValue = tbsContent.copyOfRange(tbsHeaderLen, tbsContent.size)
    val patchedTbs = byteArrayOf(
        0x30.toByte(),
        0x83.toByte(),
        0x00,
        ((tbsValue.size ushr 8) and 0xff).toByte(),
        (tbsValue.size and 0xff).toByte(),
    ) + tbsValue
    val outerValue = patchedTbs + sigAlgEncoded + sigBitStringEncoded
    val outerLen = outerValue.size
    val outerHeader = when {
        outerLen < 0x80 -> byteArrayOf(0x30, outerLen.toByte())
        outerLen <= 0xff -> byteArrayOf(0x30, 0x81.toByte(), outerLen.toByte())
        else -> byteArrayOf(0x30, 0x82.toByte(), (outerLen ushr 8).toByte(), outerLen.toByte())
    }
    return outerHeader + outerValue
}