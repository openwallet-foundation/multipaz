package org.multipaz.legacytestapp

import kotlinx.coroutines.test.runTest
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.trustmanagement.ConfigurableTrustManager
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.toHex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

class LegacyTestAppBundledCertsTest {

    private suspend fun generateDsKey(
        algorithm: Algorithm,
        iacaKey: AsymmetricKey.X509Certified,
        now: Instant,
    ): AsymmetricKey.X509CertifiedExplicit {
        val priv = when {
            algorithm.isMlDsa -> Crypto.createMlDsaPrivateKey(algorithm)
            algorithm.isHybridSigning -> Crypto.createHybridPrivateKey(algorithm)
            else -> Crypto.createEcPrivateKey(algorithm.curve!!)
        }
        val cert = try {
            MdocUtil.generateDsCertificate(
                iacaKey = iacaKey,
                dsKey = priv.publicKey,
                subject = X500Name.fromName("C=US,CN=OWF Multipaz TEST DS ($algorithm)"),
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = now - 1.days,
                validUntil = now + 365.days,
            )
        } catch (e: Throwable) {
            priv.close()
            throw e
        }
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(cert)),
            privateKey = priv,
            algorithm = algorithm,
        )
    }

    @Test
    fun testBundledIacasValidateAndSignDsCerts() = runTest {
        val checkTime = Instant.parse("2027-01-01T00:00:00Z")

        val ecCert = LegacyTestAppBundledCerts.iacaCert
        val pqCert = LegacyTestAppBundledCerts.iacaCertPq
        val pqtCert = LegacyTestAppBundledCerts.iacaCertPqt

        assertEquals("ab651be056c29053f1dd7f6ce487be68de60c9f5", ecCert.subjectKeyIdentifier?.toHex())
        assertEquals("d5d4d51ff36aaa00a67a37b712f458b3d6e2f9e7", pqCert.subjectKeyIdentifier?.toHex())
        assertEquals("3af41c45b30d4b074b629f7489d81ff0a8ede63f", pqtCert.subjectKeyIdentifier?.toHex())

        assertTrue(Crypto.digest(Algorithm.SHA256, ecCert.encoded.toByteArray()).toHex().startsWith("3a7c05a9a461057c"))
        assertTrue(Crypto.digest(Algorithm.SHA256, pqCert.encoded.toByteArray()).toHex().startsWith("73823bc6c0e1d546"))
        assertTrue(Crypto.digest(Algorithm.SHA256, pqtCert.encoded.toByteArray()).toHex().startsWith("eeeffaea918efee3"))

        assertEquals(EcCurve.P384, (ecCert.publicKey as EcPublicKey).curve)
        assertEquals(Algorithm.ML_DSA_65, (pqCert.publicKey as MlDsaPublicKey).algorithm)
        assertEquals(Algorithm.ML_DSA_65_ES384, (pqtCert.publicKey as HybridPublicKey).algorithm)

        for (cert in listOf(ecCert, pqCert, pqtCert)) {
            assertEquals(true, cert.basicConstraints?.first)
            assertTrue(X509KeyUsage.KEY_CERT_SIGN in cert.keyUsage)
            cert.verify(cert.publicKey)
            X509CertChain(listOf(cert)).validate(validateAt = checkTime)
        }

        val entries = LegacyTestAppBundledCerts.createBuiltInIssuerTrustEntries()
        assertEquals(3, entries.size)
        assertTrue(entries.all { it.metadata.testOnly })

        val trustManager = ConfigurableTrustManager(
            identifier = "legacyBundledIacas",
            entries = entries,
        )

        val ecPriv = LegacyTestAppBundledCerts.iacaPrivateKey.duplicate()
        val pqPriv = LegacyTestAppBundledCerts.iacaPrivateKeyPq.duplicate()
        val pqtPriv = LegacyTestAppBundledCerts.iacaPrivateKeyPqt.duplicate()
        val ecIaca = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(ecCert)), ecPriv)
        val pqIaca = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(pqCert)), pqPriv, pqPriv.algorithm)
        val pqtIaca = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(pqtCert)), pqtPriv, pqtPriv.algorithm)

        val dsEc = generateDsKey(Algorithm.ESP256, ecIaca, checkTime)
        val dsPq = generateDsKey(Algorithm.ML_DSA_65, pqIaca, checkTime)
        val dsPqt = generateDsKey(Algorithm.ML_DSA_65_ES256, pqtIaca, checkTime)

        val rogueEcPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        val roguePqPriv = Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)
        val roguePqtPriv = Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384)
        var dsEcRogue: AsymmetricKey.X509CertifiedExplicit? = null
        var dsPqRogue: AsymmetricKey.X509CertifiedExplicit? = null
        var dsPqtRogue: AsymmetricKey.X509CertifiedExplicit? = null

        try {
            val ecTrust = trustManager.verify(dsEc.certChain.certificates, atTime = checkTime)
            assertTrue(ecTrust.isTrusted)
            assertEquals("OWF Multipaz TestApp Issuer", ecTrust.trustPoints.single().metadata.displayName)
            assertTrue(ecTrust.trustPoints.single().metadata.testOnly)

            val pqTrust = trustManager.verify(dsPq.certChain.certificates, atTime = checkTime)
            assertTrue(pqTrust.isTrusted)
            assertEquals("OWF Multipaz TestApp Issuer (PQ)", pqTrust.trustPoints.single().metadata.displayName)
            assertTrue(pqTrust.trustPoints.single().metadata.testOnly)

            val pqtTrust = trustManager.verify(dsPqt.certChain.certificates, atTime = checkTime)
            assertTrue(pqtTrust.isTrusted)
            assertEquals("OWF Multipaz TestApp Issuer (PQ/T)", pqtTrust.trustPoints.single().metadata.displayName)
            assertTrue(pqtTrust.trustPoints.single().metadata.testOnly)

            val rogueEcCert = MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.AnonymousExplicit(rogueEcPriv),
                subject = X500Name.fromName("C=US,CN=Rogue EC IACA"),
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = checkTime - 1.days,
                validUntil = checkTime + 365.days,
            )
            val rogueEcIaca = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(rogueEcCert)), rogueEcPriv)
            dsEcRogue = generateDsKey(Algorithm.ESP256, rogueEcIaca, checkTime)
            assertFalse(trustManager.verify(dsEcRogue.certChain.certificates, atTime = checkTime).isTrusted)

            val roguePqCert = MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.AnonymousExplicit(roguePqPriv, Algorithm.ML_DSA_65),
                subject = X500Name.fromName("C=US,CN=Rogue PQ IACA"),
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = checkTime - 1.days,
                validUntil = checkTime + 365.days,
            )
            val roguePqIaca = AsymmetricKey.X509CertifiedExplicit(
                X509CertChain(listOf(roguePqCert)),
                roguePqPriv,
                Algorithm.ML_DSA_65,
            )
            dsPqRogue = generateDsKey(Algorithm.ML_DSA_65, roguePqIaca, checkTime)
            assertFalse(trustManager.verify(dsPqRogue.certChain.certificates, atTime = checkTime).isTrusted)

            val roguePqtCert = MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.AnonymousExplicit(roguePqtPriv, Algorithm.ML_DSA_65_ES384),
                subject = X500Name.fromName("C=US,CN=Rogue PQT IACA"),
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = checkTime - 1.days,
                validUntil = checkTime + 365.days,
            )
            val roguePqtIaca = AsymmetricKey.X509CertifiedExplicit(
                X509CertChain(listOf(roguePqtCert)),
                roguePqtPriv,
                Algorithm.ML_DSA_65_ES384,
            )
            dsPqtRogue = generateDsKey(Algorithm.ML_DSA_65_ES256, roguePqtIaca, checkTime)
            assertFalse(trustManager.verify(dsPqtRogue.certChain.certificates, atTime = checkTime).isTrusted)
        } finally {
            ecPriv.close()
            pqPriv.close()
            pqtPriv.close()
            dsEc.privateKey.close()
            dsPq.privateKey.close()
            dsPqt.privateKey.close()
            rogueEcPriv.close()
            roguePqPriv.close()
            roguePqtPriv.close()
            dsEcRogue?.privateKey?.close()
            dsPqRogue?.privateKey?.close()
            dsPqtRogue?.privateKey?.close()
        }
    }

    @Test
    fun testBundledToolsVerifierReaderRootsValidateAndVerify() = runTest {
        val checkTime = Instant.parse("2027-01-01T00:00:00Z")

        val ecRoot = LegacyTestAppBundledCerts.toolsVerifierEcCert
        val pqRoot = LegacyTestAppBundledCerts.toolsVerifierPqCert
        val pqtRoot = LegacyTestAppBundledCerts.toolsVerifierPqtCert

        assertEquals("79e938cd655b1694331a9886439f347d42ce74b9", ecRoot.subjectKeyIdentifier?.toHex())
        assertEquals("eb441c1d4d67122269a3dc6a79b530ae712b94d1", pqRoot.subjectKeyIdentifier?.toHex())
        assertEquals("41a0532afbb2f88a377a0481e8e850e624590960", pqtRoot.subjectKeyIdentifier?.toHex())

        assertEquals(
            "dad30cec9cf468bfeff97b33362891f759f59154fc9518879bf2d85e14f5b379",
            Crypto.digest(Algorithm.SHA256, ecRoot.encoded.toByteArray()).toHex(),
        )
        assertEquals(
            "483ba27789c938bf6f777b138245abcb846abafad8a3e715f4fbfe77883ffc19",
            Crypto.digest(Algorithm.SHA256, pqRoot.encoded.toByteArray()).toHex(),
        )
        assertEquals(
            "f8c28ab18350907933cc3ad9aff4a41fa232b8969f4371f0441e1ba3d22f7388",
            Crypto.digest(Algorithm.SHA256, pqtRoot.encoded.toByteArray()).toHex(),
        )

        assertEquals(EcCurve.P384, (ecRoot.publicKey as EcPublicKey).curve)
        assertEquals(Algorithm.ML_DSA_65, (pqRoot.publicKey as MlDsaPublicKey).algorithm)
        assertEquals(Algorithm.ML_DSA_65_ES384, (pqtRoot.publicKey as HybridPublicKey).algorithm)

        for (root in listOf(ecRoot, pqRoot, pqtRoot)) {
            assertEquals(true, root.basicConstraints?.first)
            assertTrue(X509KeyUsage.KEY_CERT_SIGN in root.keyUsage)
            assertFalse(X509KeyUsage.DIGITAL_SIGNATURE in root.keyUsage)
            root.verify(root.publicKey)
            X509CertChain(listOf(root)).validate(validateAt = checkTime)
        }

        val entries = LegacyTestAppBundledCerts.createToolsVerifierReaderTrustEntries()
        assertEquals(3, entries.size)
        for (entry in entries) {
            assertTrue(entry.metadata.testOnly)
            assertEquals("https://tools.multipaz.org", entry.metadata.privacyPolicyUrl)
        }

        val trustManager = ConfigurableTrustManager(
            identifier = "legacyToolsReaderRoots",
            entries = entries,
        )
        assertEquals(3, trustManager.getEntries().size)

        // Raw CA roots lack DIGITAL_SIGNATURE keyUsage and must not verify directly as reader leaf certs.
        assertFalse(trustManager.verify(listOf(ecRoot), atTime = checkTime, validateCaValidity = true).isTrusted)
        assertFalse(trustManager.verify(listOf(pqRoot), atTime = checkTime, validateCaValidity = true).isTrusted)
        assertFalse(trustManager.verify(listOf(pqtRoot), atTime = checkTime, validateCaValidity = true).isTrusted)

        val rogueEcRootPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        val rogueEcLeafPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        val roguePqRootPriv = Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)
        val roguePqLeafPriv = Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)
        val roguePqtRootPriv = Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384)
        val roguePqtLeafPriv = Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384)
        try {
            val rogueEcRootCert = MdocUtil.generateReaderRootCertificate(
                readerRootKey = AsymmetricKey.AnonymousExplicit(rogueEcRootPriv),
                subject = X500Name.fromName("C=US,CN=Rogue EC Reader Root"),
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = checkTime - 1.days,
                validUntil = checkTime + 365.days,
            )
            val rogueEcReaderCert = MdocUtil.generateReaderCertificate(
                readerRootKey = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(rogueEcRootCert)), rogueEcRootPriv),
                readerKey = rogueEcLeafPriv.publicKey,
                subject = X500Name.fromName("C=US,CN=Rogue EC Reader"),
                dnsName = null,
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = checkTime - 1.days,
                validUntil = checkTime + 365.days,
            )
            assertFalse(trustManager.verify(listOf(rogueEcRootCert), atTime = checkTime).isTrusted)
            assertFalse(trustManager.verify(listOf(rogueEcReaderCert, rogueEcRootCert), atTime = checkTime).isTrusted)

            val roguePqRootCert = MdocUtil.generateReaderRootCertificate(
                readerRootKey = AsymmetricKey.AnonymousExplicit(roguePqRootPriv, Algorithm.ML_DSA_65),
                subject = X500Name.fromName("C=US,CN=Rogue PQ Reader Root"),
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = checkTime - 1.days,
                validUntil = checkTime + 365.days,
            )
            val roguePqReaderCert = MdocUtil.generateReaderCertificate(
                readerRootKey = AsymmetricKey.X509CertifiedExplicit(
                    X509CertChain(listOf(roguePqRootCert)),
                    roguePqRootPriv,
                    Algorithm.ML_DSA_65,
                ),
                readerKey = roguePqLeafPriv.publicKey,
                subject = X500Name.fromName("C=US,CN=Rogue PQ Reader"),
                dnsName = null,
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = checkTime - 1.days,
                validUntil = checkTime + 365.days,
            )
            assertFalse(trustManager.verify(listOf(roguePqRootCert), atTime = checkTime).isTrusted)
            assertFalse(trustManager.verify(listOf(roguePqReaderCert, roguePqRootCert), atTime = checkTime).isTrusted)

            val roguePqtRootCert = MdocUtil.generateReaderRootCertificate(
                readerRootKey = AsymmetricKey.AnonymousExplicit(roguePqtRootPriv, Algorithm.ML_DSA_65_ES384),
                subject = X500Name.fromName("C=US,CN=Rogue PQT Reader Root"),
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = checkTime - 1.days,
                validUntil = checkTime + 365.days,
            )
            val roguePqtReaderCert = MdocUtil.generateReaderCertificate(
                readerRootKey = AsymmetricKey.X509CertifiedExplicit(
                    X509CertChain(listOf(roguePqtRootCert)),
                    roguePqtRootPriv,
                    Algorithm.ML_DSA_65_ES384,
                ),
                readerKey = roguePqtLeafPriv.publicKey,
                subject = X500Name.fromName("C=US,CN=Rogue PQT Reader"),
                dnsName = null,
                serial = ASN1Integer.fromRandom(numBits = 128),
                validFrom = checkTime - 1.days,
                validUntil = checkTime + 365.days,
            )
            assertFalse(trustManager.verify(listOf(roguePqtRootCert), atTime = checkTime).isTrusted)
            assertFalse(trustManager.verify(listOf(roguePqtReaderCert, roguePqtRootCert), atTime = checkTime).isTrusted)

            val ephemeralTrustManager = ConfigurableTrustManager(
                identifier = "ephemeralLegacyReaderRoots",
                entries = listOf(
                    TrustEntryX509Cert("ec", TrustMetadata("Ephemeral EC Reader Root", testOnly = true), rogueEcRootCert),
                    TrustEntryX509Cert("pq", TrustMetadata("Ephemeral PQ Reader Root", testOnly = true), roguePqRootCert),
                    TrustEntryX509Cert("pqt", TrustMetadata("Ephemeral PQ/T Reader Root", testOnly = true), roguePqtRootCert),
                ),
            )
            assertEquals(
                "Ephemeral EC Reader Root",
                ephemeralTrustManager.verify(listOf(rogueEcReaderCert, rogueEcRootCert), atTime = checkTime, validateCaValidity = true)
                    .also { assertTrue(it.isTrusted) }
                    .trustPoints.single().metadata.displayName,
            )
            assertEquals(
                "Ephemeral PQ Reader Root",
                ephemeralTrustManager.verify(listOf(roguePqReaderCert, roguePqRootCert), atTime = checkTime, validateCaValidity = true)
                    .also { assertTrue(it.isTrusted) }
                    .trustPoints.single().metadata.displayName,
            )
            assertEquals(
                "Ephemeral PQ/T Reader Root",
                ephemeralTrustManager.verify(listOf(roguePqtReaderCert, roguePqtRootCert), atTime = checkTime, validateCaValidity = true)
                    .also { assertTrue(it.isTrusted) }
                    .trustPoints.single().metadata.displayName,
            )
        } finally {
            rogueEcRootPriv.close()
            rogueEcLeafPriv.close()
            roguePqRootPriv.close()
            roguePqLeafPriv.close()
            roguePqtRootPriv.close()
            roguePqtLeafPriv.close()
        }
    }

    @Test
    fun testResolveDeviceKeyAlgorithm() {
        val keyMintLegacy = listOf(Algorithm.ESP256)
        assertEquals(
            Algorithm.ESP256,
            LegacyTestAppBundledCerts.resolveDeviceKeyAlgorithm(
                preferredAlgorithm = Algorithm.ML_DSA_65,
                fallbackAlgorithm = Algorithm.ESP256,
                supportedAlgorithms = keyMintLegacy,
            ),
        )
        assertEquals(
            Algorithm.ESP256,
            LegacyTestAppBundledCerts.resolveDeviceKeyAlgorithm(
                preferredAlgorithm = Algorithm.ML_DSA_65_ES256,
                fallbackAlgorithm = Algorithm.ESP256,
                supportedAlgorithms = keyMintLegacy,
            ),
        )

        val keyMint500Plus = listOf(Algorithm.ESP256, Algorithm.ML_DSA_65)
        assertEquals(
            Algorithm.ML_DSA_65,
            LegacyTestAppBundledCerts.resolveDeviceKeyAlgorithm(
                preferredAlgorithm = Algorithm.ML_DSA_65,
                fallbackAlgorithm = Algorithm.ESP256,
                supportedAlgorithms = keyMint500Plus,
            ),
        )
        assertEquals(
            Algorithm.ML_DSA_65,
            LegacyTestAppBundledCerts.resolveDeviceKeyAlgorithm(
                preferredAlgorithm = Algorithm.ML_DSA_65_ES256,
                fallbackAlgorithm = Algorithm.ESP256,
                supportedAlgorithms = keyMint500Plus,
            ),
        )

        val softwareFullSupport = listOf(
            Algorithm.ESP256,
            Algorithm.ESP384,
            Algorithm.ML_DSA_65,
            Algorithm.ML_DSA_65_ES256,
            Algorithm.ML_DSA_65_ES384,
        )
        assertEquals(
            Algorithm.ML_DSA_65,
            LegacyTestAppBundledCerts.resolveDeviceKeyAlgorithm(
                preferredAlgorithm = Algorithm.ML_DSA_65,
                fallbackAlgorithm = Algorithm.ESP256,
                supportedAlgorithms = softwareFullSupport,
            ),
        )
        assertEquals(
            Algorithm.ML_DSA_65_ES256,
            LegacyTestAppBundledCerts.resolveDeviceKeyAlgorithm(
                preferredAlgorithm = Algorithm.ML_DSA_65_ES256,
                fallbackAlgorithm = Algorithm.ESP256,
                supportedAlgorithms = softwareFullSupport,
            ),
        )
        assertEquals(
            Algorithm.ML_DSA_65_ES384,
            LegacyTestAppBundledCerts.resolveDeviceKeyAlgorithm(
                preferredAlgorithm = Algorithm.ML_DSA_65_ES384,
                fallbackAlgorithm = Algorithm.ESP256,
                supportedAlgorithms = softwareFullSupport,
            ),
        )
    }
}
