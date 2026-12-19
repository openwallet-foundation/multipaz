package org.multipaz.testapp

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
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
import org.multipaz.document.DocumentStore
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentAttributeType
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.ISO_18013_TRANSACTION_DATA_NAMESPACE
import org.multipaz.documenttype.StringOption
import org.multipaz.documenttype.TransactionType
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.PaymentTransaction
import org.multipaz.documenttype.knowntypes.PhotoID
import org.multipaz.documenttype.knowntypes.addKnownTypes
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.KeylessMdocCredential
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.TransactionData
import org.multipaz.presentment.TransactionProtocol
import org.multipaz.utopia.knowntypes.DigitalPaymentCredential
import org.multipaz.utopia.knowntypes.PingTransaction
import org.multipaz.utopia.knowntypes.TextAcceptanceTransaction
import org.multipaz.utopia.knowntypes.UtopiaMovieTicket
import org.multipaz.prompt.Reason
import org.multipaz.securearea.BatchCreateKeyResult
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.KeyInfo
import org.multipaz.securearea.KeyUnlockData
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.securearea.software.SoftwareUserAuthType
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.trustmanagement.ConfigurableTrustManager
import org.multipaz.trustmanagement.TrustEntryX509Cert
import org.multipaz.trustmanagement.TrustMetadata
import org.multipaz.util.Logger
import org.multipaz.util.toHex
import org.multipaz.util.truncateToWholeSeconds
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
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
import kotlin.time.Instant

class TestAppUtilsTest {

    private var previousLogPrinter: Logger.LogPrinter? = null

    @BeforeTest
    fun setUpLogger() {
        previousLogPrinter = Logger.logPrinter
        // Avoid calling android.util.Log in local JVM Android unit tests.
        Logger.logPrinter = Logger.LogPrinter { _, _, _, _ -> }
    }

    @AfterTest
    fun tearDownLogger() {
        Logger.logPrinter = previousLogPrinter
    }

    /**
     * Wraps a real [SecureArea] while advertising only [supportedAlgorithms] and rejecting key
     * creation for unsupported algorithms, mirroring hardware-backed Secure Areas on Android/iOS.
     */
    private class CapabilityRestrictedSecureArea(
        private val delegate: SecureArea,
        override val supportedAlgorithms: List<Algorithm>,
    ) : SecureArea by delegate {
        override val identifier: String
            get() = "${delegate.identifier}#restricted"

        override suspend fun createKey(alias: String?, createKeySettings: CreateKeySettings): KeyInfo {
            require(createKeySettings.algorithm in supportedAlgorithms) {
                "Unsupported algorithm ${createKeySettings.algorithm}"
            }
            return delegate.createKey(alias, createKeySettings)
        }

        override suspend fun batchCreateKey(
            numKeys: Int,
            createKeySettings: CreateKeySettings,
        ): BatchCreateKeyResult {
            require(createKeySettings.algorithm in supportedAlgorithms) {
                "Unsupported algorithm ${createKeySettings.algorithm}"
            }
            return delegate.batchCreateKey(numKeys, createKeySettings)
        }

        override suspend fun unlockKey(alias: String, unlockReason: Reason): List<KeyUnlockData> {
            return delegate.unlockKey(alias, unlockReason)
        }
    }

    private suspend fun generateDsKey(
        algorithm: Algorithm,
        iacaKey: AsymmetricKey.X509Certified,
        now: Instant,
    ): AsymmetricKey.X509CertifiedExplicit {
        val validFrom = now - 1.days
        val validUntil = validFrom + 365.days
        val priv = when {
            algorithm.isMlDsa -> Crypto.createMlDsaPrivateKey(algorithm)
            algorithm.isHybridSigning -> Crypto.createHybridPrivateKey(algorithm)
            else -> Crypto.createEcPrivateKey(algorithm.curve!!)
        }
        val cert = MdocUtil.generateDsCertificate(
            iacaKey = iacaKey,
            dsKey = priv.publicKey,
            subject = X500Name.fromName("C=US,CN=OWF Multipaz TEST DS ($algorithm)"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = validFrom,
            validUntil = validUntil,
        )
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(cert)),
            privateKey = priv,
            algorithm = algorithm,
        )
    }

    private fun createBundledEcIaca(): AsymmetricKey.X509CertifiedExplicit {
        val cert = TestAppBundledIacas.iacaCert
        val priv = TestAppBundledIacas.iacaPrivateKey.duplicate()
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(cert)),
            privateKey = priv,
        )
    }

    private suspend fun createBundledPqIaca(): AsymmetricKey.X509CertifiedExplicit {
        val cert = TestAppBundledIacas.iacaCertPq
        val priv = TestAppBundledIacas.iacaPrivateKeyPq.duplicate()
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(cert)),
            privateKey = priv,
            algorithm = priv.algorithm,
        )
    }

    private suspend fun createBundledPqtIaca(): AsymmetricKey.X509CertifiedExplicit {
        val cert = TestAppBundledIacas.iacaCertPqt
        val priv = TestAppBundledIacas.iacaPrivateKeyPqt.duplicate()
        return AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(cert)),
            privateKey = priv,
            algorithm = priv.algorithm,
        )
    }

    private suspend fun createTestStore(
        secureArea: SecureArea,
    ): DocumentStore {
        val storage = EphemeralStorage()
        val repo = SecureAreaRepository.Builder()
            .add(secureArea)
            .build()
        return buildDocumentStore(
            storage = storage,
            secureAreaRepository = repo,
        ) {}
    }

    @Test
    fun testResolveDeviceKeyAlgorithmAcrossSecureAreaProfiles() {
        val softwareSupported = listOf(
            Algorithm.ESP256,
            Algorithm.ESP384,
            Algorithm.ED25519,
            Algorithm.ML_DSA_44,
            Algorithm.ML_DSA_65,
            Algorithm.ML_DSA_87,
            Algorithm.ML_DSA_44_ES256,
            Algorithm.ML_DSA_65_ES256,
            Algorithm.ML_DSA_65_ES384,
            Algorithm.ML_DSA_87_ES384,
            Algorithm.ML_DSA_44_ED25519,
        )
        assertEquals(
            Algorithm.ML_DSA_65,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65, Algorithm.ESP256, softwareSupported),
        )
        assertEquals(
            Algorithm.ML_DSA_65_ES256,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65_ES256, Algorithm.ESP256, softwareSupported),
        )
        assertEquals(
            Algorithm.ML_DSA_65_ES384,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65_ES384, Algorithm.ESP256, softwareSupported),
        )

        // Apple Secure Enclave (iOS 26+): supports ML_DSA_65, ML_DSA_87, ML_DSA_65_ES256 natively;
        // other hybrid schemes fall back to their PQ component before traditional.
        val appleSeSupported = listOf(
            Algorithm.ESP256,
            Algorithm.ECDH_P256,
            Algorithm.ML_DSA_65,
            Algorithm.ML_DSA_87,
            Algorithm.ML_DSA_65_ES256,
        )
        assertEquals(
            Algorithm.ML_DSA_65,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65, Algorithm.ESP256, appleSeSupported),
        )
        assertEquals(
            Algorithm.ML_DSA_65_ES256,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65_ES256, Algorithm.ESP256, appleSeSupported),
        )
        assertEquals(
            Algorithm.ML_DSA_65,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65_ES384, Algorithm.ESP256, appleSeSupported),
        )
        assertEquals(
            Algorithm.ML_DSA_87,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_87_ES384, Algorithm.ESP256, appleSeSupported),
        )

        // Android Keystore (KeyMint 500+): no hybrid, supports ML_DSA_65 and ML_DSA_87 -> falls back to PQ!
        val androidKeyMint500 = listOf(
            Algorithm.ESP256,
            Algorithm.ESP384,
            Algorithm.ESP512,
            Algorithm.ML_DSA_65,
            Algorithm.ML_DSA_87,
        )
        assertEquals(
            Algorithm.ML_DSA_65,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65, Algorithm.ESP256, androidKeyMint500),
        )
        assertEquals(
            Algorithm.ML_DSA_65,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65_ES256, Algorithm.ESP256, androidKeyMint500),
        )
        assertEquals(
            Algorithm.ML_DSA_65,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65_ES384, Algorithm.ESP256, androidKeyMint500),
        )
        assertEquals(
            Algorithm.ML_DSA_87,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_87_ES384, Algorithm.ESP256, androidKeyMint500),
        )

        // Android Keystore (< KeyMint 500): EC only -> hybrid tries traditional component first, else fallbackAlgorithm
        val androidPre500 = listOf(Algorithm.ESP256, Algorithm.ESP384, Algorithm.ESP512)
        assertEquals(
            Algorithm.ESP256,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65, Algorithm.ESP256, androidPre500),
        )
        assertEquals(
            Algorithm.ESP256,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65_ES256, Algorithm.ESP256, androidPre500),
        )
        assertEquals(
            Algorithm.ESP384,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65_ES384, Algorithm.ESP256, androidPre500),
        )

        // iOS < 26: ESP256 only -> ML_DSA_65 and ML_DSA_65_ES384 fall back to fallbackAlgorithm
        val iosLegacy = listOf(Algorithm.ESP256, Algorithm.ECDH_P256)
        assertEquals(
            Algorithm.ESP256,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65, Algorithm.ESP256, iosLegacy),
        )
        assertEquals(
            Algorithm.ESP256,
            TestAppUtils.resolveDeviceKeyAlgorithm(Algorithm.ML_DSA_65_ES384, Algorithm.ESP256, iosLegacy),
        )
    }

    @Test
    fun testMdocSignatureDomainsFor() {
        assertEquals(
            listOf(
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_SOFTWARE,
            ),
            TestAppUtils.mdocSignatureDomainsFor(
                useAuth = true,
                preference = TestAppSettingsModel.MDOC_SIGNATURE_PREFERENCE_TRADITIONAL,
            ),
        )
        assertEquals(
            listOf(
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQT,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQ,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_SOFTWARE,
            ),
            TestAppUtils.mdocSignatureDomainsFor(
                useAuth = false,
                preference = TestAppSettingsModel.MDOC_SIGNATURE_PREFERENCE_TRADITIONAL,
            ),
        )
        assertEquals(
            listOf(
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_SOFTWARE,
            ),
            TestAppUtils.mdocSignatureDomainsFor(
                useAuth = true,
                preference = TestAppSettingsModel.MDOC_SIGNATURE_PREFERENCE_PQT,
            ),
        )
        assertEquals(
            listOf(
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQ,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQT,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_SOFTWARE,
            ),
            TestAppUtils.mdocSignatureDomainsFor(
                useAuth = false,
                preference = TestAppSettingsModel.MDOC_SIGNATURE_PREFERENCE_PQ,
            ),
        )
        // Unknown preference falls back to traditional-first ordering
        assertEquals(
            listOf(
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ,
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_SOFTWARE,
            ),
            TestAppUtils.mdocSignatureDomainsFor(
                useAuth = true,
                preference = "Unknown preference",
            ),
        )
    }

    @Test
    fun testBundledPqAndPqtIacasValidateAndSignDsCerts() = runTest {
        val checkTime = Instant.parse("2027-01-01T00:00:00Z")

        val ecCert = TestAppBundledIacas.iacaCert
        val pqCert = TestAppBundledIacas.iacaCertPq
        val pqtCert = TestAppBundledIacas.iacaCertPqt

        assertEquals("ab651be056c29053f1dd7f6ce487be68de60c9f5", ecCert.subjectKeyIdentifier?.toHex())
        assertEquals("d5d4d51ff36aaa00a67a37b712f458b3d6e2f9e7", pqCert.subjectKeyIdentifier?.toHex())
        assertEquals("3af41c45b30d4b074b629f7489d81ff0a8ede63f", pqtCert.subjectKeyIdentifier?.toHex())

        assertTrue(Crypto.digest(Algorithm.SHA256, ecCert.encoded).toHex().startsWith("3a7c05a9a461057c"))
        assertTrue(Crypto.digest(Algorithm.SHA256, pqCert.encoded).toHex().startsWith("73823bc6c0e1d546"))
        assertTrue(Crypto.digest(Algorithm.SHA256, pqtCert.encoded).toHex().startsWith("eeeffaea918efee3"))

        assertEquals(EcCurve.P384, (ecCert.publicKey as EcPublicKey).curve)
        assertEquals(true, ecCert.basicConstraints?.first)
        assertEquals(true, pqCert.basicConstraints?.first)
        assertEquals(true, pqtCert.basicConstraints?.first)
        assertTrue(X509KeyUsage.KEY_CERT_SIGN in ecCert.keyUsage)
        assertTrue(X509KeyUsage.KEY_CERT_SIGN in pqCert.keyUsage)
        assertTrue(X509KeyUsage.KEY_CERT_SIGN in pqtCert.keyUsage)
        ecCert.verify(ecCert.publicKey)
        X509CertChain(listOf(ecCert)).validate(validateAt = checkTime)

        val entries = TestAppBundledIacas.createBuiltInIssuerTrustEntries()
        assertEquals(3, entries.size)
        assertTrue(entries.all { it.metadata.testOnly })

        val trustManager = ConfigurableTrustManager(
            identifier = "testBundledIacas",
            entries = entries,
        )

        val ecIaca = createBundledEcIaca()
        val dsEc = generateDsKey(Algorithm.ESP256, ecIaca, checkTime)
        val rogueEcPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        var dsEcRogue: AsymmetricKey.X509CertifiedExplicit? = null
        try {
            assertEquals(ecIaca.publicKey, ecCert.publicKey)
            val ecTrust = trustManager.verify(dsEc.certChain.certificates, atTime = checkTime)
            assertTrue(ecTrust.isTrusted)
            assertEquals("OWF Multipaz TestApp Issuer", ecTrust.trustPoints.single().metadata.displayName)
            assertTrue(ecTrust.trustPoints.single().metadata.testOnly)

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
        } finally {
            ecIaca.privateKey.close()
            dsEc.privateKey.close()
            rogueEcPriv.close()
            dsEcRogue?.privateKey?.close()
        }

        if (Algorithm.ML_DSA_65 !in Crypto.supportedMlDsaAlgorithms ||
            Algorithm.ML_DSA_65_ES256 !in Crypto.supportedHybridSigningAlgorithms ||
            Algorithm.ML_DSA_65_ES384 !in Crypto.supportedHybridSigningAlgorithms
        ) {
            return@runTest
        }

        assertEquals(Algorithm.ML_DSA_65, (pqCert.publicKey as MlDsaPublicKey).algorithm)
        assertEquals(Algorithm.ML_DSA_65_ES384, (pqtCert.publicKey as HybridPublicKey).algorithm)
        pqCert.verify(pqCert.publicKey)
        pqtCert.verify(pqtCert.publicKey)
        X509CertChain(listOf(pqCert)).validate(validateAt = checkTime)
        X509CertChain(listOf(pqtCert)).validate(validateAt = checkTime)

        val pqIaca = createBundledPqIaca()
        val pqtIaca = createBundledPqtIaca()
        val dsPq = generateDsKey(Algorithm.ML_DSA_65, pqIaca, checkTime)
        val dsPqt = generateDsKey(Algorithm.ML_DSA_65_ES256, pqtIaca, checkTime)
        val roguePqPriv = Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)
        val roguePqtPriv = Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384)
        var dsPqRogue: AsymmetricKey.X509CertifiedExplicit? = null
        var dsPqtRogue: AsymmetricKey.X509CertifiedExplicit? = null
        try {
            assertEquals(pqIaca.publicKey, pqCert.publicKey)
            assertEquals(pqtIaca.publicKey, pqtCert.publicKey)

            val pqTrust = trustManager.verify(dsPq.certChain.certificates, atTime = checkTime)
            assertTrue(pqTrust.isTrusted)
            assertEquals("OWF Multipaz TestApp Issuer (PQ)", pqTrust.trustPoints.single().metadata.displayName)
            assertTrue(pqTrust.trustPoints.single().metadata.testOnly)

            val pqtTrust = trustManager.verify(dsPqt.certChain.certificates, atTime = checkTime)
            assertTrue(pqtTrust.isTrusted)
            assertEquals("OWF Multipaz TestApp Issuer (PQ/T)", pqtTrust.trustPoints.single().metadata.displayName)
            assertTrue(pqtTrust.trustPoints.single().metadata.testOnly)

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
            pqIaca.privateKey.close()
            pqtIaca.privateKey.close()
            dsPq.privateKey.close()
            dsPqt.privateKey.close()
            roguePqPriv.close()
            roguePqtPriv.close()
            dsPqRogue?.privateKey?.close()
            dsPqtRogue?.privateKey?.close()
        }
    }

    @Test
    fun testBundledToolsVerifierReaderRootsValidateAndVerify() = runTest {
        val checkTime = Instant.parse("2027-01-01T00:00:00Z")

        val ecRoot = TestAppBundledReaderRoots.toolsVerifierEcCert
        val pqRoot = TestAppBundledReaderRoots.toolsVerifierPqCert
        val pqtRoot = TestAppBundledReaderRoots.toolsVerifierPqtCert

        assertEquals("fa9c31f3414ab7a3129de667e924f116d897f3fc", ecRoot.subjectKeyIdentifier?.toHex())
        assertEquals("409002f84ada7d53e1242b0a0540757d82517b47", pqRoot.subjectKeyIdentifier?.toHex())
        assertEquals("14a60b2a692f9290004ae4ebaf27820a86412100", pqtRoot.subjectKeyIdentifier?.toHex())

        assertEquals(
            "29753d5fff48dbcb1f4ad8d4fb88dbe40e9f063146c47b84563c58b77ade6df5",
            Crypto.digest(Algorithm.SHA256, ecRoot.encoded).toHex(),
        )
        assertEquals(
            "76ab3883b6cda8f1e4cbb71d715d5065de943003a49a8a97f0332ca89d4f8407",
            Crypto.digest(Algorithm.SHA256, pqRoot.encoded).toHex(),
        )
        assertEquals(
            "58af61a309e4e10cd1c608d829adbab9bbcb3f72aa26073ea26e68b30c8880ce",
            Crypto.digest(Algorithm.SHA256, pqtRoot.encoded).toHex(),
        )

        assertEquals(EcCurve.P384, (ecRoot.publicKey as EcPublicKey).curve)
        for (root in listOf(ecRoot, pqRoot, pqtRoot)) {
            assertEquals(true, root.basicConstraints?.first)
            assertTrue(X509KeyUsage.KEY_CERT_SIGN in root.keyUsage)
            assertFalse(X509KeyUsage.DIGITAL_SIGNATURE in root.keyUsage)
        }
        ecRoot.verify(ecRoot.publicKey)
        X509CertChain(listOf(ecRoot)).validate(validateAt = checkTime)

        val entries = TestAppBundledReaderRoots.createToolsVerifierTrustEntries()
        assertEquals(3, entries.size)
        for (entry in entries) {
            assertTrue(entry.metadata.testOnly)
            assertEquals("https://tools.multipaz.org", entry.metadata.privacyPolicyUrl)
        }

        val trustManager = ConfigurableTrustManager(
            identifier = "testToolsReaderRoots",
            entries = entries,
        )
        assertEquals(3, trustManager.getEntries().size)

        // Raw CA roots lack DIGITAL_SIGNATURE keyUsage and must not verify directly as reader leaf certs.
        assertFalse(trustManager.verify(listOf(ecRoot), atTime = checkTime, validateCaValidity = true).isTrusted)

        val rogueEcRootPriv = Crypto.createEcPrivateKey(EcCurve.P384)
        val rogueEcLeafPriv = Crypto.createEcPrivateKey(EcCurve.P384)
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

            val ephemeralTrustManager = ConfigurableTrustManager(
                identifier = "ephemeralEcReaderRoot",
                entries = listOf(
                    TrustEntryX509Cert("ec", TrustMetadata("Ephemeral EC Reader Root", testOnly = true), rogueEcRootCert)
                ),
            )
            val ecLeafTrust = ephemeralTrustManager.verify(listOf(rogueEcReaderCert), atTime = checkTime, validateCaValidity = true)
            assertTrue(ecLeafTrust.isTrusted)
            assertEquals("Ephemeral EC Reader Root", ecLeafTrust.trustPoints.single().metadata.displayName)
        } finally {
            rogueEcRootPriv.close()
            rogueEcLeafPriv.close()
        }

        if (Algorithm.ML_DSA_65 !in Crypto.supportedMlDsaAlgorithms ||
            Algorithm.ML_DSA_65_ES384 !in Crypto.supportedHybridSigningAlgorithms
        ) {
            return@runTest
        }

        assertEquals(Algorithm.ML_DSA_65, (pqRoot.publicKey as MlDsaPublicKey).algorithm)
        assertEquals(Algorithm.ML_DSA_65_ES384, (pqtRoot.publicKey as HybridPublicKey).algorithm)
        pqRoot.verify(pqRoot.publicKey)
        pqtRoot.verify(pqtRoot.publicKey)
        X509CertChain(listOf(pqRoot)).validate(validateAt = checkTime)
        X509CertChain(listOf(pqtRoot)).validate(validateAt = checkTime)

        assertFalse(trustManager.verify(listOf(pqRoot), atTime = checkTime, validateCaValidity = true).isTrusted)
        assertFalse(trustManager.verify(listOf(pqtRoot), atTime = checkTime, validateCaValidity = true).isTrusted)

        val roguePqRootPriv = Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)
        val roguePqLeafPriv = Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)
        val roguePqtRootPriv = Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384)
        val roguePqtLeafPriv = Crypto.createHybridPrivateKey(Algorithm.ML_DSA_65_ES384)
        try {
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

            val ephemeralPqPqtTrustManager = ConfigurableTrustManager(
                identifier = "ephemeralPqPqtReaderRoots",
                entries = listOf(
                    TrustEntryX509Cert("pq", TrustMetadata("Ephemeral PQ Reader Root", testOnly = true), roguePqRootCert),
                    TrustEntryX509Cert("pqt", TrustMetadata("Ephemeral PQ/T Reader Root", testOnly = true), roguePqtRootCert),
                ),
            )
            val pqLeafTrust = ephemeralPqPqtTrustManager.verify(
                listOf(roguePqReaderCert, roguePqRootCert),
                atTime = checkTime,
                validateCaValidity = true,
            )
            assertTrue(pqLeafTrust.isTrusted)
            assertEquals("Ephemeral PQ Reader Root", pqLeafTrust.trustPoints.single().metadata.displayName)

            val pqtLeafTrust = ephemeralPqPqtTrustManager.verify(
                listOf(roguePqtReaderCert, roguePqtRootCert),
                atTime = checkTime,
                validateCaValidity = true,
            )
            assertTrue(pqtLeafTrust.isTrusted)
            assertEquals("Ephemeral PQ/T Reader Root", pqtLeafTrust.trustPoints.single().metadata.displayName)
        } finally {
            roguePqRootPriv.close()
            roguePqLeafPriv.close()
            roguePqtRootPriv.close()
            roguePqtLeafPriv.close()
        }
    }

    @Test
    fun testAddMdocCredentialsFullSupportSoftwareSecureArea() = runTest {
        if (Algorithm.ML_DSA_65 !in Crypto.supportedMlDsaAlgorithms ||
            Algorithm.ML_DSA_65_ES256 !in Crypto.supportedHybridSigningAlgorithms
        ) {
            return@runTest
        }
        val now = Clock.System.now().truncateToWholeSeconds()
        val softwareSecureArea = SoftwareSecureArea.create(EphemeralStorage())
        val documentStore = createTestStore(softwareSecureArea)
        val document = documentStore.createDocument(displayName = "Test mDL", typeDisplayName = "Driving License")

        val ecIaca = createBundledEcIaca()
        val pqIaca = createBundledPqIaca()
        val pqtIaca = createBundledPqtIaca()
        val dsKey = generateDsKey(Algorithm.ESP256, ecIaca, now)
        val dsKeyPq = generateDsKey(Algorithm.ML_DSA_65, pqIaca, now)
        val dsKeyPqt = generateDsKey(Algorithm.ML_DSA_65_ES256, pqtIaca, now)

        val trustManager = ConfigurableTrustManager(
            identifier = "issuerTrust",
            entries = listOf(
                TrustEntryX509Cert("ec", TrustMetadata("EC IACA", testOnly = true), ecIaca.certChain.certificates.first()),
                TrustEntryX509Cert("pq", TrustMetadata("PQ IACA", testOnly = true), pqIaca.certChain.certificates.first()),
                TrustEntryX509Cert("pqt", TrustMetadata("PQ/T IACA", testOnly = true), pqtIaca.certChain.certificates.first()),
            ),
        )

        try {
            TestAppUtils.addMdocCredentials(
                document = document,
                documentType = DrivingLicense.getDocumentType(),
                secureArea = softwareSecureArea,
                secureAreaCreateKeySettingsFunc = { _, alg, userAuth, validFrom, validUntil ->
                    SoftwareCreateKeySettings.Builder()
                        .setAlgorithm(alg)
                        .setUserAuthenticationRequired(
                            userAuth,
                            if (userAuth) setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC) else emptySet()
                        )
                        .setValidityPeriod(validFrom, validUntil)
                        .build()
                },
                deviceKeyAlgorithm = Algorithm.ESP256,
                deviceKeyMacAlgorithm = Algorithm.ECDH_P256,
                signedAt = now - 1.hours,
                validFrom = now - 1.hours,
                validUntil = now + 10.days,
                dsKey = dsKey,
                numCredentialsPerDomain = 2,
                givenNameOverride = "Erika",
                displayName = "Test mDL",
                dsKeyPq = dsKeyPq,
                dsKeyPqt = dsKeyPqt,
            )

            val expectedDomains = mapOf(
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH to Triple(Algorithm.ES256, Algorithm.ESP256, "EC IACA"),
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH to Triple(Algorithm.ES256, Algorithm.ESP256, "EC IACA"),
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_MAC_USER_AUTH to Triple(Algorithm.ES256, Algorithm.ECDH_P256, "EC IACA"),
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_MAC_NO_USER_AUTH to Triple(Algorithm.ES256, Algorithm.ECDH_P256, "EC IACA"),
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ to Triple(Algorithm.ML_DSA_65, Algorithm.ML_DSA_65, "PQ IACA"),
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQ to Triple(Algorithm.ML_DSA_65, Algorithm.ML_DSA_65, "PQ IACA"),
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT to Triple(Algorithm.ML_DSA_65_ES256, Algorithm.ML_DSA_65_ES256, "PQ/T IACA"),
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_NO_USER_AUTH_PQT to Triple(Algorithm.ML_DSA_65_ES256, Algorithm.ML_DSA_65_ES256, "PQ/T IACA"),
            )

            val allCreds = document.getCertifiedCredentials().filterIsInstance<KeyBoundMdocCredential>()
            assertEquals(16, allCreds.size)

            for ((domain, expected) in expectedDomains) {
                val (expectedSigAlg, expectedDevAlg, expectedIssuerName) = expected
                val creds = document.getCertifiedCredentialsForDomain(domain)
                    .filterIsInstance<KeyBoundMdocCredential>()
                assertEquals(2, creds.size, "Expected 2 credentials in $domain")
                for (cred in creds) {
                    val issuerAuth = cred.issuerAuth
                    val algId = issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]!!.asNumber.toInt()
                    assertEquals(expectedSigAlg, Algorithm.fromCoseAlgorithmIdentifier(algId))
                    assertNotNull(issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5T)])

                    val leafCert = cred.issuerCertChain.certificates.first()
                    Cose.coseSign1Check(
                        publicKey = leafCert.publicKey,
                        detachedData = null,
                        signature = issuerAuth,
                        signatureAlgorithm = expectedSigAlg,
                    )
                    val trustResult = trustManager.verify(cred.issuerCertChain.certificates, atTime = now)
                    assertTrue(trustResult.isTrusted, "Expected $domain cert chain to verify")
                    assertEquals(expectedIssuerName, trustResult.trustPoints.single().metadata.displayName)

                    val keyInfo = cred.secureArea.getKeyInfo(cred.alias)
                    assertEquals(expectedDevAlg, keyInfo.algorithm)
                    when {
                        expectedDevAlg.isMlDsa -> assertTrue(cred.mso.deviceKey is MlDsaPublicKey)
                        expectedDevAlg.isHybridSigning -> assertTrue(cred.mso.deviceKey is HybridPublicKey)
                        else -> assertTrue(cred.mso.deviceKey is EcPublicKey)
                    }
                }
            }
        } finally {
            ecIaca.privateKey.close()
            pqIaca.privateKey.close()
            pqtIaca.privateKey.close()
            dsKey.privateKey.close()
            dsKeyPq.privateKey.close()
            dsKeyPqt.privateKey.close()
        }
    }

    @Test
    fun testAddMdocCredentialsFallbacksZkFriendlyNullAndValidation() = runTest {
        if (Algorithm.ML_DSA_65 !in Crypto.supportedMlDsaAlgorithms ||
            Algorithm.ML_DSA_65_ES256 !in Crypto.supportedHybridSigningAlgorithms
        ) {
            return@runTest
        }
        val now = Clock.System.now().truncateToWholeSeconds()
        val backing = SoftwareSecureArea.create(EphemeralStorage())
        val ecIaca = createBundledEcIaca()
        val pqIaca = createBundledPqIaca()
        val pqtIaca = createBundledPqtIaca()
        val dsKey = generateDsKey(Algorithm.ESP256, ecIaca, now)
        val dsKeyPq = generateDsKey(Algorithm.ML_DSA_65, pqIaca, now)
        val dsKeyPqt = generateDsKey(Algorithm.ML_DSA_65_ES256, pqtIaca, now)

        try {
            // 1. KeyMint 500+ simulator: ML-DSA supported, Hybrid NOT supported -> PQ/T device key falls back to PQ!
            val mlDsaOnlySa = CapabilityRestrictedSecureArea(
                delegate = backing,
                supportedAlgorithms = listOf(Algorithm.ESP256, Algorithm.ECDH_P256, Algorithm.ML_DSA_65, Algorithm.ML_DSA_87),
            )
            val store1 = createTestStore(mlDsaOnlySa)
            val doc1 = store1.createDocument(displayName = "Android KeyMint 500", typeDisplayName = "Driving License")
            TestAppUtils.addMdocCredentials(
                document = doc1,
                documentType = DrivingLicense.getDocumentType(),
                secureArea = mlDsaOnlySa,
                secureAreaCreateKeySettingsFunc = { _, alg, userAuth, validFrom, validUntil ->
                    SoftwareCreateKeySettings.Builder()
                        .setAlgorithm(alg)
                        .setUserAuthenticationRequired(
                            userAuth,
                            if (userAuth) setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC) else emptySet()
                        )
                        .setValidityPeriod(validFrom, validUntil)
                        .build()
                },
                deviceKeyAlgorithm = Algorithm.ESP256,
                deviceKeyMacAlgorithm = Algorithm.ECDH_P256,
                signedAt = now - 1.hours,
                validFrom = now - 1.hours,
                validUntil = now + 10.days,
                dsKey = dsKey,
                numCredentialsPerDomain = 1,
                givenNameOverride = "Erika",
                displayName = "Android KeyMint 500",
                dsKeyPq = dsKeyPq,
                dsKeyPqt = dsKeyPqt,
            )
            val pqtCred1 = doc1.getCertifiedCredentialsForDomain(TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT)
                .single() as KeyBoundMdocCredential
            assertEquals(
                Algorithm.ML_DSA_65_ES256.coseAlgorithmIdentifier,
                pqtCred1.issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]?.asNumber?.toInt(),
            )
            assertEquals(Algorithm.ML_DSA_65, pqtCred1.secureArea.getKeyInfo(pqtCred1.alias).algorithm)
            assertTrue(pqtCred1.mso.deviceKey is MlDsaPublicKey)

            // 2. EC-only SecureArea: PQ and PQ/T device keys fall back to EC; zkFriendly omits x5t only on ES256
            val ecOnlySa = CapabilityRestrictedSecureArea(
                delegate = backing,
                supportedAlgorithms = listOf(Algorithm.ESP256, Algorithm.ECDH_P256),
            )
            val store2 = createTestStore(ecOnlySa)
            val doc2 = store2.createDocument(displayName = "EC only", typeDisplayName = "Driving License")
            TestAppUtils.addMdocCredentials(
                document = doc2,
                documentType = DrivingLicense.getDocumentType(),
                secureArea = ecOnlySa,
                secureAreaCreateKeySettingsFunc = { _, alg, userAuth, validFrom, validUntil ->
                    SoftwareCreateKeySettings.Builder()
                        .setAlgorithm(alg)
                        .setUserAuthenticationRequired(
                            userAuth,
                            if (userAuth) setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC) else emptySet()
                        )
                        .setValidityPeriod(validFrom, validUntil)
                        .build()
                },
                deviceKeyAlgorithm = Algorithm.ESP256,
                deviceKeyMacAlgorithm = Algorithm.UNSET,
                signedAt = now - 1.hours,
                validFrom = now - 1.hours,
                validUntil = now + 10.days,
                dsKey = dsKey,
                numCredentialsPerDomain = 1,
                givenNameOverride = "Erika",
                displayName = "EC only",
                zkFriendly = true,
                dsKeyPq = dsKeyPq,
                dsKeyPqt = dsKeyPqt,
            )
            val ecCred2 = doc2.getCertifiedCredentialsForDomain(TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH)
                .single() as KeyBoundMdocCredential
            val pqCred2 = doc2.getCertifiedCredentialsForDomain(TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ)
                .single() as KeyBoundMdocCredential
            val pqtCred2 = doc2.getCertifiedCredentialsForDomain(TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT)
                .single() as KeyBoundMdocCredential
            assertNull(ecCred2.issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5T)])
            assertNotNull(pqCred2.issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5T)])
            assertNotNull(pqtCred2.issuerAuth.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_X5T)])
            assertEquals(Algorithm.ESP256, pqCred2.secureArea.getKeyInfo(pqCred2.alias).algorithm)
            assertEquals(Algorithm.ESP256, pqtCred2.secureArea.getKeyInfo(pqtCred2.alias).algorithm)
            assertTrue(pqCred2.mso.deviceKey is EcPublicKey)
            assertTrue(pqtCred2.mso.deviceKey is EcPublicKey)
            assertTrue(doc2.getCertifiedCredentialsForDomain(TestAppUtils.CREDENTIAL_DOMAIN_MDOC_MAC_USER_AUTH).isEmpty())

            // 3. Null dsKeyPq / dsKeyPqt skips those domains cleanly
            val store3 = createTestStore(backing)
            val doc3 = store3.createDocument(displayName = "Only Trad", typeDisplayName = "Driving License")
            TestAppUtils.addMdocCredentials(
                document = doc3,
                documentType = DrivingLicense.getDocumentType(),
                secureArea = backing,
                secureAreaCreateKeySettingsFunc = { _, alg, userAuth, validFrom, validUntil ->
                    SoftwareCreateKeySettings.Builder()
                        .setAlgorithm(alg)
                        .setUserAuthenticationRequired(
                            userAuth,
                            if (userAuth) setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC) else emptySet()
                        )
                        .setValidityPeriod(validFrom, validUntil)
                        .build()
                },
                deviceKeyAlgorithm = Algorithm.ESP256,
                deviceKeyMacAlgorithm = Algorithm.UNSET,
                signedAt = now - 1.hours,
                validFrom = now - 1.hours,
                validUntil = now + 10.days,
                dsKey = dsKey,
                numCredentialsPerDomain = 1,
                givenNameOverride = "Erika",
                displayName = "Only Trad",
                dsKeyPq = null,
                dsKeyPqt = null,
            )
            assertEquals(2, doc3.getCertifiedCredentials().size)
            assertTrue(doc3.getCertifiedCredentialsForDomain(TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ).isEmpty())
            assertTrue(doc3.getCertifiedCredentialsForDomain(TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT).isEmpty())

            // 4. Negative require() checks for mismatched DS key algorithms
            assertFailsWith<IllegalArgumentException> {
                TestAppUtils.addMdocCredentials(
                    document = doc3,
                    documentType = DrivingLicense.getDocumentType(),
                    secureArea = backing,
                    secureAreaCreateKeySettingsFunc = { _, alg, userAuth, validFrom, validUntil ->
                        SoftwareCreateKeySettings.Builder()
                            .setAlgorithm(alg)
                            .setUserAuthenticationRequired(
                                userAuth,
                                if (userAuth) setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC) else emptySet()
                            )
                            .setValidityPeriod(validFrom, validUntil)
                            .build()
                    },
                    deviceKeyAlgorithm = Algorithm.ESP256,
                    deviceKeyMacAlgorithm = Algorithm.UNSET,
                    signedAt = now - 1.hours,
                    validFrom = now - 1.hours,
                    validUntil = now + 10.days,
                    dsKey = dsKey,
                    numCredentialsPerDomain = 1,
                    givenNameOverride = "Erika",
                    displayName = "Invalid PQ",
                    dsKeyPq = dsKey,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                TestAppUtils.addMdocCredentials(
                    document = doc3,
                    documentType = DrivingLicense.getDocumentType(),
                    secureArea = backing,
                    secureAreaCreateKeySettingsFunc = { _, alg, userAuth, validFrom, validUntil ->
                        SoftwareCreateKeySettings.Builder()
                            .setAlgorithm(alg)
                            .setUserAuthenticationRequired(
                                userAuth,
                                if (userAuth) setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC) else emptySet()
                            )
                            .setValidityPeriod(validFrom, validUntil)
                            .build()
                    },
                    deviceKeyAlgorithm = Algorithm.ESP256,
                    deviceKeyMacAlgorithm = Algorithm.UNSET,
                    signedAt = now - 1.hours,
                    validFrom = now - 1.hours,
                    validUntil = now + 10.days,
                    dsKey = dsKey,
                    numCredentialsPerDomain = 1,
                    givenNameOverride = "Erika",
                    displayName = "Invalid PQT",
                    dsKeyPqt = dsKeyPq,
                )
            }
        } finally {
            ecIaca.privateKey.close()
            pqIaca.privateKey.close()
            pqtIaca.privateKey.close()
            dsKey.privateKey.close()
            dsKeyPq.privateKey.close()
            dsKeyPqt.privateKey.close()
        }
    }

    @Test
    fun testDcqlCredentialSelectionWithVpFormatsAndPreferences() = runTest {
        if (Algorithm.ML_DSA_65 !in Crypto.supportedMlDsaAlgorithms ||
            Algorithm.ML_DSA_65_ES256 !in Crypto.supportedHybridSigningAlgorithms
        ) {
            return@runTest
        }
        val now = Clock.System.now().truncateToWholeSeconds()
        val secureArea = SoftwareSecureArea.create(EphemeralStorage())
        val documentStore = createTestStore(secureArea)
        val documentTypeRepository = DocumentTypeRepository().apply { addKnownTypes() }
        val document = documentStore.createDocument(displayName = "Test mDL", typeDisplayName = "Driving License")

        val ecIaca = createBundledEcIaca()
        val pqIaca = createBundledPqIaca()
        val pqtIaca = createBundledPqtIaca()
        val dsKey = generateDsKey(Algorithm.ESP256, ecIaca, now)
        val dsKeyPq = generateDsKey(Algorithm.ML_DSA_65, pqIaca, now)
        val dsKeyPqt = generateDsKey(Algorithm.ML_DSA_65_ES256, pqtIaca, now)

        try {
            TestAppUtils.addMdocCredentials(
                document = document,
                documentType = DrivingLicense.getDocumentType(),
                secureArea = secureArea,
                secureAreaCreateKeySettingsFunc = { _, alg, userAuth, validFrom, validUntil ->
                    SoftwareCreateKeySettings.Builder()
                        .setAlgorithm(alg)
                        .setUserAuthenticationRequired(
                            userAuth,
                            if (userAuth) setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC) else emptySet()
                        )
                        .setValidityPeriod(validFrom, validUntil)
                        .build()
                },
                deviceKeyAlgorithm = Algorithm.ESP256,
                deviceKeyMacAlgorithm = Algorithm.ECDH_P256,
                signedAt = now - 1.hours,
                validFrom = now - 1.hours,
                validUntil = now + 10.days,
                dsKey = dsKey,
                numCredentialsPerDomain = 1,
                givenNameOverride = "Erika",
                displayName = "Test mDL",
                dsKeyPq = dsKeyPq,
                dsKeyPqt = dsKeyPqt,
            )

            val dcql = DcqlQuery.fromJson(
                Json.parseToJsonElement(
                    """
                    {
                      "credentials": [
                        {
                          "id": "mdl",
                          "format": "mso_mdoc",
                          "meta": {
                            "doctype_value": "org.iso.18013.5.1.mDL"
                          },
                          "claims": [
                            { "path": ["org.iso.18013.5.1", "given_name"] }
                          ]
                        }
                      ]
                    }
                    """.trimIndent()
                ).jsonObject
            )

            suspend fun selectedDomain(
                preference: String,
                vpFormatsSupported: OpenID4VPVpFormatsSupported? = null,
            ): String {
                val source = SimplePresentmentSource(
                    documentStore = documentStore,
                    documentTypeRepository = documentTypeRepository,
                    preferSignatureToKeyAgreement = true,
                    domainsMdocSignature = TestAppUtils.mdocSignatureDomainsFor(
                        useAuth = true,
                        preference = preference,
                    ),
                )
                val data = dcql.execute(
                    presentmentSource = source,
                    vpFormatsSupported = vpFormatsSupported,
                )
                return data.useCases.single().solutions.single().matches.single().credential.domain
            }

            // Default (Traditional) preference selects EC when unconstrained, and negotiates PQ or PQ/T via vp_formats_supported
            assertEquals(
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH,
                selectedDomain(TestAppSettingsModel.MDOC_SIGNATURE_PREFERENCE_TRADITIONAL),
            )
            assertEquals(
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ,
                selectedDomain(
                    TestAppSettingsModel.MDOC_SIGNATURE_PREFERENCE_TRADITIONAL,
                    OpenID4VPVpFormatsSupported(
                        msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                            issuerAuthAlgValues = listOf(Algorithm.ML_DSA_65.coseAlgorithmIdentifier!!),
                            deviceAuthAlgValues = listOf(Algorithm.ML_DSA_65.coseAlgorithmIdentifier!!),
                        )
                    ),
                ),
            )
            assertEquals(
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT,
                selectedDomain(
                    TestAppSettingsModel.MDOC_SIGNATURE_PREFERENCE_TRADITIONAL,
                    OpenID4VPVpFormatsSupported(
                        msoMdoc = OpenID4VPVpFormatsSupported.MsoMdocFormat(
                            issuerAuthAlgValues = listOf(Algorithm.ML_DSA_65_ES256.coseAlgorithmIdentifier!!),
                            deviceAuthAlgValues = listOf(Algorithm.ML_DSA_65_ES256.coseAlgorithmIdentifier!!),
                        )
                    ),
                ),
            )

            // PQ/T preference selects PQ/T when unconstrained
            assertEquals(
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQT,
                selectedDomain(TestAppSettingsModel.MDOC_SIGNATURE_PREFERENCE_PQT),
            )
            // PQ preference selects PQ when unconstrained
            assertEquals(
                TestAppUtils.CREDENTIAL_DOMAIN_MDOC_USER_AUTH_PQ,
                selectedDomain(TestAppSettingsModel.MDOC_SIGNATURE_PREFERENCE_PQ),
            )
        } finally {
            ecIaca.privateKey.close()
            pqIaca.privateKey.close()
            pqtIaca.privateKey.close()
            dsKey.privateKey.close()
            dsKeyPq.privateKey.close()
            dsKeyPqt.privateKey.close()
        }
    }

    @Test
    fun testAddMdocCredentialsAuthorizesAllIsoTransactions() = runTest {
        val now = Clock.System.now().truncateToWholeSeconds()
        val secureArea = SoftwareSecureArea.create(EphemeralStorage())
        val documentStore = createTestStore(secureArea)
        val ecIaca = createBundledEcIaca()
        val dsKey = generateDsKey(Algorithm.ESP256, ecIaca, now)

        val keySettingsFunc: (
            ByteString, Algorithm, Boolean, Instant, Instant
        ) -> CreateKeySettings = { _, alg, userAuth, validFrom, validUntil ->
            SoftwareCreateKeySettings.Builder()
                .setAlgorithm(alg)
                .setUserAuthenticationRequired(
                    userAuth,
                    if (userAuth) setOf(SoftwareUserAuthType.PASSCODE, SoftwareUserAuthType.BIOMETRIC) else emptySet()
                )
                .setValidityPeriod(validFrom, validUntil)
                .build()
        }

        try {
            // Non-ZK key-bound mdoc (e.g. PhotoID) authorizes org.iso.transactiondata by default,
            // and overlapping per-element entries for that namespace are stripped to satisfy
            // ISO/IEC 18013-5 §9.1.2.4.
            val photoIdDoc = documentStore.createDocument(displayName = "Test Photo ID", typeDisplayName = "Photo ID")
            TestAppUtils.addMdocCredentials(
                document = photoIdDoc,
                documentType = PhotoID.getDocumentType(),
                secureArea = secureArea,
                secureAreaCreateKeySettingsFunc = keySettingsFunc,
                deviceKeyAlgorithm = Algorithm.ESP256,
                deviceKeyMacAlgorithm = Algorithm.UNSET,
                signedAt = now - 1.hours,
                validFrom = now - 1.hours,
                validUntil = now + 10.days,
                dsKey = dsKey,
                numCredentialsPerDomain = 1,
                givenNameOverride = "Erika",
                displayName = "Test Photo ID",
                deviceKeyAuthorizedDataElements = mapOf(
                    ISO_18013_TRANSACTION_DATA_NAMESPACE to listOf(PingTransaction.identifier)
                ),
            )
            val photoIdCreds = photoIdDoc.getCertifiedCredentials().filterIsInstance<KeyBoundMdocCredential>()
            assertEquals(2, photoIdCreds.size)

            val isoPingTx = PingTransaction.parseCbor(
                PingTransaction.serializeIso18013Request(PingTransaction.sampleData.payload)
            )
            val isoTextAcceptanceTx = TextAcceptanceTransaction.parseCbor(
                TextAcceptanceTransaction.serializeIso18013Request(TextAcceptanceTransaction.sampleData.payload)
            )
            val isoPaymentTx = PaymentTransaction.parseCbor(
                PaymentTransaction.serializeIso18013Request(PaymentTransaction.sampleData.payload)
            )
            val arbitraryTxType = object : TransactionType<String>(
                displayName = "Arbitrary",
                identifier = "org.example.arbitrary_tx",
            ) {}
            val isoArbitraryTx = TransactionData(
                type = arbitraryTxType,
                payload = "payload",
                protocol = TransactionProtocol.ISO_18013_5,
                rawBytes = ByteString(),
            )

            for (cred in photoIdCreds) {
                assertTrue(
                    ISO_18013_TRANSACTION_DATA_NAMESPACE in cred.mso.deviceKeyAuthorizedNamespaces,
                    "Expected $ISO_18013_TRANSACTION_DATA_NAMESPACE in deviceKeyAuthorizedNamespaces"
                )
                assertFalse(
                    ISO_18013_TRANSACTION_DATA_NAMESPACE in cred.mso.deviceKeyAuthorizedDataElements,
                    "Namespace must not appear in both AuthorizedNameSpaces and AuthorizedDataElements"
                )
                assertFalse(
                    cred.mso.validate(now).hasErrors,
                    "Expected valid MSO, got errors: ${cred.mso.validate(now).errors}"
                )
                assertTrue(PingTransaction.isApplicable(isoPingTx, cred))
                assertTrue(TextAcceptanceTransaction.isApplicable(isoTextAcceptanceTx, cred))
                assertTrue(arbitraryTxType.isApplicable(isoArbitraryTx, cred))
                assertFalse(PaymentTransaction.isApplicable(isoPaymentTx, cred))
            }

            // Payment card credential also authorizes org.iso.transactiondata and accepts PaymentTransaction.
            val paymentDoc = documentStore.createDocument(displayName = "Test Payment Card", typeDisplayName = "Payment Card")
            TestAppUtils.addMdocCredentials(
                document = paymentDoc,
                documentType = DigitalPaymentCredential.getDocumentType(),
                secureArea = secureArea,
                secureAreaCreateKeySettingsFunc = keySettingsFunc,
                deviceKeyAlgorithm = Algorithm.ESP256,
                deviceKeyMacAlgorithm = Algorithm.UNSET,
                signedAt = now - 1.hours,
                validFrom = now - 1.hours,
                validUntil = now + 10.days,
                dsKey = dsKey,
                numCredentialsPerDomain = 1,
                givenNameOverride = "Erika",
                displayName = "Test Payment Card",
            )
            val paymentCreds = paymentDoc.getCertifiedCredentials().filterIsInstance<KeyBoundMdocCredential>()
            assertEquals(2, paymentCreds.size)
            for (cred in paymentCreds) {
                assertTrue(ISO_18013_TRANSACTION_DATA_NAMESPACE in cred.mso.deviceKeyAuthorizedNamespaces)
                assertFalse(cred.mso.validate(now).hasErrors)
                assertTrue(PaymentTransaction.isApplicable(isoPaymentTx, cred))
                assertTrue(TextAcceptanceTransaction.isApplicable(isoTextAcceptanceTx, cred))
            }

            // ZKP-friendly credentials still omit keyAuthorizations for Longfellow compatibility.
            val zkDoc = documentStore.createDocument(displayName = "Test ZK mDL", typeDisplayName = "Driving License")
            TestAppUtils.addMdocCredentials(
                document = zkDoc,
                documentType = DrivingLicense.getDocumentType(),
                secureArea = secureArea,
                secureAreaCreateKeySettingsFunc = keySettingsFunc,
                deviceKeyAlgorithm = Algorithm.ESP256,
                deviceKeyMacAlgorithm = Algorithm.UNSET,
                signedAt = now - 1.hours,
                validFrom = now - 1.hours,
                validUntil = now + 10.days,
                dsKey = dsKey,
                numCredentialsPerDomain = 1,
                givenNameOverride = "Erika",
                displayName = "Test ZK mDL",
                zkFriendly = true,
            )
            val zkCreds = zkDoc.getCertifiedCredentials().filterIsInstance<KeyBoundMdocCredential>()
            assertEquals(2, zkCreds.size)
            for (cred in zkCreds) {
                assertTrue(cred.mso.deviceKeyAuthorizedNamespaces.isEmpty())
                assertTrue(cred.mso.deviceKeyAuthorizedDataElements.isEmpty())
                assertFalse(cred.mso.validate(now).hasErrors)
            }

            // Keyless mdoc credentials keep deviceKey = null and empty keyAuthorizations.
            val ticketDoc = documentStore.createDocument(displayName = "Test Ticket", typeDisplayName = "Movie Ticket")
            TestAppUtils.addMdocCredentials(
                document = ticketDoc,
                documentType = UtopiaMovieTicket.getDocumentType(),
                secureArea = secureArea,
                secureAreaCreateKeySettingsFunc = keySettingsFunc,
                deviceKeyAlgorithm = Algorithm.ESP256,
                deviceKeyMacAlgorithm = Algorithm.UNSET,
                signedAt = now - 1.hours,
                validFrom = now - 1.hours,
                validUntil = now + 10.days,
                dsKey = dsKey,
                numCredentialsPerDomain = 1,
                givenNameOverride = "Erika",
                displayName = "Test Ticket",
            )
            val ticketCred = ticketDoc.getCertifiedCredentials().single() as KeylessMdocCredential
            assertNull(ticketCred.mso.deviceKey)
            assertTrue(ticketCred.mso.deviceKeyAuthorizedNamespaces.isEmpty())
            assertTrue(ticketCred.mso.deviceKeyAuthorizedDataElements.isEmpty())
            assertFalse(ticketCred.mso.validate(now).hasErrors)
        } finally {
            ecIaca.privateKey.close()
            dsKey.privateKey.close()
        }
    }

    @Test
    fun testAddMdocCredentialsKeepsGivenNameTruncationCode() = runTest {
        val now = Clock.System.now().truncateToWholeSeconds()
        val softwareSecureArea = SoftwareSecureArea.create(EphemeralStorage())
        val documentStore = createTestStore(softwareSecureArea)
        val document = documentStore.createDocument(displayName = "Test mDL", typeDisplayName = "Driving License")
        val ecIaca = createBundledEcIaca()
        val dsKey = generateDsKey(Algorithm.ESP256, ecIaca, now)

        try {
            TestAppUtils.addMdocCredentials(
                document = document,
                documentType = DrivingLicense.getDocumentType(),
                secureArea = softwareSecureArea,
                secureAreaCreateKeySettingsFunc = { _, alg, _, validFrom, validUntil ->
                    SoftwareCreateKeySettings.Builder()
                        .setAlgorithm(alg)
                        .setValidityPeriod(validFrom, validUntil)
                        .build()
                },
                deviceKeyAlgorithm = Algorithm.ESP256,
                deviceKeyMacAlgorithm = Algorithm.ECDH_P256,
                signedAt = now - 1.hours,
                validFrom = now - 1.hours,
                validUntil = now + 10.days,
                dsKey = dsKey,
                numCredentialsPerDomain = 1,
                givenNameOverride = "Max",
                displayName = "Test mDL",
            )

            val creds = document.getCertifiedCredentials().filterIsInstance<KeyBoundMdocCredential>()
            assertTrue(creds.isNotEmpty())
            for (cred in creds) {
                val mdl = cred.issuerNamespaces.data[DrivingLicense.MDL_NAMESPACE]!!
                val aamva = cred.issuerNamespaces.data[DrivingLicense.AAMVA_NAMESPACE]!!
                assertEquals("Max", mdl["given_name"]!!.dataElementValue.asTstr)
                assertEquals("Max", mdl["given_name_national_character"]!!.dataElementValue.asTstr)
                assertEquals("N", aamva["given_name_truncation"]!!.dataElementValue.asTstr)
                assertEquals("N", aamva["family_name_truncation"]!!.dataElementValue.asTstr)
            }
        } finally {
            ecIaca.privateKey.close()
            dsKey.privateKey.close()
        }
    }

    @Test
    fun testIsGivenNameElement() {
        val string = DocumentAttributeType.String
        val options = DocumentAttributeType.StringOptions(listOf(StringOption("N", "Not truncated")))
        assertTrue(TestAppUtils.isGivenNameElement("given_name", string))
        assertTrue(TestAppUtils.isGivenNameElement("given_name_birth", string))
        assertFalse(TestAppUtils.isGivenNameElement("given_name_truncation", options))
        assertFalse(TestAppUtils.isGivenNameElement("given_name", options))
        assertFalse(TestAppUtils.isGivenNameElement("given_name", DocumentAttributeType.Number))
        assertFalse(TestAppUtils.isGivenNameElement("family_name", string))
        assertFalse(TestAppUtils.isGivenNameElement("aka_given_name", string))
        assertFalse(TestAppUtils.isGivenNameElement("", string))
    }

    @Test
    fun testIsGivenNameElementForKnownTypes() {
        val documentTypeRepository = DocumentTypeRepository().apply { addKnownTypes() }
        val matched = mutableSetOf<String>()
        val skipped = mutableSetOf<String>()
        for (documentType in documentTypeRepository.documentTypes) {
            val attributes = documentType.mdocDocumentType?.namespaces?.values
                ?.flatMap { ns -> ns.dataElements.map { (name, de) -> name to de.attribute } }
                .orEmpty() + documentType.jsonDocumentType?.claims?.toList().orEmpty()
            for ((name, attribute) in attributes) {
                if (!name.startsWith("given_name")) continue
                if (TestAppUtils.isGivenNameElement(name, attribute.type)) matched.add(name) else skipped.add(name)
            }
        }
        assertEquals(setOf("given_name_truncation"), skipped)
        assertTrue(
            matched.containsAll(
                setOf(
                    "given_name",
                    "given_name_birth",
                    "given_name_latin1",
                    "given_name_national_character",
                    "given_name_viz",
                )
            )
        )
    }
}
