package org.multipaz.testapp

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString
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
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.documenttype.knowntypes.DrivingLicense
import org.multipaz.documenttype.knowntypes.addKnownTypes
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.openid.OpenID4VPVpFormatsSupported
import org.multipaz.openid.dcql.DcqlQuery
import org.multipaz.presentment.SimplePresentmentSource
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

    private suspend fun createBundledEcIaca(now: Instant): AsymmetricKey.X509CertifiedExplicit {
        val priv = Crypto.createEcPrivateKey(EcCurve.P384)
        val cert = MdocUtil.generateIacaCertificate(
            iacaKey = AsymmetricKey.AnonymousExplicit(priv),
            subject = X500Name.fromName("C=US,CN=OWF Multipaz TEST IACA"),
            serial = ASN1Integer.fromRandom(numBits = 128),
            validFrom = now - 1.days,
            validUntil = now + 365.days,
        )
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
        if (Algorithm.ML_DSA_65 !in Crypto.supportedMlDsaAlgorithms ||
            Algorithm.ML_DSA_65_ES384 !in Crypto.supportedHybridSigningAlgorithms
        ) {
            return@runTest
        }
        val checkTime = Instant.parse("2027-01-01T00:00:00Z")

        val pqCert = TestAppBundledIacas.iacaCertPq
        val pqtCert = TestAppBundledIacas.iacaCertPqt
        assertEquals("d5d4d51ff36aaa00a67a37b712f458b3d6e2f9e7", pqCert.subjectKeyIdentifier?.toHex())
        assertEquals("3af41c45b30d4b074b629f7489d81ff0a8ede63f", pqtCert.subjectKeyIdentifier?.toHex())
        assertEquals(true, pqCert.basicConstraints?.first)
        assertEquals(true, pqtCert.basicConstraints?.first)
        assertTrue(X509KeyUsage.KEY_CERT_SIGN in pqCert.keyUsage)
        assertTrue(X509KeyUsage.KEY_CERT_SIGN in pqtCert.keyUsage)
        pqCert.verify(pqCert.publicKey)
        pqtCert.verify(pqtCert.publicKey)
        X509CertChain(listOf(pqCert)).validate(validateAt = checkTime)
        X509CertChain(listOf(pqtCert)).validate(validateAt = checkTime)

        val trustManager = ConfigurableTrustManager(
            identifier = "testBundledIacas",
            entries = listOf(
                TrustEntryX509Cert(
                    identifier = "pq",
                    metadata = TrustMetadata(displayName = "OWF Multipaz TestApp Issuer (PQ)", testOnly = true),
                    certificate = pqCert,
                ),
                TrustEntryX509Cert(
                    identifier = "pqt",
                    metadata = TrustMetadata(displayName = "OWF Multipaz TestApp Issuer (PQ/T)", testOnly = true),
                    certificate = pqtCert,
                ),
            ),
        )

        val pqIaca = createBundledPqIaca()
        val pqtIaca = createBundledPqtIaca()
        val dsPq = generateDsKey(Algorithm.ML_DSA_65, pqIaca, checkTime)
        val dsPqt = generateDsKey(Algorithm.ML_DSA_65_ES256, pqtIaca, checkTime)
        try {
            assertEquals(pqIaca.publicKey, pqCert.publicKey)
            assertEquals(pqtIaca.publicKey, pqtCert.publicKey)

            val pqTrust = trustManager.verify(dsPq.certChain.certificates, atTime = checkTime)
            assertTrue(pqTrust.isTrusted)
            assertEquals("OWF Multipaz TestApp Issuer (PQ)", pqTrust.trustPoints.single().metadata.displayName)

            val pqtTrust = trustManager.verify(dsPqt.certChain.certificates, atTime = checkTime)
            assertTrue(pqtTrust.isTrusted)
            assertEquals("OWF Multipaz TestApp Issuer (PQ/T)", pqtTrust.trustPoints.single().metadata.displayName)
        } finally {
            pqIaca.privateKey.close()
            pqtIaca.privateKey.close()
            dsPq.privateKey.close()
            dsPqt.privateKey.close()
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

        val ecIaca = createBundledEcIaca(now)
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
        val ecIaca = createBundledEcIaca(now)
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

        val ecIaca = createBundledEcIaca(now)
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
}
