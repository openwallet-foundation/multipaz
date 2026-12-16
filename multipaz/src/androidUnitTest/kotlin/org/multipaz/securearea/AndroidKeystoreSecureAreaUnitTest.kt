package org.multipaz.securearea

import android.security.keystore.KeyProperties
import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.checkSignature
import org.multipaz.crypto.javaPrivateKey
import org.multipaz.securearea.config.SecureAreaConfiguration
import org.multipaz.securearea.config.SecureAreaConfigurationAndroidKeystore
import org.multipaz.securearea.config.fromCbor
import org.multipaz.securearea.config.toCbor
import org.multipaz.testUtilSetupCryptoProvider
import java.security.Signature
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class AndroidKeystoreSecureAreaUnitTest {

    @BeforeTest
    fun setup() = testUtilSetupCryptoProvider()

    @Test
    fun testSupportedAlgorithmsForCapabilities() {
        val base = AndroidKeystoreSecureArea.supportedAlgorithmsForCapabilities(
            curve25519Supported = false,
            keyAgreementSupported = false,
            mlDsaSupported = false,
        )
        assertTrue(Algorithm.ESP256 in base)
        assertTrue(Algorithm.ESP384 in base)
        assertTrue(Algorithm.ESP512 in base)
        assertFalse(Algorithm.ED25519 in base)
        assertFalse(Algorithm.ECDH_P256 in base)
        assertFalse(Algorithm.ECDH_P384 in base)
        assertFalse(Algorithm.ECDH_P521 in base)
        assertFalse(Algorithm.ECDH_X25519 in base)
        assertFalse(Algorithm.ML_DSA_65 in base)
        assertFalse(Algorithm.ML_DSA_87 in base)

        val withKeyAgreement = AndroidKeystoreSecureArea.supportedAlgorithmsForCapabilities(
            curve25519Supported = false,
            keyAgreementSupported = true,
            mlDsaSupported = false,
        )
        assertTrue(Algorithm.ESP256 in withKeyAgreement)
        assertTrue(Algorithm.ESP384 in withKeyAgreement)
        assertTrue(Algorithm.ESP512 in withKeyAgreement)
        assertTrue(Algorithm.ECDH_P256 in withKeyAgreement)
        assertTrue(Algorithm.ECDH_P384 in withKeyAgreement)
        assertTrue(Algorithm.ECDH_P521 in withKeyAgreement)
        assertFalse(Algorithm.ECDH_X25519 in withKeyAgreement)

        val allEnabled = AndroidKeystoreSecureArea.supportedAlgorithmsForCapabilities(
            curve25519Supported = true,
            keyAgreementSupported = true,
            mlDsaSupported = true,
        )
        for (expected in listOf(
            Algorithm.ESP256,
            Algorithm.ESP384,
            Algorithm.ESP512,
            Algorithm.ED25519,
            Algorithm.ECDH_P256,
            Algorithm.ECDH_P384,
            Algorithm.ECDH_P521,
            Algorithm.ECDH_X25519,
            Algorithm.ML_DSA_65,
            Algorithm.ML_DSA_87,
        )) {
            assertTrue(expected in allEnabled, "Expected $expected in supported algorithms")
        }

        for (unsupported in listOf(
            Algorithm.ESB256,
            Algorithm.ESB384,
            Algorithm.ESB512,
            Algorithm.ED448,
            Algorithm.ECDH_X448,
        )) {
            assertFalse(unsupported in allEnabled, "Did not expect $unsupported in supported algorithms")
        }
    }

    @Test
    fun testEcKeyGenParamsForSupportedAlgorithms() {
        assertEquals(
            AndroidKeystoreSecureArea.EcKeyGenParams(
                curveName = null,
                digest = KeyProperties.DIGEST_SHA256,
            ),
            AndroidKeystoreSecureArea.ecKeyGenParamsFor(Algorithm.ESP256),
        )
        assertEquals(
            AndroidKeystoreSecureArea.EcKeyGenParams(
                curveName = null,
                digest = KeyProperties.DIGEST_SHA256,
            ),
            AndroidKeystoreSecureArea.ecKeyGenParamsFor(Algorithm.ECDH_P256),
        )
        assertEquals(
            AndroidKeystoreSecureArea.EcKeyGenParams(
                curveName = "secp384r1",
                digest = KeyProperties.DIGEST_SHA384,
            ),
            AndroidKeystoreSecureArea.ecKeyGenParamsFor(Algorithm.ESP384),
        )
        assertEquals(
            AndroidKeystoreSecureArea.EcKeyGenParams(
                curveName = "secp384r1",
                digest = null,
            ),
            AndroidKeystoreSecureArea.ecKeyGenParamsFor(Algorithm.ECDH_P384),
        )
        assertEquals(
            AndroidKeystoreSecureArea.EcKeyGenParams(
                curveName = "secp521r1",
                digest = KeyProperties.DIGEST_SHA512,
            ),
            AndroidKeystoreSecureArea.ecKeyGenParamsFor(Algorithm.ESP512),
        )
        assertEquals(
            AndroidKeystoreSecureArea.EcKeyGenParams(
                curveName = "secp521r1",
                digest = null,
            ),
            AndroidKeystoreSecureArea.ecKeyGenParamsFor(Algorithm.ECDH_P521),
        )
        assertEquals(
            AndroidKeystoreSecureArea.EcKeyGenParams(
                curveName = "ed25519",
                digest = KeyProperties.DIGEST_NONE,
            ),
            AndroidKeystoreSecureArea.ecKeyGenParamsFor(Algorithm.ED25519),
        )
        assertEquals(
            AndroidKeystoreSecureArea.EcKeyGenParams(
                curveName = "x25519",
                digest = null,
            ),
            AndroidKeystoreSecureArea.ecKeyGenParamsFor(Algorithm.ECDH_X25519),
        )
    }

    @Test
    fun testEcKeyGenParamsForUnsupportedAlgorithmsRejected() {
        for (unsupported in listOf(
            Algorithm.ESB256,
            Algorithm.ESB384,
            Algorithm.ESB512,
            Algorithm.ED448,
            Algorithm.ECDH_X448,
            Algorithm.ES384,
            Algorithm.ES512,
        )) {
            assertFailsWith<IllegalArgumentException>(
                message = "Expected $unsupported to be rejected"
            ) {
                AndroidKeystoreSecureArea.ecKeyGenParamsFor(unsupported)
            }
        }
    }

    @Test
    fun testResolveExistingEcAlgorithm() {
        assertEquals(
            Algorithm.ESP256,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.P256,
                keySize = 256,
                isSign = true,
                isAgreeKey = false,
            )
        )
        assertEquals(
            Algorithm.ECDH_P256,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.P256,
                keySize = 256,
                isSign = false,
                isAgreeKey = true,
            )
        )
        assertEquals(
            Algorithm.ECDH_P256,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.P256,
                keySize = 256,
                isSign = true,
                isAgreeKey = true,
            )
        )

        assertEquals(
            Algorithm.ESP384,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.P384,
                keySize = 384,
                isSign = true,
                isAgreeKey = false,
            )
        )
        assertEquals(
            Algorithm.ECDH_P384,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.P384,
                keySize = 384,
                isSign = false,
                isAgreeKey = true,
            )
        )
        assertEquals(
            Algorithm.ECDH_P384,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.P384,
                keySize = 384,
                isSign = true,
                isAgreeKey = true,
            )
        )

        assertEquals(
            Algorithm.ESP512,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.P521,
                keySize = 521,
                isSign = true,
                isAgreeKey = false,
            )
        )
        assertEquals(
            Algorithm.ECDH_P521,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.P521,
                keySize = 521,
                isSign = false,
                isAgreeKey = true,
            )
        )
        assertEquals(
            Algorithm.ECDH_P521,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.P521,
                keySize = 521,
                isSign = true,
                isAgreeKey = true,
            )
        )

        assertEquals(
            Algorithm.ED25519,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.ED25519,
                keySize = 256,
                isSign = true,
                isAgreeKey = false,
            )
        )
        assertNull(
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.ED25519,
                keySize = 256,
                isSign = false,
                isAgreeKey = true,
            )
        )
        assertEquals(
            Algorithm.ECDH_X25519,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.X25519,
                keySize = 256,
                isSign = false,
                isAgreeKey = true,
            )
        )
        assertNull(
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.X25519,
                keySize = 256,
                isSign = true,
                isAgreeKey = false,
            )
        )

        // Fallback via keySize when certificate curve is unavailable
        assertEquals(
            Algorithm.ESP256,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = null,
                keySize = 256,
                isSign = true,
                isAgreeKey = false,
            )
        )
        assertEquals(
            Algorithm.ESP384,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = null,
                keySize = 384,
                isSign = true,
                isAgreeKey = false,
            )
        )
        assertEquals(
            Algorithm.ECDH_P521,
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = null,
                keySize = 521,
                isSign = false,
                isAgreeKey = true,
            )
        )

        // No matching purpose or unsupported curve
        assertNull(
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.P384,
                keySize = 384,
                isSign = false,
                isAgreeKey = false,
            )
        )
        assertNull(
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.BRAINPOOLP384R1,
                keySize = 384,
                isSign = true,
                isAgreeKey = false,
            )
        )
        assertNull(
            AndroidKeystoreSecureArea.resolveExistingEcAlgorithm(
                curve = EcCurve.ED448,
                keySize = 448,
                isSign = true,
                isAgreeKey = false,
            )
        )
    }

    @Test
    fun testGetSignatureAlgorithmName() {
        assertEquals(
            "SHA256withECDSA",
            AndroidKeystoreSecureArea.getSignatureAlgorithmName(Algorithm.ESP256),
        )
        assertEquals(
            "SHA384withECDSA",
            AndroidKeystoreSecureArea.getSignatureAlgorithmName(Algorithm.ESP384),
        )
        assertEquals(
            "SHA512withECDSA",
            AndroidKeystoreSecureArea.getSignatureAlgorithmName(Algorithm.ESP512),
        )
    }

    @Test
    fun testSignatureFromDerP384AndP521JcaSignatures() = runTest {
        val message = "test-p384-and-p521-signature".encodeToByteArray()

        for ((curve, algorithm, expectedSize) in listOf(
            Triple(EcCurve.P384, Algorithm.ESP384, 48),
            Triple(EcCurve.P521, Algorithm.ESP512, 66),
        )) {
            val privateKey = Crypto.createEcPrivateKey(curve)
            try {
                val jcaSig = Signature.getInstance(
                    AndroidKeystoreSecureArea.getSignatureAlgorithmName(algorithm)
                )
                jcaSig.initSign(privateKey.javaPrivateKey)
                jcaSig.update(message)
                val derSignature = jcaSig.sign()

                val ecSignature = AndroidKeystoreSecureArea.signatureFromDer(curve, derSignature)
                assertEquals(expectedSize, ecSignature.r.size)
                assertEquals(expectedSize, ecSignature.s.size)

                Crypto.checkSignature(
                    publicKey = privateKey.publicKey,
                    message = ByteString(message),
                    algorithm = algorithm,
                    signature = ecSignature,
                )
            } finally {
                privateKey.close()
            }
        }
    }

    @Test
    fun testSignatureFromDerPaddingAndLeadingZeroHandling() {
        // P-384 (48 bytes): 49-byte ASN.1 INTEGER with leading 0x00 sign byte, and 47-byte short INTEGER
        val rUnsigned48 = ByteArray(48) { idx -> (idx + 1).toByte() }
        rUnsigned48[0] = 0x80.toByte()
        val rDer49 = byteArrayOf(0x00) + rUnsigned48
        val sShort47 = ByteArray(47) { idx -> (idx + 0x10).toByte() }
        sShort47[0] = 0x7f.toByte()
        val derP384 = ASN1.encode(
            ASN1Sequence(
                listOf(
                    ASN1Integer(ByteString(rDer49)),
                    ASN1Integer(ByteString(sShort47)),
                )
            )
        )
        val parsedP384 = AndroidKeystoreSecureArea.signatureFromDer(EcCurve.P384, derP384.toByteArray())
        assertContentEquals(rUnsigned48, parsedP384.r.toByteArray())
        assertContentEquals(byteArrayOf(0x00) + sShort47, parsedP384.s.toByteArray())

        // P-521 (66 bytes): 66-byte INTEGER starting with 0x01, and 64-byte short INTEGER
        val rP521 = ByteArray(66) { idx -> (idx + 1).toByte() }
        rP521[0] = 0x01
        val sP521Short64 = ByteArray(64) { idx -> (idx + 0x20).toByte() }
        sP521Short64[0] = 0x7f.toByte()
        val derP521 = ASN1.encode(
            ASN1Sequence(
                listOf(
                    ASN1Integer(ByteString(rP521)),
                    ASN1Integer(ByteString(sP521Short64)),
                )
            )
        )
        val parsedP521 = AndroidKeystoreSecureArea.signatureFromDer(EcCurve.P521, derP521.toByteArray())
        assertContentEquals(rP521, parsedP521.r.toByteArray())
        assertContentEquals(byteArrayOf(0x00, 0x00) + sP521Short64, parsedP521.s.toByteArray())

        // P-521 (66 bytes): 66-byte DER INTEGER with leading 0x00 sign byte for a 65-byte unsigned value
        val sUnsigned65 = ByteArray(65) { idx -> (idx + 3).toByte() }
        sUnsigned65[0] = 0x80.toByte()
        val derP521WithSignZero = ASN1.encode(
            ASN1Sequence(
                listOf(
                    ASN1Integer(ByteString(rP521)),
                    ASN1Integer(ByteString(byteArrayOf(0x00) + sUnsigned65)),
                )
            )
        )
        val parsedP521WithSignZero =
            AndroidKeystoreSecureArea.signatureFromDer(EcCurve.P521, derP521WithSignZero.toByteArray())
        assertContentEquals(rP521, parsedP521WithSignZero.r.toByteArray())
        assertContentEquals(byteArrayOf(0x00) + sUnsigned65, parsedP521WithSignZero.s.toByteArray())
    }

    @Test
    fun testMetadataAndConfigurationCborRoundTripForP384AndP521() = runTest {
        val now = Clock.System.now()
        for ((curve, algorithm) in listOf(
            EcCurve.P384 to Algorithm.ESP384,
            EcCurve.P521 to Algorithm.ESP512,
            EcCurve.P384 to Algorithm.ECDH_P384,
            EcCurve.P521 to Algorithm.ECDH_P521,
        )) {
            val signingCurve = if (algorithm.isSigning) curve else EcCurve.P384
            val key = Crypto.createEcPrivateKey(signingCurve)
            try {
                val cert = X509Cert.Builder(
                    publicKey = key.publicKey,
                    signingKey = AsymmetricKey.anonymous(key),
                    serialNumber = ASN1Integer(1),
                    subject = X500Name.fromName("CN=Test"),
                    issuer = X500Name.fromName("CN=Test"),
                    validFrom = now,
                    validUntil = now + 1.days,
                ).build()
                val metadata = AndroidSecureAreaKeyMetadata(
                    algorithm = algorithm,
                    attestKeyAlias = null,
                    userAuthenticationRequired = false,
                    userAuthenticationTimeoutMillis = 0L,
                    useStrongBox = false,
                    attestation = X509CertChain(listOf(cert)),
                    invalidatedByBiometricEnrollment = false,
                )
                val roundTrippedMetadata = AndroidSecureAreaKeyMetadata.fromCbor(metadata.toCbor())
                assertEquals(algorithm, roundTrippedMetadata.algorithm)
                assertFalse(roundTrippedMetadata.useStrongBox)

                val config = SecureAreaConfigurationAndroidKeystore(
                    algorithm = algorithm.name,
                    useStrongBox = false,
                    userAuthenticationRequired = false,
                    userAuthenticationTimeoutMillis = 0L,
                    userAuthenticationTypes = 0L,
                )
                val decodedConfig = assertIs<SecureAreaConfigurationAndroidKeystore>(
                    SecureAreaConfiguration.fromCbor(config.toCbor())
                )
                assertEquals(algorithm.name, decodedConfig.algorithm)

                val appliedSettings = AndroidKeystoreCreateKeySettings.Builder(ByteString(1, 2, 3))
                    .applyConfiguration(decodedConfig)
                    .build()
                assertEquals(algorithm, appliedSettings.algorithm)
            } finally {
                key.close()
            }
        }
    }
}
