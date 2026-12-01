package org.multipaz.securearea

import kotlinx.coroutines.test.runTest
import kotlinx.io.bytestring.ByteString
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.securearea.config.SecureAreaConfiguration
import org.multipaz.securearea.config.SecureAreaConfigurationAndroidKeystore
import org.multipaz.securearea.config.fromCbor
import org.multipaz.securearea.config.toCbor
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds

class AndroidKeystoreCreateKeySettingsTest {

    @Test
    fun testInvalidatedByBiometricEnrollmentDefaultsToFalse() {
        val settings = AndroidKeystoreCreateKeySettings.Builder(ByteString(1, 2, 3))
            .setUserAuthenticationRequired(
                required = true,
                timeout = 0.seconds,
                userAuthenticationTypes = setOf(
                    UserAuthenticationType.LSKF,
                    UserAuthenticationType.BIOMETRIC,
                )
            )
            .build()
        assertFalse(settings.invalidatedByBiometricEnrollment)

        val config = SecureAreaConfigurationAndroidKeystore(
            algorithm = Algorithm.ESP256.name,
            useStrongBox = false,
            userAuthenticationRequired = true,
            userAuthenticationTimeoutMillis = 0L,
            userAuthenticationTypes = UserAuthenticationType.encodeSet(
                setOf(UserAuthenticationType.LSKF, UserAuthenticationType.BIOMETRIC)
            ),
        )
        assertFalse(config.invalidatedByBiometricEnrollment)
    }

    @Test
    fun testSetInvalidatedByBiometricEnrollmentAndConfigurationRoundTrip() {
        val explicitTrue = AndroidKeystoreCreateKeySettings.Builder(ByteString(1, 2, 3))
            .setUserAuthenticationRequired(
                required = true,
                timeout = 0.seconds,
                userAuthenticationTypes = setOf(
                    UserAuthenticationType.LSKF,
                    UserAuthenticationType.BIOMETRIC,
                )
            )
            .setInvalidatedByBiometricEnrollment(true)
            .build()
        assertTrue(explicitTrue.invalidatedByBiometricEnrollment)

        val explicitFalse = AndroidKeystoreCreateKeySettings.Builder(ByteString(1, 2, 3))
            .setInvalidatedByBiometricEnrollment(true)
            .setInvalidatedByBiometricEnrollment(false)
            .build()
        assertFalse(explicitFalse.invalidatedByBiometricEnrollment)

        val config = SecureAreaConfigurationAndroidKeystore(
            algorithm = Algorithm.ESP256.name,
            useStrongBox = true,
            userAuthenticationRequired = true,
            userAuthenticationTimeoutMillis = 0L,
            userAuthenticationTypes = UserAuthenticationType.encodeSet(
                setOf(UserAuthenticationType.LSKF, UserAuthenticationType.BIOMETRIC)
            ),
            invalidatedByBiometricEnrollment = true,
        )
        val decodedConfig = assertIs<SecureAreaConfigurationAndroidKeystore>(
            SecureAreaConfiguration.fromCbor(config.toCbor())
        )
        assertTrue(decodedConfig.invalidatedByBiometricEnrollment)

        val applied = AndroidKeystoreCreateKeySettings.Builder(ByteString(4, 5, 6))
            .applyConfiguration(decodedConfig)
            .build()
        assertTrue(applied.invalidatedByBiometricEnrollment)
        assertTrue(applied.useStrongBox)
    }

    @Test
    fun testKeyMetadataCborRoundTripAndLegacyDefaults() = runTest {
        val key = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now()
        val cert = X509Cert.Builder(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.anonymous(key),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=Test"),
            issuer = X500Name.fromName("CN=Test"),
            validFrom = now,
            validUntil = now + 1.days,
        ).build()
        val chain = X509CertChain(listOf(cert))

        val metadataTrue = AndroidSecureAreaKeyMetadata(
            algorithm = Algorithm.ESP256,
            attestKeyAlias = null,
            userAuthenticationRequired = true,
            userAuthenticationTimeoutMillis = 0L,
            useStrongBox = false,
            attestation = chain,
            invalidatedByBiometricEnrollment = true,
        )
        val roundTripped = AndroidSecureAreaKeyMetadata.fromCbor(metadataTrue.toCbor())
        assertTrue(roundTripped.invalidatedByBiometricEnrollment)
        assertEquals(Algorithm.ESP256, roundTripped.algorithm)

        // Legacy CBOR map without "invalidatedByBiometricEnrollment" must default to false.
        val legacyCbor = Cbor.encode(
            buildCborMap {
                put("algorithm", Algorithm.ESP256.name)
                put("userAuthenticationRequired", true)
                put("userAuthenticationTimeoutMillis", 0L)
                put("useStrongBox", false)
                put("attestation", chain.toDataItem())
            }
        )
        val legacyDecoded = AndroidSecureAreaKeyMetadata.fromCbor(legacyCbor)
        assertFalse(legacyDecoded.invalidatedByBiometricEnrollment)
    }
}
