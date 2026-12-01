package org.multipaz.securearea

import kotlinx.coroutines.test.runTest
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

class KeyAttestationTest {
    @Test
    fun rejectsEmptyChainAndMismatchedLeafPublicKey() = runTest {
        val keyA = Crypto.createEcPrivateKey(EcCurve.P256)
        val keyB = Crypto.createEcPrivateKey(EcCurve.P256)
        val now = Clock.System.now()
        val certA = X509Cert.Builder(
            publicKey = keyA.publicKey,
            signingKey = AsymmetricKey.anonymous(keyA, Algorithm.ES256),
            serialNumber = ASN1Integer(1),
            subject = X500Name.fromName("CN=KeyA"),
            issuer = X500Name.fromName("CN=KeyA"),
            validFrom = now - 1.days,
            validUntil = now + 30.days
        ).build()

        // Valid null chain
        val nullChainAttestation = KeyAttestation(keyA.publicKey, null)
        assertEquals(keyA.publicKey, nullChainAttestation.publicKey)
        assertNull(nullChainAttestation.certChain)

        // Valid matching chain
        val matchingAttestation = KeyAttestation(keyA.publicKey, X509CertChain(listOf(certA)))
        assertEquals(keyA.publicKey, matchingAttestation.publicKey)

        // Empty chain rejected
        assertFailsWith<IllegalArgumentException> {
            KeyAttestation(keyA.publicKey, X509CertChain(emptyList()))
        }

        // Mismatched leaf public key rejected
        assertFailsWith<IllegalArgumentException> {
            KeyAttestation(keyB.publicKey, X509CertChain(listOf(certA)))
        }
    }
}
