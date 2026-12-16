package org.multipaz.tools.frontend

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPrivateKey
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.HybridKemPrivateKey
import org.multipaz.crypto.HybridKemPublicKey
import org.multipaz.crypto.HybridPrivateKey
import org.multipaz.crypto.HybridPublicKey
import org.multipaz.crypto.MlDsaPrivateKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.MlKemPrivateKey
import org.multipaz.crypto.MlKemPublicKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.RsaPrivateKey
import org.multipaz.crypto.RsaPublicKey
import org.multipaz.crypto.SignatureVerificationException

/**
 * Cryptographically verifies that [privateKey] corresponds to [expectedPublicKey].
 *
 * When [requireSigning] is `true`, non-signing keys (KEM and key-agreement-only curves) are
 * rejected.
 */
internal suspend fun verifyPrivateKeyMatchesPublicKey(
    privateKey: PrivateKey,
    expectedPublicKey: PublicKey,
    requireSigning: Boolean = true,
) {
    require(privateKey.publicKey == expectedPublicKey) {
        "Private key does not correspond to the provided certificate or public key."
    }
    val probe = "multipaz-key-verification".encodeToByteString()
    try {
        when (privateKey) {
            is MlKemPrivateKey -> {
                require(!requireSigning) { "ML-KEM private keys cannot be used for signing." }
                val pub = expectedPublicKey as? MlKemPublicKey
                    ?: throw IllegalArgumentException("Expected an ML-KEM public key.")
                val matched = Crypto.kemEncapsulate(pub).use { encap ->
                    Crypto.kemDecapsulate(privateKey, encap.ciphertext).use { decap ->
                        decap == encap.sharedSecret
                    }
                }
                require(matched) { "ML-KEM private key does not match the expected public key." }
            }

            is HybridKemPrivateKey -> {
                require(!requireSigning) { "Hybrid KEM private keys cannot be used for signing." }
                val pub = expectedPublicKey as? HybridKemPublicKey
                    ?: throw IllegalArgumentException("Expected a hybrid KEM public key.")
                val matched = Crypto.kemEncapsulate(pub).use { encap ->
                    Crypto.kemDecapsulate(privateKey, encap.ciphertext).use { decap ->
                        decap == encap.sharedSecret
                    }
                }
                require(matched) { "Hybrid KEM private key does not match the expected public key." }
            }

            is MlDsaPrivateKey -> {
                val pub = expectedPublicKey as? MlDsaPublicKey
                    ?: throw IllegalArgumentException("Expected an ML-DSA public key.")
                val sig = Crypto.sign(privateKey, privateKey.algorithm, probe)
                Crypto.checkSignature(pub, probe, privateKey.algorithm, sig)
            }

            is HybridPrivateKey -> {
                val pub = expectedPublicKey as? HybridPublicKey
                    ?: throw IllegalArgumentException("Expected a hybrid public key.")
                val sig = Crypto.sign(privateKey, privateKey.algorithm, probe)
                Crypto.checkSignature(pub, probe, privateKey.algorithm, sig)
            }

            is RsaPrivateKey -> {
                val pub = expectedPublicKey as? RsaPublicKey
                    ?: throw IllegalArgumentException("Expected an RSA public key.")
                val sig = Crypto.sign(privateKey, Algorithm.RS256, probe)
                Crypto.checkSignature(pub, probe, Algorithm.RS256, sig)
            }

            is EcPrivateKey -> {
                val pub = expectedPublicKey as? EcPublicKey
                    ?: throw IllegalArgumentException("Expected an EC public key.")
                require(privateKey.curve in Crypto.supportedCurves) {
                    "Cannot cryptographically verify private key for unsupported curve ${privateKey.curve}."
                }
                if (privateKey.curve.supportsSigning &&
                    privateKey.curve.defaultSigningAlgorithmFullySpecified.isSigning
                ) {
                    val alg = privateKey.curve.defaultSigningAlgorithmFullySpecified
                    val sig = Crypto.sign(privateKey, alg, probe)
                    Crypto.checkSignature(pub, probe, alg, sig)
                } else {
                    require(!requireSigning) {
                        "Curve ${privateKey.curve} does not support signing."
                    }
                    require(privateKey.curve.supportsKeyAgreement) {
                        "Cannot cryptographically verify private key for curve ${privateKey.curve}."
                    }
                    val matched = Crypto.createEcPrivateKey(privateKey.curve).use { eph ->
                        Crypto.keyAgreement(privateKey, eph.publicKey).use { ss1 ->
                            Crypto.keyAgreement(eph, pub).use { ss2 ->
                                ss1 == ss2
                            }
                        }
                    }
                    require(matched) { "EC key-agreement private key does not match the expected public key." }
                }
            }
        }
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: IllegalArgumentException) {
        throw e
    } catch (e: Throwable) {
        throw IllegalArgumentException(
            "Private key does not cryptographically match the expected public key.",
            e
        )
    }
}
