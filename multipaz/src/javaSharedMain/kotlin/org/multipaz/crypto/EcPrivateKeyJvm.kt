package org.multipaz.crypto

import org.multipaz.asn1.OID
import org.multipaz.crypto.Crypto.fixupEcDsaPrivateKeyMaterial
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.PublicKey
import java.security.interfaces.ECPrivateKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec
import java.security.spec.PKCS8EncodedKeySpec

/**
 * Converts this JCA [PrivateKey] to a Multipaz [EcPrivateKey] paired with [publicKey] on [curve].
 *
 * @param publicKey the corresponding JCA public key.
 * @param curve the elliptic curve of the key pair.
 * @return the corresponding [EcPrivateKey].
 */
fun PrivateKey.toEcPrivateKey(publicKey: PublicKey, curve: EcCurve): EcPrivateKey =
    when (curve) {
        EcCurve.P256,
        EcCurve.P384,
        EcCurve.P521,
        EcCurve.BRAINPOOLP256R1,
        EcCurve.BRAINPOOLP320R1,
        EcCurve.BRAINPOOLP384R1,
        EcCurve.BRAINPOOLP512R1 -> {
            val pub = publicKey.toEcPublicKey(curve) as EcPublicKeyDoubleCoordinate
            val priv = this as ECPrivateKey
            val rawD = priv.s.toByteArray()
            val fixedUpD = fixupEcDsaPrivateKeyMaterial(curve, rawD)
            try {
                EcPrivateKeyDoubleCoordinate(curve, fixedUpD, pub.x, pub.y)
            } finally {
                rawD.secureZero()
                fixedUpD.secureZero()
            }
        }

        EcCurve.ED25519,
        EcCurve.ED448,
        EcCurve.X25519,
        EcCurve.X448 -> {
            val pub = publicKey.toEcPublicKey(curve) as EcPublicKeyOkp
            val pkcs8 = encoded
            val d = try {
                getDerEncodedPrivateKeyFromPrivateKeyInfo(pkcs8)
            } finally {
                pkcs8.secureZero()
            }
            try {
                EcPrivateKeyOkp(curve, d, pub.x)
            } finally {
                d.secureZero()
            }
        }
    }

/**
 * Converts this [EcPrivateKey] to a JCA [PrivateKey].
 *
 * @throws IllegalStateException if this key has already been destroyed.
 */
val EcPrivateKey.javaPrivateKey: PrivateKey
    get() {
        check(!isDestroyed) { "PrivateKey has already been destroyed" }
        return when (this.curve) {
        EcCurve.P256,
        EcCurve.P384,
        EcCurve.P521,
        EcCurve.BRAINPOOLP256R1,
        EcCurve.BRAINPOOLP320R1,
        EcCurve.BRAINPOOLP384R1,
        EcCurve.BRAINPOOLP512R1 -> {
            val keyFactory = KeyFactory.getInstance("EC")
            val paramSpec = AlgorithmParameters.getInstance("EC").apply {
                init(ECGenParameterSpec(this@javaPrivateKey.curve.SECGName))
            }.getParameterSpec(ECParameterSpec::class.java)
            val spec = ECPrivateKeySpec(BigInteger(1, this.d), paramSpec)
            keyFactory.generatePrivate(spec)
        }
        EcCurve.ED25519 -> generateJavaOkpPrivateKey("Ed25519", OID.ED25519.oid, this.d)
        EcCurve.X25519 -> generateJavaOkpPrivateKey("X25519", OID.X25519.oid, this.d)
        EcCurve.ED448 -> generateJavaOkpPrivateKey("Ed448", OID.ED448.oid, this.d)
        EcCurve.X448 -> generateJavaOkpPrivateKey("X448", OID.X448.oid, this.d)
    }
}

private fun generateJavaOkpPrivateKey(
    algorithmName: String,
    oid: String,
    d: ByteArray
): PrivateKey {
    val pkcs8 = generatePrivateKeyInfo(oid, d)
    return try {
        KeyFactory.getInstance(algorithmName).generatePrivate(PKCS8EncodedKeySpec(pkcs8))
    } finally {
        pkcs8.secureZero()
    }
}