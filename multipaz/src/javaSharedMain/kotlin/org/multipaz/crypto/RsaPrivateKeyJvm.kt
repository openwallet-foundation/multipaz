package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import org.multipaz.util.withUnsafeByteArray
import java.math.BigInteger
import java.security.KeyFactory
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPrivateKey
import java.security.spec.RSAPrivateCrtKeySpec
import java.security.spec.RSAPrivateKeySpec
import java.security.PrivateKey as JavaPrivateKey

val RsaPrivateKey.javaPrivateKey: RSAPrivateKey
    get() {
        check(!isDestroyed) { "PrivateKey has already been destroyed" }
        val kf = KeyFactory.getInstance("RSA")
        return if (p != null && q != null && dp != null && dq != null && qInv != null) {
            val spec = modulus.withUnsafeByteArray { modArr ->
                publicExponent.withUnsafeByteArray { expArr ->
                    RSAPrivateCrtKeySpec(
                        BigInteger(1, modArr),
                        BigInteger(1, expArr),
                        BigInteger(1, privateExponent),
                        BigInteger(1, p),
                        BigInteger(1, q),
                        BigInteger(1, dp),
                        BigInteger(1, dq),
                        BigInteger(1, qInv)
                    )
                }
            }
            kf.generatePrivate(spec) as RSAPrivateKey
        } else {
            val spec = modulus.withUnsafeByteArray { modArr ->
                RSAPrivateKeySpec(
                    BigInteger(1, modArr),
                    BigInteger(1, privateExponent)
                )
            }
            kf.generatePrivate(spec) as RSAPrivateKey
        }
    }

fun JavaPrivateKey.toRsaPrivateKey(publicKey: RsaPublicKey? = null): RsaPrivateKey {
    return if (this is RSAPrivateCrtKey) {
        val pub = publicKey ?: RsaPublicKey(
            modulus = ByteString(stripLeadingZero(this.modulus.toByteArray())),
            publicExponent = ByteString(stripLeadingZero(this.publicExponent.toByteArray()))
        )
        RsaPrivateKey(
            publicKey = pub,
            privateExponent = stripLeadingZero(this.privateExponent.toByteArray()),
            p = stripLeadingZero(this.primeP.toByteArray()),
            q = stripLeadingZero(this.primeQ.toByteArray()),
            dp = stripLeadingZero(this.primeExponentP.toByteArray()),
            dq = stripLeadingZero(this.primeExponentQ.toByteArray()),
            qInv = stripLeadingZero(this.crtCoefficient.toByteArray())
        )
    } else if (this is RSAPrivateKey) {
        requireNotNull(publicKey) { "publicKey must be provided when converting non-CRT RSAPrivateKey" }
        RsaPrivateKey(
            publicKey = publicKey,
            privateExponent = stripLeadingZero(this.privateExponent.toByteArray())
        )
    } else {
        throw IllegalArgumentException("Expected RSAPrivateKey")
    }
}
