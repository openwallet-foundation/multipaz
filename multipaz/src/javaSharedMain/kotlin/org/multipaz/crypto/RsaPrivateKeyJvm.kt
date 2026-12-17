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

/**
 * Converts this [RsaPrivateKey] to a JCA [RSAPrivateKey].
 *
 * @throws IllegalStateException if this key has already been destroyed.
 */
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

/**
 * Converts this JCA [JavaPrivateKey] to a Multipaz [RsaPrivateKey].
 *
 * @param publicKey optional corresponding [RsaPublicKey]; derived from CRT parameters when omitted
 *   if available.
 * @return the corresponding [RsaPrivateKey].
 * @throws IllegalArgumentException if this key is not an [RSAPrivateKey], or is non-CRT and
 *   [publicKey] is `null`.
 */
fun JavaPrivateKey.toRsaPrivateKey(publicKey: RsaPublicKey? = null): RsaPrivateKey {
    return if (this is RSAPrivateCrtKey) {
        val pub = publicKey ?: RsaPublicKey(
            modulus = ByteString(stripLeadingZero(this.modulus.toByteArray())),
            publicExponent = ByteString(stripLeadingZero(this.publicExponent.toByteArray()))
        )
        val dRaw = this.privateExponent.toByteArray()
        val pRaw = this.primeP.toByteArray()
        val qRaw = this.primeQ.toByteArray()
        val dpRaw = this.primeExponentP.toByteArray()
        val dqRaw = this.primeExponentQ.toByteArray()
        val qInvRaw = this.crtCoefficient.toByteArray()
        val d = stripLeadingZero(dRaw)
        val p = stripLeadingZero(pRaw)
        val q = stripLeadingZero(qRaw)
        val dp = stripLeadingZero(dpRaw)
        val dq = stripLeadingZero(dqRaw)
        val qInv = stripLeadingZero(qInvRaw)
        try {
            RsaPrivateKey(
                publicKey = pub,
                privateExponent = d,
                p = p,
                q = q,
                dp = dp,
                dq = dq,
                qInv = qInv
            )
        } finally {
            dRaw.secureZero()
            pRaw.secureZero()
            qRaw.secureZero()
            dpRaw.secureZero()
            dqRaw.secureZero()
            qInvRaw.secureZero()
            d.secureZero()
            p.secureZero()
            q.secureZero()
            dp.secureZero()
            dq.secureZero()
            qInv.secureZero()
        }
    } else if (this is RSAPrivateKey) {
        requireNotNull(publicKey) { "publicKey must be provided when converting non-CRT RSAPrivateKey" }
        val dRaw = this.privateExponent.toByteArray()
        val d = stripLeadingZero(dRaw)
        try {
            RsaPrivateKey(
                publicKey = publicKey,
                privateExponent = d
            )
        } finally {
            dRaw.secureZero()
            d.secureZero()
        }
    } else {
        throw IllegalArgumentException("Expected RSAPrivateKey")
    }
}
