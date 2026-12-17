package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import org.multipaz.util.withUnsafeByteArray
import java.math.BigInteger
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.RSAPublicKeySpec
import java.security.PublicKey as JavaPublicKey

/**
 * Converts this [RsaPublicKey] to a JCA [RSAPublicKey].
 */
val RsaPublicKey.javaPublicKey: RSAPublicKey
    get() {
        val spec = modulus.withUnsafeByteArray { modArr ->
            publicExponent.withUnsafeByteArray { expArr ->
                RSAPublicKeySpec(BigInteger(1, modArr), BigInteger(1, expArr))
            }
        }
        val kf = KeyFactory.getInstance("RSA")
        return kf.generatePublic(spec) as RSAPublicKey
    }

/**
 * Converts this JCA [RSAPublicKey] to a Multipaz [RsaPublicKey].
 *
 * @return the corresponding [RsaPublicKey].
 * @throws IllegalStateException if this key is not an [RSAPublicKey].
 */
fun JavaPublicKey.toRsaPublicKey(): RsaPublicKey {
    check(this is RSAPublicKey) { "Expected RSAPublicKey" }
    return RsaPublicKey(
        modulus = ByteString(stripLeadingZero(this.modulus.toByteArray())),
        publicExponent = ByteString(stripLeadingZero(this.publicExponent.toByteArray()))
    )
}
