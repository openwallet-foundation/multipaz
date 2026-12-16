package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import org.multipaz.util.withUnsafeByteArray
import kotlin.coroutines.cancellation.CancellationException

/**
 * HMAC-based Extract-and-Expand Key Derivation Function (HKDF) according
 * to [RFC 5869](https://datatracker.ietf.org/doc/html/rfc5869).
 */
object Hkdf {

    private fun getHashLen(kdfAlgorithm: Algorithm): Int {
        return when (kdfAlgorithm) {
            Algorithm.HMAC_INSECURE_SHA1 -> 20
            Algorithm.HMAC_SHA256 -> 32
            Algorithm.HMAC_SHA384 -> 48
            Algorithm.HMAC_SHA512 -> 64
            else -> throw IllegalArgumentException("$kdfAlgorithm is not a KDF algorithm")
        }
    }


    /**
     * The "extract" part of HKDF with [SecureByteString] input key material.
     *
     * @param algorithm the KDF algorithm to use e.g. [Algorithm.HMAC_SHA256].
     * @param ikm input key material as a [SecureByteString].
     * @param salt optional salt value (a non-secret random value).
     * @return a pseudorandom key as a [SecretKey].
     * @throws IllegalArgumentException if the algorithm is not supported.
     * @throws IllegalStateException if [ikm] has been destroyed.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class
    )
    suspend fun extract(
        algorithm: Algorithm,
        ikm: SecureByteString,
        salt: ByteString?
    ): SecretKey = salt?.withUnsafeByteArray { extractBytes(algorithm, ikm, it) }
        ?: extractBytes(algorithm, ikm, null)

    internal suspend fun extractBytes(
        algorithm: Algorithm,
        ikm: SecureByteString,
        salt: ByteArray?
    ): SecretKey {
        ikm.checkNotDestroyed()
        val saltBytes = salt ?: ByteArray(getHashLen(algorithm))
        val prkBytes = SecretKey(saltBytes).use { saltKey ->
            Crypto.macBytes(
                algorithm = algorithm,
                key = saltKey,
                message = ikm.data
            )
        }
        return try {
            SecretKey(prkBytes)
        } finally {
            prkBytes.secureZero()
        }
    }

    /**
     * The "expand" part of HKDF with [SecretKey] pseudorandom key.
     *
     * @param algorithm the KDF algorithm to use e.g. [Algorithm.HMAC_SHA256].
     * @param prk a pseudorandom key as a [SecretKey].
     * @param info context and application specific information (can be zero-length).
     * @param length length of output keying material in octets.
     * @return output keying material as a [SecretKey].
     * @throws IllegalArgumentException if the algorithm is not supported or [length] is invalid.
     * @throws IllegalStateException if [prk] has been destroyed.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class
    )
    suspend fun expand(
        algorithm: Algorithm,
        prk: SecretKey,
        info: ByteString,
        length: Int
    ): SecretKey = info.withUnsafeByteArray { expandBytes(algorithm, prk, it, length) }

    internal suspend fun expandBytes(
        algorithm: Algorithm,
        prk: SecretKey,
        info: ByteArray,
        length: Int
    ): SecretKey {
        prk.checkNotDestroyed()
        val hashLen = getHashLen(algorithm)
        if (length > 255 * hashLen) {
            throw IllegalArgumentException("HKDF length $length is too large")
        }
        val n = (length + hashLen - 1) / hashLen
        val okmBytes = ByteArray(length)
        var prevT = ByteArray(0)
        try {
            var outOffset = 0
            for (i in 1..n) {
                val message = ByteArray(prevT.size + info.size + 1)
                prevT.copyInto(message, 0)
                info.copyInto(message, prevT.size)
                message[prevT.size + info.size] = i.toByte()
                val newT = try {
                    Crypto.macBytes(algorithm, prk, message)
                } finally {
                    message.secureZero()
                }
                val toCopy = minOf(newT.size, length - outOffset)
                newT.copyInto(okmBytes, outOffset, 0, toCopy)
                outOffset += toCopy
                prevT.secureZero()
                prevT = newT
            }
            return SecretKey(okmBytes)
        } finally {
            prevT.secureZero()
            okmBytes.secureZero()
        }
    }


    /**
     * Derives a symmetric encryption key according to HKDF as defined by
     * [RFC 5869](https://datatracker.ietf.org/doc/html/rfc5869), taking a
     * [SecureByteString] and returning a [SecretKey].
     *
     * @param algorithm the KDF algorithm to use e.g. [Algorithm.HMAC_SHA256].
     * @param ikm input key material as a [SecureByteString].
     * @param salt optional salt value (a non-secret random value).
     * @param info context and application specific information (can be zero-length).
     * @param length length of output keying material in octets.
     * @return output keying material of [length] octets as a [SecretKey].
     * @throws IllegalArgumentException if the algorithm is not supported or [length] is invalid.
     * @throws IllegalStateException if [ikm] has been destroyed.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class
    )
    suspend fun deriveKey(
        algorithm: Algorithm,
        ikm: SecureByteString,
        salt: ByteString?,
        info: ByteString,
        length: Int
    ): SecretKey {
        ikm.checkNotDestroyed()
        val prk = extract(algorithm, ikm, salt)
        return prk.use { expand(algorithm, it, info, length) }
    }
}