@file:Suppress("EXPECT_ACTUAL_CLASSIFIERS_ARE_IN_BETA_WARNING")

package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random

/**
 * Cryptographic support routines.
 *
 * This object contains various cryptographic primitives and is a wrapper to a platform-specific crypto library.
 *
 * For post-quantum cryptography algorithms (ML-DSA and ML-KEM) to work on the JVM or
 * Android, the `bcprov` package (`org.bouncycastle:bcprov-jdk18on`) must be present on the
 * classpath. It is consumed via reflection to avoid pulling in a large dependency into the
 * core SDK.
 */
expect object Crypto {

    /**
     * The Elliptic Curve Cryptography curves supported by the platform.
     */
    val supportedCurves: Set<EcCurve>

    /**
     * The encryption algorithms supported by the platform.
     *
     * This is a subset of [Algorithm.A128GCM], [Algorithm.A192GCM], [Algorithm.A256GCM],
     * [Algorithm.A128CBC], [Algorithm.A192CBC], [Algorithm.A256CBC], and
     * [Algorithm.CHACHA20_POLY1305].
     */
    val supportedEncryptionAlgorithms: Set<Algorithm>

    /**
     * The ML-DSA algorithms supported by the platform.
     *
     * On JVM and Android, this requires the `bcprov` package (`org.bouncycastle:bcprov-jdk18on`)
     * on the classpath, which is consumed via reflection. If not present, this set is empty.
     */
    val supportedMlDsaAlgorithms: Set<Algorithm>

    /**
     * The ML-KEM algorithms supported by the platform.
     *
     * On JVM and Android, this requires the `bcprov` package (`org.bouncycastle:bcprov-jdk18on`)
     * on the classpath, which is consumed via reflection. If not present, this set is empty.
     */
    val supportedMlKemAlgorithms: Set<Algorithm>

    /**
     * The PQ/T hybrid composite signature algorithms supported by the platform.
     *
     * On JVM and Android, this requires the `bcprov` package (`org.bouncycastle:bcprov-jdk18on`)
     * on the classpath in addition to platform support for the traditional curve component.
     */
    val supportedHybridSigningAlgorithms: Set<Algorithm>

    /**
     * The PQ/T hybrid KEM algorithms supported by the platform.
     *
     * On JVM and Android, this requires the `bcprov` package (`org.bouncycastle:bcprov-jdk18on`)
     * on the classpath in addition to platform support for the traditional curve component.
     */
    val supportedHybridKemAlgorithms: Set<Algorithm>

    internal val supportsSeedBackedHybridKem: Boolean

    /**
     * A human-readable description of the underlying library used.
     */
    val provider: String

    /**
     * A cryptographically secure pseudo-random number generator (CSPRNG).
     *
     * This implements [Random] using a platform-dependent secure random source:
     * - JVM / Android: `java.security.SecureRandom`
     * - iOS: `SecRandomCopyBytes`
     * - Web (JS / WasmJS): `crypto.getRandomValues`
     */
    val secureRandom: Random

    internal suspend fun digestBytes(
        algorithm: Algorithm,
        message: ByteArray
    ): ByteArray

    internal suspend fun macBytes(
        algorithm: Algorithm,
        key: SecretKey,
        message: ByteArray
    ): ByteArray

    internal suspend fun encryptBytes(
        algorithm: Algorithm,
        key: SecretKey,
        nonce: ByteArray,
        messagePlaintext: ByteArray,
        aad: ByteArray? = null
    ): ByteArray

    internal suspend fun decryptBytes(
        algorithm: Algorithm,
        key: SecretKey,
        nonce: ByteArray,
        messageCiphertext: ByteArray,
        aad: ByteArray? = null
    ): ByteArray

    /**
     * Message digest function.
     *
     * @param algorithm must be one of [Algorithm.SHA256], [Algorithm.SHA384], [Algorithm.SHA512],
     *   [Algorithm.SHA3_256], [Algorithm.SHA3_384], or [Algorithm.SHA3_512].
     * @param message the message to get a digest of.
     * @return the digest.
     * @throws IllegalArgumentException if the given algorithm is not supported.
     */
    suspend fun digest(
        algorithm: Algorithm,
        message: ByteString
    ): ByteString

    /**
     * Message authentication code function.
     *
     * @param algorithm must be one of [Algorithm.HMAC_SHA256], [Algorithm.HMAC_SHA384],
     * [Algorithm.HMAC_SHA512].
     * @param key the secret key.
     * @param message the message to authenticate.
     * @return the message authentication code.
     * @throws IllegalArgumentException if the given algorithm is not supported.
     */
    suspend fun mac(
        algorithm: Algorithm,
        key: SecretKey,
        message: ByteString
    ): ByteString

    /**
     * Message encryption.
     *
     * Do not pass raw cryptographic keys or secret material in [ByteString] since it cannot be
     * wiped from memory.
     *
     * @param algorithm must be one of [Algorithm.A128GCM], [Algorithm.A192GCM], [Algorithm.A256GCM],
     *   [Algorithm.A128CBC], [Algorithm.A192CBC], [Algorithm.A256CBC], or
     *   [Algorithm.CHACHA20_POLY1305].
     * @param key the encryption key.
     * @param nonce the nonce/IV (must be 12 bytes for AES-GCM and ChaCha20-Poly1305, or 16 bytes for AES-CBC).
     * @param messagePlaintext the message to encrypt.
     * @param aad additional authenticated data or `null` (not used for CBC mode).
     * @return the cipher text with the tag appended for AEAD modes, or padded for CBC.
     * @throws IllegalArgumentException if the given algorithm is not supported or key/nonce sizes are invalid.
     */
    suspend fun encrypt(
        algorithm: Algorithm,
        key: SecretKey,
        nonce: ByteString,
        messagePlaintext: ByteString,
        aad: ByteString? = null
    ): ByteString

    /**
     * Message decryption.
     *
     * Do not pass decrypted cryptographic keys or secrets out as [ByteString] when they need to
     * be wiped from memory.
     *
     * @param algorithm must be one of [Algorithm.A128GCM], [Algorithm.A192GCM], [Algorithm.A256GCM],
     *   [Algorithm.A128CBC], [Algorithm.A192CBC], [Algorithm.A256CBC], or
     *   [Algorithm.CHACHA20_POLY1305].
     * @param key the encryption key.
     * @param nonce the nonce/IV (must be 12 bytes for AES-GCM and ChaCha20-Poly1305, or 16 bytes for AES-CBC).
     * @param messageCiphertext the message to decrypt with the tag at the end (for AEAD modes) or padded (for CBC).
     * @param aad additional authenticated data or `null` (not used for CBC mode).
     * @return the plaintext.
     * @throws IllegalArgumentException if the given algorithm is not supported or key/nonce sizes are invalid.
     * @throws IllegalStateException if decryption fails
     */
    suspend fun decrypt(
        algorithm: Algorithm,
        key: SecretKey,
        nonce: ByteString,
        messageCiphertext: ByteString,
        aad: ByteString? = null
    ): ByteString

    /**
     * Checks signature validity.
     *
     * @param publicKey the public key the signature was made with.
     * @param message the data that was signed.
     * @param algorithm the signature algorithm to use.
     * @param signature the signature.
     * @throws SignatureVerificationException if the signature check fails.
     * @throws IllegalArgumentException if [publicKey] is invalid/off-curve, [algorithm] is incompatible
     *   with the key's curve, or [signature] component sizes do not match the curve.
     */
    suspend fun checkSignature(
        publicKey: EcPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: EcSignature
    )

    /**
     * Checks signature validity for an RSA key.
     *
     * @param publicKey the public key the signature was made with.
     * @param message the data that was signed.
     * @param algorithm the signature algorithm to use.
     * @param signature the signature.
     * @throws SignatureVerificationException if the signature check fails.
     * @throws IllegalArgumentException if an error occurred during the check, for example if data is malformed.
     */
    suspend fun checkSignature(
        publicKey: RsaPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: RsaSignature
    )

    /**
     * Checks signature validity for an ML-DSA key.
     *
     * @param publicKey the public key the signature was made with.
     * @param message the data that was signed.
     * @param algorithm the signature algorithm to use.
     * @param signature the signature.
     * @throws SignatureVerificationException if the signature check fails.
     * @throws IllegalArgumentException if an error occurred during the check, for example if data is malformed.
     */
    suspend fun checkSignature(
        publicKey: MlDsaPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: MlDsaSignature
    )

    /**
     * Checks signature validity for an ML-DSA key with an explicit FIPS 204 context string.
     *
     * @param publicKey the public key the signature was made with.
     * @param message the data that was signed.
     * @param algorithm the signature algorithm to use.
     * @param signature the signature.
     * @param context the FIPS 204 domain separation context string (at most 255 bytes).
     * @throws SignatureVerificationException if the signature check fails.
     * @throws IllegalArgumentException if an error occurred during the check, for example if data is malformed.
     */
    suspend fun checkSignature(
        publicKey: MlDsaPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: MlDsaSignature,
        context: ByteString
    )

    /**
     * Checks signature validity for a PQ/T hybrid composite key.
     *
     * @param publicKey the composite public key the signature was made with.
     * @param message the data that was signed.
     * @param algorithm the composite signature algorithm to use.
     * @param signature the composite signature.
     * @throws SignatureVerificationException if the signature check fails.
     * @throws IllegalArgumentException if an error occurred during the check, for example if data is malformed.
     */
    suspend fun checkSignature(
        publicKey: HybridPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: HybridSignature
    )

    /**
     * Creates an EC private key.
     *
     * @param curve the curve to use.
     * @return the newly created private key.
     */
    suspend fun createEcPrivateKey(curve: EcCurve): EcPrivateKey

    /**
     * Creates an RSA private key.
     *
     * @param keySizeBits the key size in bits (typically 2048, 3072, or 4096).
     * @return the newly created private key.
     */
    suspend fun createRsaPrivateKey(
        keySizeBits: Int = 2048
    ): RsaPrivateKey

    /**
     * Creates an ML-DSA private key.
     *
     * @param algorithm the ML-DSA algorithm to use ([Algorithm.ML_DSA_44], [Algorithm.ML_DSA_65], or [Algorithm.ML_DSA_87]).
     * @return the newly created private key.
     */
    suspend fun createMlDsaPrivateKey(
        algorithm: Algorithm = Algorithm.ML_DSA_65
    ): MlDsaPrivateKey

    /**
     * Creates an ML-KEM private key.
     *
     * @param algorithm the ML-KEM algorithm to use ([Algorithm.ML_KEM_512], [Algorithm.ML_KEM_768], or [Algorithm.ML_KEM_1024]).
     * @return the newly created private key.
     */
    suspend fun createMlKemPrivateKey(
        algorithm: Algorithm = Algorithm.ML_KEM_768
    ): MlKemPrivateKey

    /**
     * Creates a PQ/T hybrid composite private key.
     *
     * @param algorithm the composite signature algorithm to use.
     * @return the newly created private key.
     */
    suspend fun createHybridPrivateKey(
        algorithm: Algorithm = Algorithm.ML_DSA_65_ES256
    ): HybridPrivateKey

    /**
     * Creates a PQ/T hybrid KEM private key.
     *
     * @param algorithm the hybrid KEM algorithm to use ([Algorithm.MLKEM768_P256],
     *   [Algorithm.MLKEM1024_P384], or [Algorithm.MLKEM768_X25519]).
     * @return the newly created private key.
     */
    suspend fun createHybridKemPrivateKey(
        algorithm: Algorithm = Algorithm.MLKEM768_P256
    ): HybridKemPrivateKey

    /**
     * Signs data with a key.
     *
     * The signature is DER encoded except for curve Ed25519 and Ed448 where it's just
     * the raw R and S values.
     *
     * @param key the key to sign with.
     * @param signatureAlgorithm the signature algorithm to use.
     * @param message the data to sign.
     * @return the signature.
     */
    suspend fun sign(
        key: EcPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): EcSignature

    /**
     * Signs data with an RSA key.
     *
     * @param key the key to sign with.
     * @param signatureAlgorithm the signature algorithm to use.
     * @param message the data to sign.
     * @return the signature.
     */
    suspend fun sign(
        key: RsaPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): RsaSignature

    /**
     * Signs data with an ML-DSA key.
     *
     * @param key the key to sign with.
     * @param signatureAlgorithm the signature algorithm to use.
     * @param message the data to sign.
     * @return the signature.
     */
    suspend fun sign(
        key: MlDsaPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): MlDsaSignature

    /**
     * Signs data with an ML-DSA key using an explicit FIPS 204 context string.
     *
     * @param key the key to sign with.
     * @param signatureAlgorithm the signature algorithm to use.
     * @param message the data to sign.
     * @param context the FIPS 204 domain separation context string (at most 255 bytes).
     * @return the signature.
     */
    suspend fun sign(
        key: MlDsaPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString,
        context: ByteString
    ): MlDsaSignature

    /**
     * Signs data with a PQ/T hybrid composite private key.
     *
     * @param key the composite private key to sign with.
     * @param signatureAlgorithm the composite signature algorithm to use.
     * @param message the data to sign.
     * @return the composite signature.
     */
    suspend fun sign(
        key: HybridPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): HybridSignature

    /**
     * Encapsulates a shared secret using an ML-KEM recipient public key.
     *
     * @param recipientPublicKey the public key of the recipient.
     * @return the [KemResult] containing the generated shared secret and ciphertext.
     */
    suspend fun kemEncapsulate(
        recipientPublicKey: MlKemPublicKey
    ): KemResult

    /**
     * Decapsulates a shared secret using an ML-KEM private key and ciphertext.
     *
     * @param key the recipient private key.
     * @param ciphertext the ciphertext produced by encapsulation.
     * @return the decapsulated shared secret as a [SecureByteString].
     */
    suspend fun kemDecapsulate(
        key: MlKemPrivateKey,
        ciphertext: ByteString
    ): SecureByteString

    /**
     * Encapsulates a shared secret using a PQ/T hybrid KEM recipient public key.
     *
     * @param recipientPublicKey the public key of the recipient.
     * @return the [KemResult] containing the generated shared secret and ciphertext.
     * @throws IllegalArgumentException if [recipientPublicKey] is invalid or non-contributory.
     */
    suspend fun kemEncapsulate(
        recipientPublicKey: HybridKemPublicKey
    ): KemResult

    /**
     * Decapsulates a shared secret using a PQ/T hybrid KEM private key and ciphertext.
     *
     * @param key the recipient private key.
     * @param ciphertext the ciphertext produced by encapsulation.
     * @return the decapsulated shared secret as a [SecureByteString].
     * @throws IllegalArgumentException if [ciphertext] is malformed, invalid, or non-contributory.
     */
    suspend fun kemDecapsulate(
        key: HybridKemPrivateKey,
        ciphertext: ByteString
    ): SecureByteString

    internal suspend fun createMlKemPrivateKeyFromSeed(
        algorithm: Algorithm,
        seed: ByteArray
    ): MlKemPrivateKey

    internal suspend fun createEcPrivateKeyFromScalar(
        curve: EcCurve,
        scalar: ByteArray
    ): EcPrivateKey

    internal suspend fun kemEncapsulateDerand(
        recipientPublicKey: MlKemPublicKey,
        randomness: ByteArray
    ): KemResult

    /**
     * Performs Key Agreement.
     *
     * @param key the key to use for key agreement.
     * @param otherKey the key from the other party.
     * @return the shared secret as a [SecureByteString].
     */
    suspend fun keyAgreement(
        key: EcPrivateKey,
        otherKey: EcPublicKey
    ): SecureByteString
}


/**
 * Signs data with a private key.
 *
 * @param key the private key to sign with.
 * @param signatureAlgorithm the signature algorithm to use.
 * @param message the data to sign.
 * @return the signature.
 * @throws IllegalArgumentException if the key cannot sign or algorithm is incompatible.
 */
@Throws(
    IllegalArgumentException::class,
    CancellationException::class
)
suspend fun Crypto.sign(
    key: PrivateKey,
    signatureAlgorithm: Algorithm,
    message: ByteString
): Signature = when (key) {
    is EcPrivateKey -> sign(key, signatureAlgorithm, message)
    is RsaPrivateKey -> sign(key, signatureAlgorithm, message)
    is MlDsaPrivateKey -> sign(key, signatureAlgorithm, message)
    is HybridPrivateKey -> sign(key, signatureAlgorithm, message)
    is MlKemPrivateKey -> throw IllegalArgumentException("Cannot sign with ML-KEM key")
    is HybridKemPrivateKey -> throw IllegalArgumentException("Cannot sign with hybrid KEM key")
}

/**
 * Checks signature validity for a generic [PublicKey] and [Signature].
 *
 * @param publicKey the public key the signature was made with.
 * @param message the data that was signed.
 * @param algorithm the signature algorithm to use.
 * @param signature the signature.
 * @throws SignatureVerificationException if the signature check fails.
 * @throws IllegalArgumentException if an error occurred during the check, for example if data is malformed.
 */
@Throws(
    SignatureVerificationException::class,
    IllegalArgumentException::class,
    CancellationException::class
)
suspend fun Crypto.checkSignature(
    publicKey: PublicKey,
    message: ByteString,
    algorithm: Algorithm,
    signature: Signature
) {
    when (publicKey) {
        is EcPublicKey -> checkSignature(publicKey, message, algorithm, signature as EcSignature)
        is RsaPublicKey -> checkSignature(publicKey, message, algorithm, signature as RsaSignature)
        is MlDsaPublicKey -> checkSignature(publicKey, message, algorithm, signature as MlDsaSignature)
        is HybridPublicKey -> checkSignature(publicKey, message, algorithm, signature as HybridSignature)
        is MlKemPublicKey -> throw IllegalArgumentException("Cannot verify signature with ML-KEM key")
        is HybridKemPublicKey -> throw IllegalArgumentException("Cannot verify signature with hybrid KEM key")
    }
}

internal suspend fun cryptoDigest(
    algorithm: Algorithm,
    message: ByteString
): ByteString = message.withUnsafeByteArray { Crypto.digestBytes(algorithm, it) }.wrapAsByteStringUnsafe()

internal suspend fun cryptoMac(
    algorithm: Algorithm,
    key: SecretKey,
    message: ByteString
): ByteString = message.withUnsafeByteArray { Crypto.macBytes(algorithm, key, it) }.wrapAsByteStringUnsafe()

internal suspend fun cryptoEncrypt(
    algorithm: Algorithm,
    key: SecretKey,
    nonce: ByteString,
    messagePlaintext: ByteString,
    aad: ByteString?
): ByteString = nonce.withUnsafeByteArray { nonceArr ->
    messagePlaintext.withUnsafeByteArray { plaintextArr ->
        if (aad != null) {
            aad.withUnsafeByteArray { aadArr ->
                Crypto.encryptBytes(algorithm, key, nonceArr, plaintextArr, aadArr)
            }
        } else {
            Crypto.encryptBytes(algorithm, key, nonceArr, plaintextArr, null)
        }
    }
}.wrapAsByteStringUnsafe()

internal suspend fun cryptoDecrypt(
    algorithm: Algorithm,
    key: SecretKey,
    nonce: ByteString,
    messageCiphertext: ByteString,
    aad: ByteString?
): ByteString = nonce.withUnsafeByteArray { nonceArr ->
    messageCiphertext.withUnsafeByteArray { ciphertextArr ->
        if (aad != null) {
            aad.withUnsafeByteArray { aadArr ->
                Crypto.decryptBytes(algorithm, key, nonceArr, ciphertextArr, aadArr)
            }
        } else {
            Crypto.decryptBytes(algorithm, key, nonceArr, ciphertextArr, null)
        }
    }
}.wrapAsByteStringUnsafe()

internal fun ecSignatureComponentSize(curve: EcCurve): Int = when (curve) {
    EcCurve.ED448 -> 57
    else -> (curve.bitSize + 7) / 8
}

internal fun ecOkpPublicKeySize(curve: EcCurve): Int = when (curve) {
    EcCurve.ED25519, EcCurve.X25519 -> 32
    EcCurve.ED448 -> 57
    EcCurve.X448 -> 56
    else -> throw IllegalArgumentException("Unsupported curve $curve")
}

internal fun requireDoubleCoordinateCurve(curve: EcCurve) {
    when (curve) {
        EcCurve.ED25519,
        EcCurve.X25519,
        EcCurve.X448,
        EcCurve.ED448 -> throw IllegalArgumentException("Unsupported curve $curve")
        else -> {}
    }
}

internal fun validateEcPublicKey(publicKey: EcPublicKey) {
    when (publicKey) {
        is EcPublicKeyDoubleCoordinate ->
            EcPointDecompression.checkPointOnCurve(publicKey.curve, publicKey.x, publicKey.y)
        is EcPublicKeyOkp -> {
            val expectedSize = ecOkpPublicKeySize(publicKey.curve)
            require(publicKey.x.size == expectedSize) {
                "Expected $expectedSize-byte public key for ${publicKey.curve}, got ${publicKey.x.size}"
            }
        }
    }
}

internal fun resolveEcSigningDigest(curve: EcCurve, algorithm: Algorithm): Algorithm? = when (curve) {
    EcCurve.P256,
    EcCurve.P384,
    EcCurve.P521,
    EcCurve.BRAINPOOLP256R1,
    EcCurve.BRAINPOOLP320R1,
    EcCurve.BRAINPOOLP384R1,
    EcCurve.BRAINPOOLP512R1 -> when (algorithm) {
        Algorithm.ES256 -> Algorithm.SHA256
        Algorithm.ES384 -> Algorithm.SHA384
        Algorithm.ES512 -> Algorithm.SHA512
        Algorithm.ESP256,
        Algorithm.ESP384,
        Algorithm.ESP512,
        Algorithm.ESB256,
        Algorithm.ESB320,
        Algorithm.ESB384,
        Algorithm.ESB512 -> {
            require(algorithm.curve == curve) {
                "Algorithm $algorithm is incompatible with curve $curve"
            }
            algorithm.hashAlgorithm!!
        }
        else -> throw IllegalArgumentException("Algorithm $algorithm is incompatible with curve $curve")
    }
    EcCurve.ED25519 -> {
        require(algorithm == Algorithm.EDDSA || algorithm == Algorithm.ED25519) {
            "Algorithm $algorithm is incompatible with curve $curve"
        }
        null
    }
    EcCurve.ED448 -> {
        require(algorithm == Algorithm.EDDSA || algorithm == Algorithm.ED448) {
            "Algorithm $algorithm is incompatible with curve $curve"
        }
        null
    }
    EcCurve.X25519, EcCurve.X448 ->
        throw IllegalArgumentException("Curve $curve does not support signing or verification")
}

internal fun validateEcSignatureCheck(
    publicKey: EcPublicKey,
    algorithm: Algorithm,
    signature: EcSignature
): Algorithm? {
    val digestAlgorithm = resolveEcSigningDigest(publicKey.curve, algorithm)
    validateEcPublicKey(publicKey)
    val expectedSize = ecSignatureComponentSize(publicKey.curve)
    require(signature.r.size == expectedSize && signature.s.size == expectedSize) {
        "Expected signature components of $expectedSize bytes each for ${publicKey.curve}, " +
            "got r=${signature.r.size}, s=${signature.s.size}"
    }
    return digestAlgorithm
}

internal fun validateSymmetricParams(algorithm: Algorithm, rawKey: ByteArray, nonce: ByteArray) {
    when (algorithm) {
        Algorithm.A128GCM -> {
            require(rawKey.size == 16) { "Key size must be 16 bytes" }
            require(nonce.size == 12) { "Nonce size must be 12 bytes" }
        }
        Algorithm.A192GCM -> {
            require(rawKey.size == 24) { "Key size must be 24 bytes" }
            require(nonce.size == 12) { "Nonce size must be 12 bytes" }
        }
        Algorithm.A256GCM -> {
            require(rawKey.size == 32) { "Key size must be 32 bytes" }
            require(nonce.size == 12) { "Nonce size must be 12 bytes" }
        }
        Algorithm.A128CBC -> {
            require(rawKey.size == 16) { "Key size must be 16 bytes" }
            require(nonce.size == 16) { "IV size must be 16 bytes" }
        }
        Algorithm.A192CBC -> {
            require(rawKey.size == 24) { "Key size must be 24 bytes" }
            require(nonce.size == 16) { "IV size must be 16 bytes" }
        }
        Algorithm.A256CBC -> {
            require(rawKey.size == 32) { "Key size must be 32 bytes" }
            require(nonce.size == 16) { "IV size must be 16 bytes" }
        }
        Algorithm.CHACHA20_POLY1305 -> {
            require(rawKey.size == 32) { "Key size must be 32 bytes" }
            require(nonce.size == 12) { "Nonce size must be 12 bytes" }
        }
        else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
    }
}