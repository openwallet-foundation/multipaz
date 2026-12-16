package org.multipaz.crypto

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import org.multipaz.asn1.SensitiveDer
import kotlin.math.min
import kotlin.random.Random
import java.security.GeneralSecurityException
import java.security.InvalidKeyException
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.NoSuchPaddingException
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cryptographic support routines.
 *
 * This object contains various cryptographic primitives and is a wrapper to a platform-
 * specific crypto library.
 *
 * For post-quantum cryptography algorithms (ML-DSA and ML-KEM) to work on the JVM or
 * Android, the `bcprov` package (`org.bouncycastle:bcprov-jdk18on`) must be present on the
 * classpath. It is consumed via reflection to avoid pulling in a large dependency into the
 * core SDK.
 */
@Suppress("EXPECT_ACTUAL_CLASSIFIERS_ARE_IN_BETA_WARNING")
actual object Crypto {

    actual val supportedCurves: Set<EcCurve>
        get() {
            // TODO: we could probably come up with a better heuristic for which curves are supported
            //   but this works fine for now.
            val jcaProviders = Security.getProviders()
            return if (jcaProviders.size > 1 && jcaProviders.first().name == "BC") {
                setOf(
                    EcCurve.P256,
                    EcCurve.P384,
                    EcCurve.P521,
                    EcCurve.BRAINPOOLP256R1,
                    EcCurve.BRAINPOOLP320R1,
                    EcCurve.BRAINPOOLP384R1,
                    EcCurve.BRAINPOOLP512R1,
                    EcCurve.ED25519,
                    EcCurve.X25519,
                    EcCurve.ED448,
                    EcCurve.X448,
                )
            } else {
                setOf(
                    EcCurve.P256,
                    EcCurve.P384,
                    EcCurve.P521,
                    EcCurve.ED25519,
                    EcCurve.X25519,
                    EcCurve.ED448,
                    EcCurve.X448,
                )
            }
        }

    private fun resolveChaCha20Poly1305Transformation(): String? {
        for (transformation in listOf("ChaCha20-Poly1305", "ChaCha20/Poly1305/NoPadding")) {
            try {
                Cipher.getInstance(transformation)
                return transformation
            } catch (_: NoSuchAlgorithmException) {
            } catch (_: NoSuchPaddingException) {
            }
        }
        return null
    }

    actual val supportedEncryptionAlgorithms: Set<Algorithm>
        get() = buildSet {
            add(Algorithm.A128GCM)
            add(Algorithm.A192GCM)
            add(Algorithm.A256GCM)
            add(Algorithm.A128CBC)
            add(Algorithm.A192CBC)
            add(Algorithm.A256CBC)
            if (resolveChaCha20Poly1305Transformation() != null) {
                add(Algorithm.CHACHA20_POLY1305)
            }
        }

    /**
     * The ML-DSA algorithms supported by the platform.
     *
     * Requires the `bcprov` package (`org.bouncycastle:bcprov-jdk18on`) on the classpath,
     * which is consumed via reflection. If not present, this returns an empty set.
     */
    actual val supportedMlDsaAlgorithms: Set<Algorithm>
        get() = if (BouncyCastlePqc.isAvailable) {
            setOf(
                Algorithm.ML_DSA_44,
                Algorithm.ML_DSA_65,
                Algorithm.ML_DSA_87
            )
        } else {
            emptySet()
        }

    /**
     * The ML-KEM algorithms supported by the platform.
     *
     * Requires the `bcprov` package (`org.bouncycastle:bcprov-jdk18on`) on the classpath,
     * which is consumed via reflection. If not present, this returns an empty set.
     */
    actual val supportedMlKemAlgorithms: Set<Algorithm>
        get() = if (BouncyCastlePqc.isAvailable) {
            setOf(
                Algorithm.ML_KEM_512,
                Algorithm.ML_KEM_768,
                Algorithm.ML_KEM_1024
            )
        } else {
            emptySet()
        }

    actual val supportedHybridSigningAlgorithms: Set<Algorithm>
        get() = HybridSigning.supportedAlgorithmsFor(supportedMlDsaAlgorithms, supportedCurves)

    actual val supportedHybridKemAlgorithms: Set<Algorithm>
        get() = HybridKem.supportedAlgorithmsFor(supportedMlKemAlgorithms, supportedCurves)

    internal actual val supportsSeedBackedHybridKem: Boolean
        get() = BouncyCastlePqc.isAvailable

    actual val provider: String
        get() {
            val sb = StringBuilder("JCA: ")
            val providers = Security.getProviders()
            for (n in providers.indices) {
                if (n > 0) {
                    sb.append("; ")
                }
                sb.append(providers[n].name)
            }
            return sb.toString()
        }

    actual val secureRandom: Random = JvmSecureRandom()

    init {
    }

    internal actual suspend fun digestBytes(
        algorithm: Algorithm,
        message: ByteArray
    ): ByteArray {
        val algName = when (algorithm) {
            Algorithm.INSECURE_SHA1 -> "SHA-1"
            Algorithm.SHA256 -> "SHA-256"
            Algorithm.SHA384 -> "SHA-384"
            Algorithm.SHA512 -> "SHA-512"
            Algorithm.SHA3_256 -> "SHA3-256"
            Algorithm.SHA3_384 -> "SHA3-384"
            Algorithm.SHA3_512 -> "SHA3-512"
            else -> {
                throw IllegalArgumentException("Unsupported algorithm $algorithm")
            }
        }
        return try {
            val md = MessageDigest.getInstance(algName)
            md.update(message)
            md.digest()
        } catch (e: NoSuchAlgorithmException) {
            when (algorithm) {
                Algorithm.SHA3_256 -> Sha3.sha3_256(message)
                Algorithm.SHA3_384 -> Sha3.sha3_384(message)
                Algorithm.SHA3_512 -> Sha3.sha3_512(message)
                else -> throw e
            }
        }
    }

    /**
     * Message digest function.
     *
     * @param algorithm must be one of [Algorithm.INSECURE_SHA1], [Algorithm.SHA256],
     *   [Algorithm.SHA384], [Algorithm.SHA512], [Algorithm.SHA3_256], [Algorithm.SHA3_384],
     *   or [Algorithm.SHA3_512].
     * @param message the message to get a digest of.
     * @return the digest.
     * @throws IllegalArgumentException if the given algorithm is not supported.
     */
    actual suspend fun digest(
        algorithm: Algorithm,
        message: ByteString
    ): ByteString = cryptoDigest(algorithm, message)

    internal actual suspend fun macBytes(
        algorithm: Algorithm,
        key: SecretKey,
        message: ByteArray
    ): ByteArray {
        key.checkNotDestroyed()
        val algName = when (algorithm) {
            Algorithm.HMAC_INSECURE_SHA1 -> "HmacSha1"
            Algorithm.HMAC_SHA256 -> "HmacSha256"
            Algorithm.HMAC_SHA384 -> "HmacSha384"
            Algorithm.HMAC_SHA512 -> "HmacSha512"
            else -> {
                throw IllegalArgumentException("Unsupported algorithm $algorithm")
            }
        }

        val rawKey = key.data
        val effectiveKey = if (rawKey.isEmpty()) ByteArray(1) else rawKey
        return Mac.getInstance(algName).run {
            init(SecretKeySpec(effectiveKey, ""))
            update(message)
            doFinal()
        }
    }

    /**
     * Message authentication code function.
     *
     * @param algorithm must be one of [Algorithm.HMAC_INSECURE_SHA1], [Algorithm.HMAC_SHA256],
     *   [Algorithm.HMAC_SHA384], [Algorithm.HMAC_SHA512].
     * @param key the secret key.
     * @param message the message to authenticate.
     * @return the message authentication code.
     * @throws IllegalArgumentException if the given algorithm is not supported.
     */
    actual suspend fun mac(
        algorithm: Algorithm,
        key: SecretKey,
        message: ByteString
    ): ByteString = cryptoMac(algorithm, key, message)

    internal actual suspend fun encryptBytes(
        algorithm: Algorithm,
        key: SecretKey,
        nonce: ByteArray,
        messagePlaintext: ByteArray,
        aad: ByteArray?
    ): ByteArray {
        key.checkNotDestroyed()
        val rawKey = key.data
        validateSymmetricParams(algorithm, rawKey, nonce)
        return when (algorithm) {
            Algorithm.A128GCM, Algorithm.A192GCM, Algorithm.A256GCM -> {
                Cipher.getInstance("AES/GCM/NoPadding").run {
                    init(Cipher.ENCRYPT_MODE, SecretKeySpec(rawKey, "AES"), GCMParameterSpec(128, nonce))
                    aad?.let { updateAAD(it) }
                    doFinal(messagePlaintext)
                }
            }
            Algorithm.A128CBC, Algorithm.A192CBC, Algorithm.A256CBC -> {
                Cipher.getInstance("AES/CBC/PKCS5Padding").run {
                    init(Cipher.ENCRYPT_MODE, SecretKeySpec(rawKey, "AES"), IvParameterSpec(nonce))
                    doFinal(messagePlaintext)
                }
            }
            Algorithm.CHACHA20_POLY1305 -> {
                val transformation = resolveChaCha20Poly1305Transformation()
                    ?: throw UnsupportedOperationException("ChaCha20-Poly1305 is not supported in the current environment")
                Cipher.getInstance(transformation).run {
                    init(Cipher.ENCRYPT_MODE, SecretKeySpec(rawKey, "ChaCha20"), IvParameterSpec(nonce))
                    aad?.let { updateAAD(it) }
                    doFinal(messagePlaintext)
                }
            }
            else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
    }

    /**
     * Message encryption.
     *
     * @param algorithm must be one of [Algorithm.A128GCM], [Algorithm.A192GCM], [Algorithm.A256GCM],
     *   [Algorithm.A128CBC], [Algorithm.A192CBC], [Algorithm.A256CBC], or
     *   [Algorithm.CHACHA20_POLY1305].
     * @param key the encryption key.
     * @param nonce the nonce/IV.
     * @param messagePlaintext the message to encrypt.
     * @return the cipher text with the tag appended to it (for AEAD modes) or padded (for CBC).
     * @throws IllegalArgumentException if the given algorithm is not supported or key/nonce sizes are invalid.
     */
    actual suspend fun encrypt(
        algorithm: Algorithm,
        key: SecretKey,
        nonce: ByteString,
        messagePlaintext: ByteString,
        aad: ByteString?
    ): ByteString = cryptoEncrypt(algorithm, key, nonce, messagePlaintext, aad)

    internal actual suspend fun decryptBytes(
        algorithm: Algorithm,
        key: SecretKey,
        nonce: ByteArray,
        messageCiphertext: ByteArray,
        aad: ByteArray?
    ): ByteArray {
        key.checkNotDestroyed()
        val rawKey = key.data
        validateSymmetricParams(algorithm, rawKey, nonce)
        when (algorithm) {
            Algorithm.A128GCM, Algorithm.A192GCM, Algorithm.A256GCM -> {
                return try {
                    Cipher.getInstance("AES/GCM/NoPadding").run {
                        init(
                            Cipher.DECRYPT_MODE,
                            SecretKeySpec(rawKey, "AES"),
                            GCMParameterSpec(128, nonce)
                        )
                        aad?.let { updateAAD(it) }
                        doFinal(messageCiphertext)
                    }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Decryption failed", e)
                }
            }
            Algorithm.A128CBC, Algorithm.A192CBC, Algorithm.A256CBC -> {
                return try {
                    Cipher.getInstance("AES/CBC/PKCS5Padding").run {
                        init(Cipher.DECRYPT_MODE, SecretKeySpec(rawKey, "AES"), IvParameterSpec(nonce))
                        doFinal(messageCiphertext)
                    }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Decryption failed", e)
                }
            }
            Algorithm.CHACHA20_POLY1305 -> {
                val transformation = resolveChaCha20Poly1305Transformation()
                    ?: throw UnsupportedOperationException("ChaCha20-Poly1305 is not supported in the current environment")
                return try {
                    Cipher.getInstance(transformation).run {
                        init(Cipher.DECRYPT_MODE, SecretKeySpec(rawKey, "ChaCha20"), IvParameterSpec(nonce))
                        aad?.let { updateAAD(it) }
                        doFinal(messageCiphertext)
                    }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Decryption failed", e)
                }
            }
            else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
    }

    /**
     * Message decryption.
     *
     * @param algorithm must be one of [Algorithm.A128GCM], [Algorithm.A192GCM], [Algorithm.A256GCM],
     *   [Algorithm.A128CBC], [Algorithm.A192CBC], [Algorithm.A256CBC], or
     *   [Algorithm.CHACHA20_POLY1305].
     * @param key the encryption key.
     * @param nonce the nonce/IV.
     * @param messageCiphertext the message to decrypt with the tag at the end (for AEAD modes) or padded (for CBC).
     * @return the plaintext.
     * @throws IllegalArgumentException if the given algorithm is not supported or key/nonce sizes are invalid.
     * @throws IllegalStateException if decryption fails
     */
    actual suspend fun decrypt(
        algorithm: Algorithm,
        key: SecretKey,
        nonce: ByteString,
        messageCiphertext: ByteString,
        aad: ByteString?
    ): ByteString = cryptoDecrypt(algorithm, key, nonce, messageCiphertext, aad)

    /**
     * Checks signature validity.
     *
     * @param publicKey the public key the signature was made with.
     * @param message the data that was signed.
     * @param algorithm the signature algorithm to use.
     * @param signature the signature.
     */
    actual suspend fun checkSignature(
        publicKey: EcPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: EcSignature
    ) {
        val digestAlgorithm = validateEcSignatureCheck(publicKey, algorithm, signature)
        val signatureAlgorithm = when (digestAlgorithm) {
            Algorithm.SHA256 -> "SHA256withECDSA"
            Algorithm.SHA384 -> "SHA384withECDSA"
            Algorithm.SHA512 -> "SHA512withECDSA"
            null -> when (publicKey.curve) {
                EcCurve.ED25519 -> "Ed25519"
                EcCurve.ED448 -> "Ed448"
                else -> throw IllegalArgumentException(
                    "Algorithm $algorithm incompatible with curve ${publicKey.curve}"
                )
            }
            else -> throw IllegalArgumentException("Unsupported digest algorithm $digestAlgorithm")
        }

        val verified = try {
            val rawSignature = when (publicKey.curve) {
                EcCurve.ED25519, EcCurve.ED448 -> signature.toCoseEncoded()
                else -> signature.toDerEncoded()
            }
            Signature.getInstance(signatureAlgorithm).run {
                initVerify(publicKey.javaPublicKey)
                message.withUnsafeByteArray { update(it) }
                rawSignature.withUnsafeByteArray { verify(it) }
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw IllegalArgumentException("Error occurred verifying signature", e)
        }
        if (!verified) {
            throw SignatureVerificationException("Signature verification failed")
        }
    }

    actual suspend fun checkSignature(
        publicKey: RsaPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: RsaSignature
    ) {
        val (signatureAlgorithm, pssParameterSpec) = when (algorithm.joseAlgorithmIdentifier) {
            "RS256" -> Pair("SHA256withRSA", null)
            "RS384" -> Pair("SHA384withRSA", null)
            "RS512" -> Pair("SHA512withRSA", null)
            "PS256" -> Pair("RSASSA-PSS", PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1))
            "PS384" -> Pair("RSASSA-PSS", PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1))
            "PS512" -> Pair("RSASSA-PSS", PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1))
            else -> throw IllegalArgumentException("Unsupported RSA algorithm $algorithm")
        }

        val verified = try {
            Signature.getInstance(signatureAlgorithm).run {
                initVerify(publicKey.javaPublicKey)
                if (pssParameterSpec != null) {
                    setParameter(pssParameterSpec)
                }
                message.withUnsafeByteArray { update(it) }
                signature.signature.withUnsafeByteArray { verify(it) }
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw IllegalArgumentException("Error occurred verifying signature", e)
        }
        if (!verified) {
            throw SignatureVerificationException("Signature verification failed")
        }
    }

    actual suspend fun checkSignature(
        publicKey: MlDsaPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: MlDsaSignature
    ) {
        checkSignature(publicKey, message, algorithm, signature, ByteString())
    }

    actual suspend fun checkSignature(
        publicKey: MlDsaPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: MlDsaSignature,
        context: ByteString
    ) {
        require(algorithm == publicKey.algorithm) {
            "Signature algorithm $algorithm doesn't match key algorithm ${publicKey.algorithm}"
        }
        if (!BouncyCastlePqc.isAvailable) {
            throw UnsupportedOperationException("ML-DSA is not supported in the current environment")
        }
        BouncyCastlePqc.checkSignature(publicKey, message, algorithm, signature, context)
    }

    actual suspend fun checkSignature(
        publicKey: HybridPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: HybridSignature
    ) {
        HybridSigning.checkSignature(publicKey, message, algorithm, signature)
    }

    internal fun fixupEcDsaPrivateKeyMaterial(curve: EcCurve, d: ByteArray): ByteArray {
        // Looks like the generated key material isn't always the right number of bytes
        // which causes problems for unit tests encoding the private key material. Adjust
        // this.
        val expectedLength = (curve.bitSize + 7)/8
        return if (d.size == expectedLength) {
            // The expected number
            d
        } else if (d.size < expectedLength) {
            // Not enough octets, pad with zero bytes
            val numMissing = expectedLength - d.size
            ByteArray(numMissing) + d
        } else {
            // Too many octets, remove leading NUL bytes
            val tooMany = d.size - expectedLength
            for (n in 0..<tooMany) {
                require(d[n] == 0.toByte() ) {
                    "Expected NUL byte at position $n"
                }
            }
            d.copyOfRange(d.size - expectedLength, d.size)
        }
    }

    /**
     * Creates an EC private key.
     *
     * @param curve the curve to use.
     */
    actual suspend fun createEcPrivateKey(curve: EcCurve): EcPrivateKey =
        when (curve) {
            EcCurve.P256,
            EcCurve.P384,
            EcCurve.P521,
            EcCurve.BRAINPOOLP256R1,
            EcCurve.BRAINPOOLP320R1,
            EcCurve.BRAINPOOLP384R1,
            EcCurve.BRAINPOOLP512R1 -> {
                val kpg = KeyPairGenerator.getInstance("EC")
                kpg.initialize(ECGenParameterSpec(curve.SECGName))
                val keyPair = kpg.generateKeyPair()
                val publicKey = keyPair.public.toEcPublicKey(curve)
                check(publicKey is EcPublicKeyDoubleCoordinate)
                val d = (keyPair.private as ECPrivateKey).s.toByteArray()
                val fixedUpD = fixupEcDsaPrivateKeyMaterial(curve, d)
                try {
                    EcPrivateKeyDoubleCoordinate(curve, fixedUpD, publicKey.x, publicKey.y)
                } finally {
                    d.secureZero()
                    fixedUpD.secureZero()
                }
            }

            EcCurve.ED25519 -> {
                val kpg = KeyPairGenerator.getInstance("Ed25519")
                val keyPair = kpg.generateKeyPair()
                val publicKey = keyPair.public.toEcPublicKey(curve)
                check(publicKey is EcPublicKeyOkp)
                val pkcs8 = keyPair.private.encoded
                val d = try {
                    getDerEncodedPrivateKeyFromPrivateKeyInfo(pkcs8)
                } finally {
                    pkcs8.secureZero()
                }
                try {
                    EcPrivateKeyOkp(curve, d, publicKey.x)
                } finally {
                    d.secureZero()
                }
            }

            EcCurve.X25519 -> {
                val kpg = KeyPairGenerator.getInstance("X25519")
                val keyPair = kpg.generateKeyPair()
                val publicKey = keyPair.public.toEcPublicKey(curve)
                check(publicKey is EcPublicKeyOkp)
                val pkcs8 = keyPair.private.encoded
                val d = try {
                    getDerEncodedPrivateKeyFromPrivateKeyInfo(pkcs8)
                } finally {
                    pkcs8.secureZero()
                }
                try {
                    EcPrivateKeyOkp(curve, d, publicKey.x)
                } finally {
                    d.secureZero()
                }
            }

            EcCurve.ED448 -> {
                val kpg = KeyPairGenerator.getInstance("Ed448")
                val keyPair = kpg.generateKeyPair()
                val publicKey = keyPair.public.toEcPublicKey(curve)
                check(publicKey is EcPublicKeyOkp)
                val pkcs8 = keyPair.private.encoded
                val d = try {
                    getDerEncodedPrivateKeyFromPrivateKeyInfo(pkcs8)
                } finally {
                    pkcs8.secureZero()
                }
                try {
                    EcPrivateKeyOkp(curve, d, publicKey.x)
                } finally {
                    d.secureZero()
                }
            }

            EcCurve.X448 -> {
                val kpg = KeyPairGenerator.getInstance("X448")
                val keyPair = kpg.generateKeyPair()
                val publicKey = keyPair.public.toEcPublicKey(curve)
                check(publicKey is EcPublicKeyOkp)
                val pkcs8 = keyPair.private.encoded
                val d = try {
                    getDerEncodedPrivateKeyFromPrivateKeyInfo(pkcs8)
                } finally {
                    pkcs8.secureZero()
                }
                try {
                    EcPrivateKeyOkp(curve, d, publicKey.x)
                } finally {
                    d.secureZero()
                }
            }
        }

    actual suspend fun createRsaPrivateKey(keySizeBits: Int): RsaPrivateKey {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(keySizeBits)
        val keyPair = kpg.generateKeyPair()
        val priv = keyPair.private as RSAPrivateCrtKey
        val pub = keyPair.public as RSAPublicKey
        val rsaPub = RsaPublicKey(
            modulus = ByteString(stripLeadingZero(pub.modulus.toByteArray())),
            publicExponent = ByteString(stripLeadingZero(pub.publicExponent.toByteArray()))
        )
        val dRaw = priv.privateExponent.toByteArray()
        val pRaw = priv.primeP.toByteArray()
        val qRaw = priv.primeQ.toByteArray()
        val dpRaw = priv.primeExponentP.toByteArray()
        val dqRaw = priv.primeExponentQ.toByteArray()
        val qInvRaw = priv.crtCoefficient.toByteArray()
        val d = stripLeadingZero(dRaw)
        val p = stripLeadingZero(pRaw)
        val q = stripLeadingZero(qRaw)
        val dp = stripLeadingZero(dpRaw)
        val dq = stripLeadingZero(dqRaw)
        val qInv = stripLeadingZero(qInvRaw)
        return try {
            RsaPrivateKey(
                publicKey = rsaPub,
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
    }

    actual suspend fun createMlDsaPrivateKey(
        algorithm: Algorithm
    ): MlDsaPrivateKey {
        if (!BouncyCastlePqc.isAvailable) {
            throw UnsupportedOperationException("ML-DSA is not supported in the current environment")
        }
        return BouncyCastlePqc.createMlDsaPrivateKey(algorithm)
    }

    actual suspend fun createMlKemPrivateKey(
        algorithm: Algorithm
    ): MlKemPrivateKey {
        if (!BouncyCastlePqc.isAvailable) {
            throw UnsupportedOperationException("ML-KEM is not supported in the current environment")
        }
        return BouncyCastlePqc.createMlKemPrivateKey(algorithm)
    }

    actual suspend fun createHybridPrivateKey(
        algorithm: Algorithm
    ): HybridPrivateKey {
        require(algorithm in supportedHybridSigningAlgorithms) {
            "Hybrid signing algorithm $algorithm is not supported in the current environment"
        }
        return HybridSigning.createPrivateKey(algorithm)
    }

    actual suspend fun createHybridKemPrivateKey(
        algorithm: Algorithm
    ): HybridKemPrivateKey {
        require(algorithm in supportedHybridKemAlgorithms) {
            "Hybrid KEM algorithm $algorithm is not supported in the current environment"
        }
        return HybridKem.createPrivateKey(algorithm)
    }

    /**
     * Signs data with a key.
     *
     * @param key the key to sign with.
     * @param signatureAlgorithm the signature algorithm to use.
     * @param message the data to sign.
     * @return the signature.
     */
    actual suspend fun sign(
        key: EcPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): EcSignature {
        if (key.curve == EcCurve.X25519 || key.curve == EcCurve.X448) {
            throw IllegalStateException("Key with curve ${key.curve} does not support signing")
        }
        val digestAlgorithm = resolveEcSigningDigest(key.curve, signatureAlgorithm)
        return when (key.curve) {
            EcCurve.P256,
            EcCurve.P384,
            EcCurve.P521,
            EcCurve.BRAINPOOLP256R1,
            EcCurve.BRAINPOOLP320R1,
            EcCurve.BRAINPOOLP384R1,
            EcCurve.BRAINPOOLP512R1 -> {
                val signatureAlgorithmName = when (digestAlgorithm) {
                    Algorithm.SHA256 -> "SHA256withECDSA"
                    Algorithm.SHA384 -> "SHA384withECDSA"
                    Algorithm.SHA512 -> "SHA512withECDSA"
                    else -> throw IllegalArgumentException(
                        "Unsupported signing algorithm $signatureAlgorithm for curve ${key.curve}"
                    )
                }
                try {
                    val derEncodedSignature = Signature.getInstance(signatureAlgorithmName).run {
                        initSign(key.javaPrivateKey)
                        message.withUnsafeByteArray { update(it) }
                        sign()
                    }
                    EcSignature.fromDerEncoded(key.curve.bitSize, derEncodedSignature.wrapAsByteStringUnsafe())
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Unexpected Exception", e)
                }
            }

            EcCurve.ED25519 -> {
                try {
                    val rawSignature = Signature.getInstance("Ed25519").run {
                        initSign(key.javaPrivateKey)
                        message.withUnsafeByteArray { update(it) }
                        sign()
                    }
                    EcSignature(
                        ByteString(rawSignature, 0, rawSignature.size / 2),
                        ByteString(rawSignature, rawSignature.size / 2, rawSignature.size)
                    )
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Unexpected Exception", e)
                }
            }

            EcCurve.ED448 -> {
                try {
                    val rawSignature = Signature.getInstance("Ed448").run {
                        initSign(key.javaPrivateKey)
                        message.withUnsafeByteArray { update(it) }
                        sign()
                    }
                    EcSignature(
                        ByteString(rawSignature, 0, rawSignature.size / 2),
                        ByteString(rawSignature, rawSignature.size / 2, rawSignature.size)
                    )
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Unexpected Exception", e)
                }
            }

            EcCurve.X25519,
            EcCurve.X448 -> {
                throw IllegalStateException("Key with curve ${key.curve} does not support signing")
            }
        }
    }

    actual suspend fun sign(
        key: RsaPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): RsaSignature {
        val (signatureAlgorithmName, pssParameterSpec) = when (signatureAlgorithm.joseAlgorithmIdentifier) {
            "RS256" -> Pair("SHA256withRSA", null)
            "RS384" -> Pair("SHA384withRSA", null)
            "RS512" -> Pair("SHA512withRSA", null)
            "PS256" -> Pair("RSASSA-PSS", PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1))
            "PS384" -> Pair("RSASSA-PSS", PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1))
            "PS512" -> Pair("RSASSA-PSS", PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1))
            else -> throw IllegalArgumentException("Unsupported RSA signing algorithm $signatureAlgorithm")
        }
        val signatureBytes = try {
            Signature.getInstance(signatureAlgorithmName).run {
                initSign(key.javaPrivateKey)
                if (pssParameterSpec != null) {
                    setParameter(pssParameterSpec)
                }
                message.withUnsafeByteArray { update(it) }
                sign()
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            throw IllegalStateException("Unexpected Exception", e)
        }
        return RsaSignature(signatureBytes.wrapAsByteStringUnsafe())
    }

    actual suspend fun sign(
        key: MlDsaPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): MlDsaSignature {
        return sign(key, signatureAlgorithm, message, ByteString())
    }

    actual suspend fun sign(
        key: MlDsaPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString,
        context: ByteString
    ): MlDsaSignature {
        require(signatureAlgorithm == key.algorithm) {
            "Signature algorithm $signatureAlgorithm doesn't match key algorithm ${key.algorithm}"
        }
        if (!BouncyCastlePqc.isAvailable) {
            throw UnsupportedOperationException("ML-DSA is not supported in the current environment")
        }
        return BouncyCastlePqc.sign(key, signatureAlgorithm, message, context)
    }

    actual suspend fun sign(
        key: HybridPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): HybridSignature {
        return HybridSigning.sign(key, signatureAlgorithm, message)
    }

    actual suspend fun kemEncapsulate(
        recipientPublicKey: MlKemPublicKey
    ): KemResult {
        if (!BouncyCastlePqc.isAvailable) {
            throw UnsupportedOperationException("ML-KEM is not supported in the current environment")
        }
        return BouncyCastlePqc.kemEncapsulate(recipientPublicKey)
    }

    actual suspend fun kemDecapsulate(
        key: MlKemPrivateKey,
        ciphertext: ByteString
    ): SecureByteString {
        if (!BouncyCastlePqc.isAvailable) {
            throw UnsupportedOperationException("ML-KEM is not supported in the current environment")
        }
        return BouncyCastlePqc.kemDecapsulate(key, ciphertext)
    }

    actual suspend fun kemEncapsulate(
        recipientPublicKey: HybridKemPublicKey
    ): KemResult {
        require(recipientPublicKey.algorithm in supportedHybridKemAlgorithms) {
            "Hybrid KEM algorithm ${recipientPublicKey.algorithm} is not supported in the current environment"
        }
        return HybridKem.encapsulate(recipientPublicKey)
    }

    actual suspend fun kemDecapsulate(
        key: HybridKemPrivateKey,
        ciphertext: ByteString
    ): SecureByteString {
        require(key.algorithm in supportedHybridKemAlgorithms) {
            "Hybrid KEM algorithm ${key.algorithm} is not supported in the current environment"
        }
        return HybridKem.decapsulate(key, ciphertext)
    }

    internal actual suspend fun createMlKemPrivateKeyFromSeed(
        algorithm: Algorithm,
        seed: ByteArray
    ): MlKemPrivateKey {
        if (!BouncyCastlePqc.isAvailable) {
            throw UnsupportedOperationException("ML-KEM is not supported in the current environment")
        }
        return BouncyCastlePqc.createMlKemPrivateKeyFromSeed(algorithm, seed)
    }

    internal actual suspend fun createEcPrivateKeyFromScalar(
        curve: EcCurve,
        scalar: ByteArray
    ): EcPrivateKey {
        if (!BouncyCastlePqc.isAvailable) {
            throw UnsupportedOperationException("EC scalar derivation is not supported without Bouncy Castle")
        }
        return BouncyCastlePqc.createEcPrivateKeyFromScalar(curve, scalar)
    }

    internal actual suspend fun kemEncapsulateDerand(
        recipientPublicKey: MlKemPublicKey,
        randomness: ByteArray
    ): KemResult {
        if (!BouncyCastlePqc.isAvailable) {
            throw UnsupportedOperationException("ML-KEM is not supported in the current environment")
        }
        return BouncyCastlePqc.kemEncapsulateDerand(recipientPublicKey, randomness)
    }

    /**
     * Performs Key Agreement.
     *
     * @param key the key to use for key agreement.
     * @param otherKey the key from the other party.
     */
    actual suspend fun keyAgreement(
        key: EcPrivateKey,
        otherKey: EcPublicKey
    ): SecureByteString {
        val secretBytes = when (key.curve) {
            EcCurve.P256,
            EcCurve.P384,
            EcCurve.P521,
            EcCurve.BRAINPOOLP256R1,
            EcCurve.BRAINPOOLP320R1,
            EcCurve.BRAINPOOLP384R1,
            EcCurve.BRAINPOOLP512R1 -> {
                require(otherKey.curve == key.curve) { "Other key for ECDH is not ${key.curve.name}" }
                validateEcPublicKey(otherKey)
                try {
                    val ka = KeyAgreement.getInstance("ECDH")
                    ka.init(key.javaPrivateKey)
                    ka.doPhase(otherKey.javaPublicKey, true)
                    ka.generateSecret()
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Unexpected Exception", e)
                }
            }

            EcCurve.ED25519,
            EcCurve.ED448 -> {
                throw IllegalStateException("Key with curve ${key.curve} does not support key-agreement")
            }

            EcCurve.X25519 -> {
                require(otherKey.curve == EcCurve.X25519) { "Other key for ECDH is not Curve X25519" }
                validateEcPublicKey(otherKey)
                try {
                    val ka = KeyAgreement.getInstance("X25519")
                    ka.init(key.javaPrivateKey)
                    ka.doPhase(otherKey.javaPublicKey, true)
                    val secret = ka.generateSecret()
                    if (secret.all { it == 0.toByte() }) {
                        secret.secureZero()
                        throw IllegalArgumentException("X25519 key agreement produced all-zero shared secret")
                    }
                    secret
                } catch (e: InvalidKeyException) {
                    throw IllegalArgumentException("Invalid public key for X25519 key agreement", e)
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Unexpected Exception", e)
                }
            }

            EcCurve.X448 -> {
                require(otherKey.curve == EcCurve.X448) { "Other key for ECDH is not Curve X448" }
                validateEcPublicKey(otherKey)
                try {
                    val ka = KeyAgreement.getInstance("X448")
                    ka.init(key.javaPrivateKey)
                    ka.doPhase(otherKey.javaPublicKey, true)
                    val secret = ka.generateSecret()
                    if (secret.all { it == 0.toByte() }) {
                        secret.secureZero()
                        throw IllegalArgumentException("X448 key agreement produced all-zero shared secret")
                    }
                    secret
                } catch (e: InvalidKeyException) {
                    throw IllegalArgumentException("Invalid public key for X448 key agreement", e)
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    throw IllegalStateException("Unexpected Exception", e)
                }
            }
        }
        val sharedSecret = SecureByteString(secretBytes)
        secretBytes.secureZero()
        return sharedSecret
    }
}

/**
 * Gets the private key in a PrivateKeyInfo where its OCTET STRING representation
 * contains a DER encoded key.
 */
internal fun getDerEncodedPrivateKeyFromPrivateKeyInfo(privateKeyInfo: ByteArray): ByteArray {
    // PrivateKeyInfo is defined in https://datatracker.ietf.org/doc/html/rfc5208 but
    // also see https://datatracker.ietf.org/doc/html/rfc5958 which extends this.
    //
    //   PrivateKeyInfo ::= SEQUENCE {
    //        version                   Version,
    //        privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
    //        privateKey                PrivateKey,
    //        attributes           [0]  IMPLICIT Attributes OPTIONAL
    //   }
    //
    //   Version ::= INTEGER
    //
    //   PrivateKeyAlgorithmIdentifier ::= AlgorithmIdentifier
    //
    //   PrivateKey ::= OCTET STRING
    //
    //   Attributes ::= SET OF Attribute
    //
    val seq = SensitiveDer.decodeSequence(privateKeyInfo)
    require(seq.size >= 3) { "Invalid PrivateKeyInfo SEQUENCE" }
    val outerOctet = SensitiveDer.requireOctetString(seq[2])
    val innerOctet = SensitiveDer.requireOctetString(
        SensitiveDer.decodeWhole(privateKeyInfo, outerOctet.contentOffset, outerOctet.contentEnd)
    )
    return innerOctet.copyContentBytes()
}

internal fun generatePrivateKeyInfo(
    algorithmOid: String,
    privateKey: ByteArray
): ByteArray {
    // Generates this according to https://datatracker.ietf.org/doc/html/rfc5208
    //
    val derEncodedPrivateKey = SensitiveDer.encodeOctetString(privateKey)
    val privOctetDer = try {
        SensitiveDer.encodeOctetString(derEncodedPrivateKey)
    } finally {
        derEncodedPrivateKey.secureZero()
    }
    return try {
        SensitiveDer.encodeSequence(
            SensitiveDer.encodeInteger(0L),
            SensitiveDer.encodeSequence(SensitiveDer.encodeOid(algorithmOid)),
            privOctetDer
        )
    } finally {
        privOctetDer.secureZero()
    }
}

private class JvmSecureRandom : Random() {
    companion object {
        // NIST SP 800-90A limits Hash_DRBG/HMAC_DRBG requests to 2^19 bits (32,768 bytes),
        // which BouncyCastle's SP800SecureRandom enforces per nextBytes() call.
        private const val MAX_CHUNK_SIZE = 32768
    }

    private val secureRandom = SecureRandom()

    override fun nextBits(bitCount: Int): Int {
        require(bitCount in 0..32) { "bitCount must be between 0 and 32" }
        if (bitCount == 0) return 0
        val bytes = ByteArray(4)
        secureRandom.nextBytes(bytes)
        val intValue = (bytes[0].toInt() and 0xFF shl 24) or
                (bytes[1].toInt() and 0xFF shl 16) or
                (bytes[2].toInt() and 0xFF shl 8) or
                (bytes[3].toInt() and 0xFF)
        return intValue ushr (32 - bitCount)
    }

    override fun nextBytes(array: ByteArray, fromIndex: Int, toIndex: Int): ByteArray {
        require(fromIndex in 0..array.size && toIndex in 0..array.size && fromIndex <= toIndex) {
            "fromIndex ($fromIndex) or toIndex ($toIndex) out of range [0, ${array.size}]"
        }
        if (fromIndex == 0 && toIndex == array.size && array.size <= MAX_CHUNK_SIZE) {
            if (array.isNotEmpty()) {
                secureRandom.nextBytes(array)
            }
            return array
        }
        var offset = fromIndex
        while (offset < toIndex) {
            val chunkSize = min(toIndex - offset, MAX_CHUNK_SIZE)
            val temp = ByteArray(chunkSize)
            secureRandom.nextBytes(temp)
            temp.copyInto(array, destinationOffset = offset)
            offset += chunkSize
        }
        return array
    }

    override fun nextBytes(array: ByteArray): ByteArray =
        nextBytes(array, 0, array.size)

    override fun nextBytes(size: Int): ByteArray =
        nextBytes(ByteArray(size))

    override fun nextInt(): Int = secureRandom.nextInt()

    override fun nextInt(until: Int): Int {
        require(until > 0) { "until must be positive, but was $until" }
        return secureRandom.nextInt(until)
    }

    override fun nextLong(): Long = secureRandom.nextLong()

    override fun nextBoolean(): Boolean = secureRandom.nextBoolean()

    override fun nextDouble(): Double = secureRandom.nextDouble()

    override fun nextFloat(): Float = secureRandom.nextFloat()
}
