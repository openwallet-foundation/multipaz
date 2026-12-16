@file:Suppress("EXPECT_ACTUAL_CLASSIFIERS_ARE_IN_BETA_WARNING")

package org.multipaz.crypto

import org.multipaz.SwiftBridge
import org.multipaz.securearea.KeyLockedException
import org.multipaz.securearea.SecureEnclaveKeyUnlockData
import org.multipaz.util.UUID
import org.multipaz.util.toByteArray
import org.multipaz.util.toNSData
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import kotlinx.io.bytestring.isEmpty
import kotlinx.io.bytestring.toNSData
import org.multipaz.util.wrapAsByteStringUnsafe
import platform.Foundation.NSData
import platform.Foundation.NSUUID
import platform.Security.SecRandomCopyBytes
import platform.Security.kSecRandomDefault

@OptIn(ExperimentalForeignApi::class)
actual object Crypto {

    /**
     * CryptoKit supports the following curves from [EcCurve].
     *
     * TODO: CryptoKit also supports ED25519 signing, add support for that too.
     */
    actual val supportedCurves: Set<EcCurve> = setOf(
        EcCurve.P256,
        EcCurve.P384,
        EcCurve.P521,
        EcCurve.X25519,
    )

    actual val supportedEncryptionAlgorithms = setOf(
        Algorithm.A128GCM,
        Algorithm.A192GCM,
        Algorithm.A256GCM,
        Algorithm.A128CBC,
        Algorithm.A192CBC,
        Algorithm.A256CBC,
        Algorithm.CHACHA20_POLY1305
    )

    actual val supportedMlDsaAlgorithms = setOf(
        Algorithm.ML_DSA_65,
        Algorithm.ML_DSA_87
    )

    actual val supportedMlKemAlgorithms = setOf(
        Algorithm.ML_KEM_768,
        Algorithm.ML_KEM_1024
    )

    actual val supportedHybridSigningAlgorithms: Set<Algorithm> =
        HybridSigning.supportedAlgorithmsFor(supportedMlDsaAlgorithms, supportedCurves)

    actual val supportedHybridKemAlgorithms: Set<Algorithm> =
        HybridKem.supportedAlgorithmsFor(supportedMlKemAlgorithms, supportedCurves)

    internal actual val supportsSeedBackedHybridKem: Boolean = true

    actual val provider: String = "CryptoKit"

    actual val secureRandom: Random = IosSecureRandom()

    internal actual suspend fun digestBytes(
        algorithm: Algorithm,
        message: ByteArray
    ): ByteArray {
        return when (algorithm) {
            Algorithm.INSECURE_SHA1 -> SwiftBridge.sha1(message.toNSData()).toByteArray()
            Algorithm.SHA256 -> SwiftBridge.sha256(message.toNSData()).toByteArray()
            Algorithm.SHA384 -> SwiftBridge.sha384(message.toNSData()).toByteArray()
            Algorithm.SHA512 -> SwiftBridge.sha512(message.toNSData()).toByteArray()
            Algorithm.SHA3_256 ->
                SwiftBridge.sha3_256(message.toNSData())?.toByteArray() ?: Sha3.sha3_256(message)
            Algorithm.SHA3_384 ->
                SwiftBridge.sha3_384(message.toNSData())?.toByteArray() ?: Sha3.sha3_384(message)
            Algorithm.SHA3_512 ->
                SwiftBridge.sha3_512(message.toNSData())?.toByteArray() ?: Sha3.sha3_512(message)
            else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
    }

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
        return when (algorithm) {
            Algorithm.HMAC_INSECURE_SHA1 -> SwiftBridge.hmacSha1(key.data.toNSData(), message.toNSData()).toByteArray()
            Algorithm.HMAC_SHA256 -> SwiftBridge.hmacSha256(key.data.toNSData(), message.toNSData()).toByteArray()
            Algorithm.HMAC_SHA384 -> SwiftBridge.hmacSha384(key.data.toNSData(), message.toNSData()).toByteArray()
            Algorithm.HMAC_SHA512 -> SwiftBridge.hmacSha512(key.data.toNSData(), message.toNSData()).toByteArray()
            else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
    }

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
                SwiftBridge.aesGcmEncrypt(
                    rawKey.toNSData(),
                    messagePlaintext.toNSData(),
                    nonce.toNSData(),
                    aad?.toNSData()
                )?.toByteArray() ?: throw IllegalStateException("Encryption failed")
            }
            Algorithm.A128CBC, Algorithm.A192CBC, Algorithm.A256CBC -> {
                SwiftBridge.aesCbcEncrypt(
                    rawKey.toNSData(),
                    messagePlaintext.toNSData(),
                    nonce.toNSData()
                )?.toByteArray() ?: throw IllegalStateException("Encryption failed")
            }
            Algorithm.CHACHA20_POLY1305 -> {
                SwiftBridge.chaChaPolyEncrypt(
                    rawKey.toNSData(),
                    messagePlaintext.toNSData(),
                    nonce.toNSData(),
                    aad?.toNSData()
                )?.toByteArray() ?: throw IllegalStateException("Encryption failed")
            }
            else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
    }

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
        return when (algorithm) {
            Algorithm.A128GCM, Algorithm.A192GCM, Algorithm.A256GCM -> {
                if (messageCiphertext.size < 16) {
                    throw IllegalStateException("Decryption failed")
                }
                val ctLen = messageCiphertext.size
                val ct = messageCiphertext.sliceArray(IntRange(0, ctLen - 16 - 1))
                val tag = messageCiphertext.sliceArray(IntRange(ctLen - 16, ctLen - 1))
                SwiftBridge.aesGcmDecrypt(
                    rawKey.toNSData(),
                    ct.toNSData(),
                    tag.toNSData(),
                    nonce.toNSData(),
                    aad?.toNSData()
                )?.toByteArray() ?: throw IllegalStateException("Decryption failed")
            }
            Algorithm.A128CBC, Algorithm.A192CBC, Algorithm.A256CBC -> {
                SwiftBridge.aesCbcDecrypt(
                    rawKey.toNSData(),
                    messageCiphertext.toNSData(),
                    nonce.toNSData()
                )?.toByteArray() ?: throw IllegalStateException("Decryption failed")
            }
            Algorithm.CHACHA20_POLY1305 -> {
                if (messageCiphertext.size < 16) {
                    throw IllegalStateException("Decryption failed")
                }
                val ctLen = messageCiphertext.size
                val ct = messageCiphertext.sliceArray(IntRange(0, ctLen - 16 - 1))
                val tag = messageCiphertext.sliceArray(IntRange(ctLen - 16, ctLen - 1))
                SwiftBridge.chaChaPolyDecrypt(
                    rawKey.toNSData(),
                    ct.toNSData(),
                    tag.toNSData(),
                    nonce.toNSData(),
                    aad?.toNSData()
                )?.toByteArray() ?: throw IllegalStateException("Decryption failed")
            }
            else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
    }

    actual suspend fun decrypt(
        algorithm: Algorithm,
        key: SecretKey,
        nonce: ByteString,
        messageCiphertext: ByteString,
        aad: ByteString?
    ): ByteString = cryptoDecrypt(algorithm, key, nonce, messageCiphertext, aad)

    actual suspend fun checkSignature(
        publicKey: EcPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: EcSignature
    ) {
        val digestAlgorithm = validateEcSignatureCheck(publicKey, algorithm, signature)
        if (publicKey.curve !in supportedCurves || digestAlgorithm == null) {
            throw IllegalArgumentException("Curve ${publicKey.curve} is not supported on iOS")
        }
        val digestName = when (digestAlgorithm) {
            Algorithm.SHA256 -> "SHA256"
            Algorithm.SHA384 -> "SHA384"
            Algorithm.SHA512 -> "SHA512"
            else -> throw IllegalArgumentException("Unsupported digest algorithm $digestAlgorithm")
        }
        val raw = when (publicKey) {
            is EcPublicKeyDoubleCoordinate -> buildByteString(publicKey.x.size + publicKey.y.size) {
                append(publicKey.x)
                append(publicKey.y)
            }
            is EcPublicKeyOkp -> publicKey.x
        }
        if (!SwiftBridge.ecVerifySignature(
            publicKey.curve.coseCurveIdentifier.toLong(),
            raw.toNSData(),
            digestName,
            message.toNSData(),
            signature.toCoseEncoded().toNSData()
        )) {
            throw SignatureVerificationException("Signature verification failed")
        }
    }

    actual suspend fun checkSignature(
        publicKey: RsaPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: RsaSignature
    ) {
        val algName = when (algorithm.joseAlgorithmIdentifier) {
            "RS256" -> "RS256"
            "RS384" -> "RS384"
            "RS512" -> "RS512"
            "PS256" -> "PS256"
            "PS384" -> "PS384"
            "PS512" -> "PS512"
            else -> throw IllegalArgumentException("Unsupported RSA algorithm $algorithm")
        }
        val verified = SwiftBridge.rsaVerifySignature(
            publicKey.toPkcs1().toNSData(),
            algName,
            message.toNSData(),
            signature.signature.toNSData()
        )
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
        require(context.size <= 255) {
            "ML-DSA context length must be at most 255 bytes, got ${context.size}"
        }
        val algName = when (algorithm) {
            Algorithm.ML_DSA_65 -> "ML-DSA-65"
            Algorithm.ML_DSA_87 -> "ML-DSA-87"
            else -> throw IllegalArgumentException("Unsupported ML-DSA algorithm $algorithm")
        }
        val verified = if (context.isEmpty()) {
            SwiftBridge.mldsaVerifySignature(
                algName,
                publicKey.encoded.toNSData(),
                message.toNSData(),
                signature.signature.toNSData()
            )
        } else {
            SwiftBridge.mldsaVerifySignatureWithContext(
                algName,
                publicKey.encoded.toNSData(),
                message.toNSData(),
                signature.signature.toNSData(),
                context.toNSData()
            )
        }
        if (!verified) {
            throw SignatureVerificationException("ML-DSA signature verification failed")
        }
    }

    actual suspend fun checkSignature(
        publicKey: HybridPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: HybridSignature
    ) {
        HybridSigning.checkSignature(publicKey, message, algorithm, signature)
    }

    actual suspend fun createEcPrivateKey(curve: EcCurve): EcPrivateKey {
        val ret = SwiftBridge.createEcPrivateKey(curve.coseCurveIdentifier.toLong())
        if (ret.isEmpty()) {
            throw UnsupportedOperationException("Curve is not supported")
        }
        val privKeyBytes = (ret[0] as NSData).toByteArray()
        val pubKeyBytes = (ret[1] as NSData).toByteArray()
        return try {
            if (curve == EcCurve.X25519) {
                EcPrivateKeyOkp(curve, privKeyBytes, ByteString(pubKeyBytes))
            } else {
                val x = pubKeyBytes.sliceArray(IntRange(0, pubKeyBytes.size / 2 - 1))
                val y = pubKeyBytes.sliceArray(IntRange(pubKeyBytes.size / 2, pubKeyBytes.size - 1))
                EcPrivateKeyDoubleCoordinate(curve, privKeyBytes, ByteString(x), ByteString(y))
            }
        } finally {
            privKeyBytes.secureZero()
        }
    }

    actual suspend fun createRsaPrivateKey(keySizeBits: Int): RsaPrivateKey {
        val ret = SwiftBridge.rsaCreatePrivateKey(keySizeBits.toLong())
        if (ret.isEmpty()) {
            throw IllegalStateException("Failed to generate RSA key")
        }
        val privKeyBytes = (ret[0] as NSData).toByteArray()
        val pubKeyBytes = (ret[1] as NSData).toByteArray()
        val pubKey = RsaPublicKey.fromPkcs1(pubKeyBytes.wrapAsByteStringUnsafe())
        return try {
            RsaPrivateKey.fromPkcs1(privKeyBytes, pubKey)
        } finally {
            privKeyBytes.secureZero()
        }
    }

    actual suspend fun createMlDsaPrivateKey(
        algorithm: Algorithm
    ): MlDsaPrivateKey {
        val algName = when (algorithm) {
            Algorithm.ML_DSA_44 -> throw IllegalArgumentException("ML-DSA-44 is not supported on iOS")
            Algorithm.ML_DSA_65 -> "ML-DSA-65"
            Algorithm.ML_DSA_87 -> "ML-DSA-87"
            else -> throw IllegalArgumentException("Unsupported ML-DSA algorithm $algorithm")
        }
        val ret = SwiftBridge.mldsaCreatePrivateKey(algName)
        if (ret.isEmpty()) {
            throw IllegalStateException("Failed to generate ML-DSA key (requires iOS 26+)")
        }
        val seed = (ret[0] as NSData).toByteArray()
        val pubBytes = (ret[1] as NSData).toByteArray()
        val publicKey = MlDsaPublicKey(algorithm, ByteString(pubBytes))
        return try {
            MlDsaPrivateKey(algorithm, seed, publicKey)
        } finally {
            seed.secureZero()
        }
    }

    actual suspend fun createMlKemPrivateKey(
        algorithm: Algorithm
    ): MlKemPrivateKey {
        val algName = when (algorithm) {
            Algorithm.ML_KEM_512 -> throw IllegalArgumentException("ML-KEM-512 is not supported on iOS")
            Algorithm.ML_KEM_768 -> "ML-KEM-768"
            Algorithm.ML_KEM_1024 -> "ML-KEM-1024"
            else -> throw IllegalArgumentException("Unsupported ML-KEM algorithm $algorithm")
        }
        val ret = SwiftBridge.mlkemCreatePrivateKey(algName)
        if (ret.isEmpty()) {
            throw IllegalStateException("Failed to generate ML-KEM key (requires iOS 26+)")
        }
        val seed = (ret[0] as NSData).toByteArray()
        val pubBytes = (ret[1] as NSData).toByteArray()
        val publicKey = MlKemPublicKey(algorithm, ByteString(pubBytes))
        return try {
            MlKemPrivateKey(algorithm, seed, publicKey)
        } finally {
            seed.secureZero()
        }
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

    actual suspend fun sign(
        key: EcPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): EcSignature {
        if (key.curve == EcCurve.X25519 || key.curve == EcCurve.X448) {
            throw IllegalStateException("Key with curve ${key.curve} does not support signing")
        }
        val digestAlgorithm = resolveEcSigningDigest(key.curve, signatureAlgorithm)
        if (key.curve !in supportedCurves || digestAlgorithm == null) {
            throw UnsupportedOperationException("Curve ${key.curve} is not supported")
        }
        val digestName = when (digestAlgorithm) {
            Algorithm.SHA256 -> "SHA256"
            Algorithm.SHA384 -> "SHA384"
            Algorithm.SHA512 -> "SHA512"
            else -> throw IllegalArgumentException("Unsupported digest algorithm $digestAlgorithm")
        }
        val rawSignature = SwiftBridge.ecSign(
            key.curve.coseCurveIdentifier.toLong(),
            key.d.toNSData(),
            digestName,
            message.toNSData()
        )?.toByteArray() ?: throw IllegalStateException("EC signing failed")

        val r = rawSignature.sliceArray(IntRange(0, rawSignature.size/2 - 1))
        val s = rawSignature.sliceArray(IntRange(rawSignature.size/2, rawSignature.size - 1))
        return EcSignature(ByteString(r), ByteString(s))
    }

    actual suspend fun sign(
        key: RsaPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): RsaSignature {
        val algName = when (signatureAlgorithm.joseAlgorithmIdentifier) {
            "RS256" -> "RS256"
            "RS384" -> "RS384"
            "RS512" -> "RS512"
            "PS256" -> "PS256"
            "PS384" -> "PS384"
            "PS512" -> "PS512"
            else -> throw IllegalArgumentException("Unsupported RSA signing algorithm $signatureAlgorithm")
        }
        val pkcs1 = key.toPkcs1()
        val signature = try {
            SwiftBridge.rsaSign(
                pkcs1.toNSData(),
                algName,
                message.toNSData()
            )?.toByteArray()
        } finally {
            pkcs1.secureZero()
        } ?: throw IllegalStateException("RSA signing failed")
        return RsaSignature(ByteString(signature))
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
        require(context.size <= 255) {
            "ML-DSA context length must be at most 255 bytes, got ${context.size}"
        }
        val algName = when (key.algorithm) {
            Algorithm.ML_DSA_65 -> "ML-DSA-65"
            Algorithm.ML_DSA_87 -> "ML-DSA-87"
            else -> throw IllegalArgumentException("Unsupported ML-DSA algorithm ${key.algorithm}")
        }
        val sig = if (context.isEmpty()) {
            SwiftBridge.mldsaSign(
                algName,
                key.encodedKeyMaterial.toNSData(),
                key.publicKey.encoded.toNSData(),
                message.toNSData()
            )
        } else {
            SwiftBridge.mldsaSignWithContext(
                algName,
                key.encodedKeyMaterial.toNSData(),
                key.publicKey.encoded.toNSData(),
                message.toNSData(),
                context.toNSData()
            )
        }?.toByteArray() ?: throw IllegalStateException("ML-DSA signing failed (requires iOS 26+)")
        return MlDsaSignature(ByteString(sig))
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
        val algName = when (recipientPublicKey.algorithm) {
            Algorithm.ML_KEM_768 -> "ML-KEM-768"
            Algorithm.ML_KEM_1024 -> "ML-KEM-1024"
            else -> throw IllegalArgumentException("Unsupported ML-KEM algorithm ${recipientPublicKey.algorithm}")
        }
        val ret = SwiftBridge.mlkemEncapsulate(
            algName,
            recipientPublicKey.encoded.toNSData()
        ) ?: throw IllegalStateException("ML-KEM encapsulation failed (requires iOS 26+)")
        val secret = (ret[0] as NSData).toByteArray()
        val ciphertext = (ret[1] as NSData).toByteArray()
        val sharedSecret = SecureByteString(secret)
        secret.secureZero()
        return KemResult(sharedSecret = sharedSecret, ciphertext = ByteString(ciphertext))
    }

    actual suspend fun kemDecapsulate(
        key: MlKemPrivateKey,
        ciphertext: ByteString
    ): SecureByteString {
        val algName = when (key.algorithm) {
            Algorithm.ML_KEM_768 -> "ML-KEM-768"
            Algorithm.ML_KEM_1024 -> "ML-KEM-1024"
            else -> throw IllegalArgumentException("Unsupported ML-KEM algorithm ${key.algorithm}")
        }
        val secret = SwiftBridge.mlkemDecapsulate(
            algName,
            key.encodedKeyMaterial.toNSData(),
            key.publicKey.encoded.toNSData(),
            ciphertext.toNSData()
        )?.toByteArray() ?: throw IllegalStateException("ML-KEM decapsulation failed (requires iOS 26+)")
        val sharedSecret = SecureByteString(secret)
        secret.secureZero()
        return sharedSecret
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
        require(seed.size == 64) { "ML-KEM seed must be 64 bytes, got ${seed.size}" }
        val algName = when (algorithm) {
            Algorithm.ML_KEM_512 -> throw IllegalArgumentException("ML-KEM-512 is not supported on iOS")
            Algorithm.ML_KEM_768 -> "ML-KEM-768"
            Algorithm.ML_KEM_1024 -> "ML-KEM-1024"
            else -> throw IllegalArgumentException("Unsupported ML-KEM algorithm $algorithm")
        }
        val pubBytes = SwiftBridge.mlkemPrivateKeyFromSeed(algName, seed.toNSData())?.toByteArray()
            ?: throw IllegalStateException("Failed to derive ML-KEM key from seed (requires iOS 26+)")
        val publicKey = MlKemPublicKey(algorithm, ByteString(pubBytes))
        return MlKemPrivateKey(algorithm, seed, publicKey)
    }

    internal actual suspend fun createEcPrivateKeyFromScalar(
        curve: EcCurve,
        scalar: ByteArray
    ): EcPrivateKey {
        if (curve !in supportedCurves) {
            throw UnsupportedOperationException("Curve ${curve.name} is not supported")
        }
        val pubKeyBytes = SwiftBridge.ecPrivateKeyFromScalar(
            curve.coseCurveIdentifier.toLong(),
            scalar.toNSData()
        )?.toByteArray()
            ?: throw IllegalArgumentException("Invalid scalar for ${curve.name}")
        return when (curve) {
            EcCurve.X25519 -> EcPrivateKeyOkp(curve, scalar, ByteString(pubKeyBytes))
            else -> {
                val x = pubKeyBytes.sliceArray(IntRange(0, pubKeyBytes.size / 2 - 1))
                val y = pubKeyBytes.sliceArray(IntRange(pubKeyBytes.size / 2, pubKeyBytes.size - 1))
                EcPrivateKeyDoubleCoordinate(curve, scalar, ByteString(x), ByteString(y))
            }
        }
    }

    internal actual suspend fun kemEncapsulateDerand(
        recipientPublicKey: MlKemPublicKey,
        randomness: ByteArray
    ): KemResult {
        throw UnsupportedOperationException("Derandomized ML-KEM encapsulation is not supported on iOS")
    }

    actual suspend fun keyAgreement(
        key: EcPrivateKey,
        otherKey: EcPublicKey
    ): SecureByteString {
        require(otherKey.curve == key.curve) { "Other key for ECDH is not ${key.curve.name}" }
        if (key.curve !in supportedCurves) {
            throw UnsupportedOperationException("Curve ${key.curve.name} is not supported")
        }
        validateEcPublicKey(otherKey)
        val otherKeyRaw = when (otherKey) {
            is EcPublicKeyDoubleCoordinate -> buildByteString(otherKey.x.size + otherKey.y.size) {
                append(otherKey.x)
                append(otherKey.y)
            }
            is EcPublicKeyOkp -> otherKey.x
        }
        val secret = SwiftBridge.ecKeyAgreement(
            key.curve.coseCurveIdentifier.toLong(),
            key.d.toNSData(),
            otherKeyRaw.toNSData()
        )?.toByteArray() ?: throw IllegalArgumentException("Key agreement failed for ${key.curve.name}")
        val sharedSecret = SecureByteString(secret)
        secret.secureZero()
        return sharedSecret
    }

    internal fun secureEnclaveCreateEcPrivateKey(
        algorithm: Algorithm,
        accessControlCreateFlags: Long
    ): Pair<ByteArray, EcPublicKey> {
        val ret = SwiftBridge.secureEnclaveCreateEcPrivateKey(
            algorithm.isKeyAgreement,
            accessControlCreateFlags
        )
        if (ret.isEmpty()) {
            // iOS simulator doesn't support authentication
            throw IllegalStateException("Error creating EC key - on iOS simulator?")
        }
        val keyBlob = (ret[0] as NSData).toByteArray()
        val pubKeyBytes = (ret[1] as NSData).toByteArray()
        val x = pubKeyBytes.sliceArray(IntRange(0, pubKeyBytes.size/2 - 1))
        val y = pubKeyBytes.sliceArray(IntRange(pubKeyBytes.size/2, pubKeyBytes.size - 1))
        val pubKey = EcPublicKeyDoubleCoordinate(EcCurve.P256, ByteString(x), ByteString(y))
        return Pair(keyBlob, pubKey)
    }

    internal fun secureEnclaveEcSign(
        keyBlob: ByteArray,
        message: ByteString,
        keyUnlockData: SecureEnclaveKeyUnlockData?
    ): EcSignature {
        val rawSignature = SwiftBridge.secureEnclaveEcSign(
            keyBlob.toNSData(),
            message.toNSData(),
            keyUnlockData?.authenticationContext as objcnames.classes.LAContext?
        )?.toByteArray() ?: throw KeyLockedException("Unable to unlock key")
        val r = rawSignature.sliceArray(IntRange(0, rawSignature.size/2 - 1))
        val s = rawSignature.sliceArray(IntRange(rawSignature.size/2, rawSignature.size - 1))
        return EcSignature(ByteString(r), ByteString(s))
    }

    internal fun secureEnclaveEcKeyAgreement(
        keyBlob: ByteArray,
        otherKey: EcPublicKey,
        keyUnlockData: SecureEnclaveKeyUnlockData?
    ): SecureByteString {
        require(otherKey.curve == EcCurve.P256) {
            "Other key for Secure Enclave ECDH is not P256"
        }
        validateEcPublicKey(otherKey)
        val otherKeyRaw = when (otherKey) {
            is EcPublicKeyDoubleCoordinate -> buildByteString(otherKey.x.size + otherKey.y.size) {
                append(otherKey.x)
                append(otherKey.y)
            }
            is EcPublicKeyOkp -> otherKey.x
        }
        val raw = SwiftBridge.secureEnclaveEcKeyAgreement(
            keyBlob.toNSData(),
            otherKeyRaw.toNSData(),
            keyUnlockData?.authenticationContext as objcnames.classes.LAContext?
        )?.toByteArray() ?: throw KeyLockedException("Unable to unlock key")
        try {
            return SecureByteString(raw)
        } finally {
            raw.secureZero()
        }
    }

    internal val secureEnclaveIsPqcSupported: Boolean
        get() = SwiftBridge.secureEnclaveIsPqcSupported()

    internal fun secureEnclaveCreateMlDsaPrivateKey(
        algorithm: Algorithm,
        accessControlCreateFlags: Long
    ): Pair<ByteArray, MlDsaPublicKey> {
        val algName = when (algorithm) {
            Algorithm.ML_DSA_65 -> "ML-DSA-65"
            Algorithm.ML_DSA_87 -> "ML-DSA-87"
            else -> throw IllegalArgumentException("Unsupported ML-DSA algorithm $algorithm")
        }
        val ret = SwiftBridge.secureEnclaveCreateMlDsaPrivateKey(
            algName,
            accessControlCreateFlags
        )
        if (ret.isEmpty()) {
            throw IllegalStateException("Error creating ML-DSA key - on iOS simulator?")
        }
        val keyBlob = (ret[0] as NSData).toByteArray()
        val pubKeyBytes = (ret[1] as NSData).toByteArray()
        val pubKey = MlDsaPublicKey(algorithm, ByteString(pubKeyBytes))
        return Pair(keyBlob, pubKey)
    }

    internal fun secureEnclaveMlDsaSign(
        algorithm: Algorithm,
        keyBlob: ByteArray,
        message: ByteString,
        keyUnlockData: SecureEnclaveKeyUnlockData?
    ): MlDsaSignature = secureEnclaveMlDsaSign(
        algorithm = algorithm,
        keyBlob = keyBlob,
        message = message,
        keyUnlockData = keyUnlockData,
        context = ByteString()
    )

    internal fun secureEnclaveMlDsaSign(
        algorithm: Algorithm,
        keyBlob: ByteArray,
        message: ByteString,
        keyUnlockData: SecureEnclaveKeyUnlockData?,
        context: ByteString
    ): MlDsaSignature {
        require(context.size <= 255) {
            "ML-DSA context length must be at most 255 bytes, got ${context.size}"
        }
        val algName = when (algorithm) {
            Algorithm.ML_DSA_65 -> "ML-DSA-65"
            Algorithm.ML_DSA_87 -> "ML-DSA-87"
            else -> throw IllegalArgumentException("Unsupported ML-DSA algorithm $algorithm")
        }
        val authContext = keyUnlockData?.authenticationContext as objcnames.classes.LAContext?
        val signature = if (context.isEmpty()) {
            SwiftBridge.secureEnclaveMlDsaSign(
                algName,
                keyBlob.toNSData(),
                message.toNSData(),
                authContext
            )
        } else {
            SwiftBridge.secureEnclaveMlDsaSignWithContext(
                algName,
                keyBlob.toNSData(),
                message.toNSData(),
                context.toNSData(),
                authContext
            )
        }?.toByteArray() ?: throw KeyLockedException("Unable to unlock key")
        return MlDsaSignature(ByteString(signature))
    }

    internal fun secureEnclaveCreateMlKemPrivateKey(
        algorithm: Algorithm,
        accessControlCreateFlags: Long
    ): Pair<ByteArray, MlKemPublicKey> {
        val algName = when (algorithm) {
            Algorithm.ML_KEM_768 -> "ML-KEM-768"
            Algorithm.ML_KEM_1024 -> "ML-KEM-1024"
            else -> throw IllegalArgumentException("Unsupported ML-KEM algorithm $algorithm")
        }
        val ret = SwiftBridge.secureEnclaveCreateMlKemPrivateKey(
            algName,
            accessControlCreateFlags
        )
        if (ret.isEmpty()) {
            throw IllegalStateException("Error creating ML-KEM key - on iOS simulator?")
        }
        val keyBlob = (ret[0] as NSData).toByteArray()
        val pubKeyBytes = (ret[1] as NSData).toByteArray()
        val pubKey = MlKemPublicKey(algorithm, ByteString(pubKeyBytes))
        return Pair(keyBlob, pubKey)
    }

    internal fun secureEnclaveMlKemDecapsulate(
        algorithm: Algorithm,
        keyBlob: ByteArray,
        ciphertext: ByteString,
        keyUnlockData: SecureEnclaveKeyUnlockData?
    ): SecureByteString {
        val algName = when (algorithm) {
            Algorithm.ML_KEM_768 -> "ML-KEM-768"
            Algorithm.ML_KEM_1024 -> "ML-KEM-1024"
            else -> throw IllegalArgumentException("Unsupported ML-KEM algorithm $algorithm")
        }
        val raw = SwiftBridge.secureEnclaveMlKemDecapsulate(
            algName,
            keyBlob.toNSData(),
            ciphertext.toNSData(),
            keyUnlockData?.authenticationContext as objcnames.classes.LAContext?
        )?.toByteArray() ?: throw KeyLockedException("Unable to unlock key")
        try {
            return SecureByteString(raw)
        } finally {
            raw.secureZero()
        }
    }
}

@OptIn(ExperimentalForeignApi::class)
private class IosSecureRandom : Random() {
    override fun nextBits(bitCount: Int): Int {
        require(bitCount in 0..32) { "bitCount must be between 0 and 32" }
        if (bitCount == 0) return 0
        val bytes = ByteArray(4)
        nextBytes(bytes)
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
        val length = toIndex - fromIndex
        if (length == 0) return array
        array.usePinned { pinned ->
            val status = SecRandomCopyBytes(
                kSecRandomDefault,
                length.toULong(),
                pinned.addressOf(fromIndex)
            )
            check(status == 0) { "SecRandomCopyBytes failed with status $status" }
        }
        return array
    }

    override fun nextBytes(array: ByteArray): ByteArray =
        nextBytes(array, 0, array.size)

    override fun nextBytes(size: Int): ByteArray =
        nextBytes(ByteArray(size))

    override fun nextInt(): Int {
        val bytes = ByteArray(4)
        nextBytes(bytes)
        return (bytes[0].toInt() and 0xFF shl 24) or
                (bytes[1].toInt() and 0xFF shl 16) or
                (bytes[2].toInt() and 0xFF shl 8) or
                (bytes[3].toInt() and 0xFF)
    }

    override fun nextLong(): Long {
        val bytes = ByteArray(8)
        nextBytes(bytes)
        var result = 0L
        for (b in bytes) {
            result = (result shl 8) or (b.toLong() and 0xFF)
        }
        return result
    }
}

