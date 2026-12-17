@file:OptIn(ExperimentalWasmJsInterop::class)

package org.multipaz.crypto

import kotlin.math.min
import kotlin.random.Random
import js.array.jsArrayOf
import js.buffer.toByteArray
import js.objects.unsafeJso
import js.promise.Promise
import js.promise.await
import js.typedarrays.Uint8Array
import js.typedarrays.toUint8Array
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.isEmpty
import org.multipaz.util.fromBase64UrlBytes
import org.multipaz.util.toBase64Url
import org.multipaz.util.toBase64UrlBytes
import org.multipaz.util.toBufferSource
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import web.crypto.AesCbcParams
import web.crypto.AesGcmParams
import web.crypto.CryptoKey
import web.crypto.CryptoKeyPair
import web.crypto.EcKeyGenParams
import web.crypto.EcKeyImportParams
import web.crypto.EcdhKeyDeriveParams
import web.crypto.EcdsaParams
import web.crypto.HmacImportParams
import web.crypto.JsonWebKey
import web.crypto.KeyFormat
import web.crypto.KeyUsage
import web.crypto.RsaHashedImportParams
import web.crypto.crypto
import web.crypto.decrypt
import web.crypto.deriveBits
import web.crypto.digest
import web.crypto.encrypt
import web.crypto.exportKey
import web.crypto.generateKey
import web.crypto.importKey
import web.crypto.jwk
import web.crypto.raw
import web.crypto.sign
import web.crypto.spki
import web.crypto.verify
import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny
import kotlin.js.JsException
import kotlin.js.JsString
import kotlin.js.js
import kotlin.js.toJsString
import kotlin.js.unsafeCast

/**
 * WebCrypto key derivation parameters for X25519/X448 ECDH key agreement (`deriveBits`).
 *
 * @property public peer public [CryptoKey] for key agreement.
 */
external interface XdhKeyDeriveParams : web.crypto.Algorithm {
    override var name: String
    var public: CryptoKey
}

/**
 * WebCrypto key generation parameters for RSA-based algorithms with a specified digest.
 *
 * @property modulusLength RSA modulus length in bits.
 * @property publicExponent RSA public exponent bytes (typically `65537`).
 * @property hash digest algorithm identifier or descriptor.
 */
@OptIn(ExperimentalWasmJsInterop::class)
external interface RsaHashedKeyGenParams : web.crypto.Algorithm {
    override var name: String
    var modulusLength: Int
    var publicExponent: Uint8Array<*>
    var hash: JsAny
}

/**
 * WebCrypto signing/verification parameters for RSA-PSS.
 *
 * @property saltLength length of the random salt in bytes.
 */
@OptIn(ExperimentalWasmJsInterop::class)
external interface RsaPssParams : web.crypto.Algorithm {
    override var name: String
    var saltLength: Int
}

/**
 * WebCrypto algorithm parameters carrying a domain-separation `context` buffer (e.g. Ed25519ctx).
 *
 * @property context context byte buffer passed to the WebCrypto operation.
 */
@OptIn(ExperimentalWasmJsInterop::class)
external interface ContextParams : web.crypto.Algorithm {
    override var name: String
    var context: js.buffer.BufferSource
}

/**
 * WebCrypto AEAD parameters for ChaCha20-Poly1305 encryption and decryption.
 *
 * @property iv 96-bit initialization vector / nonce buffer.
 * @property additionalData optional additional authenticated data buffer.
 */
@OptIn(ExperimentalWasmJsInterop::class)
external interface ChaCha20Poly1305Params : web.crypto.Algorithm {
    override var name: String
    var iv: js.buffer.BufferSource
    var additionalData: js.buffer.BufferSource
}

/**
 * Result returned by WebCrypto `SubtleCrypto.encapsulateBits` containing the shared secret and
 * encapsulated ciphertext.
 *
 * @property sharedKey raw shared secret bytes produced by KEM encapsulation.
 * @property ciphertext encapsulated ciphertext bytes to transmit to the recipient.
 */
@OptIn(ExperimentalWasmJsInterop::class)
external interface EncapsulatedBits : JsAny {
    val sharedKey: js.buffer.ArrayBufferLike
    val ciphertext: js.buffer.ArrayBufferLike
}

@OptIn(ExperimentalWasmJsInterop::class)
private fun subtleEncapsulateBitsAsync(
    subtle: web.crypto.SubtleCrypto,
    algorithm: web.crypto.Algorithm,
    key: CryptoKey
): Promise<EncapsulatedBits> =
    js("subtle.encapsulateBits(algorithm, key)")

@OptIn(ExperimentalWasmJsInterop::class)
private fun subtleDecapsulateBitsAsync(
    subtle: web.crypto.SubtleCrypto,
    algorithm: web.crypto.Algorithm,
    key: CryptoKey,
    ciphertext: js.buffer.BufferSource
): Promise<js.buffer.ArrayBufferLike> =
    js("subtle.decapsulateBits(algorithm, key, ciphertext)")

@OptIn(ExperimentalWasmJsInterop::class)
private fun checkSubtleSupports(operation: JsString, algorithm: JsString): Boolean =
    js("((typeof SubtleCrypto !== 'undefined' && typeof SubtleCrypto.supports === 'function') ? SubtleCrypto.supports(operation, algorithm) : ((typeof crypto !== 'undefined' && typeof crypto.subtle !== 'undefined' && typeof crypto.subtle.supports === 'function') ? crypto.subtle.supports(operation, algorithm) : false))")

@OptIn(ExperimentalWasmJsInterop::class)
private fun hasSubtleSupports(): Boolean =
    js("(typeof SubtleCrypto !== 'undefined' && typeof SubtleCrypto.supports === 'function') || (typeof crypto !== 'undefined' && typeof crypto.subtle !== 'undefined' && typeof crypto.subtle.supports === 'function')")

@OptIn(ExperimentalWasmJsInterop::class)
private fun hasSubtleEncapsulateBits(): Boolean =
    js("typeof crypto !== 'undefined' && typeof crypto.subtle !== 'undefined' && typeof crypto.subtle.encapsulateBits === 'function'")

@OptIn(ExperimentalWasmJsInterop::class)
private fun isOperationSupported(operation: String, algorithm: String): Boolean {
    if (hasSubtleSupports()) {
        try {
            return checkSubtleSupports(operation.toJsString(), algorithm.toJsString())
        } catch (_: Throwable) {
        }
    }
    return hasSubtleEncapsulateBits()
}

@OptIn(ExperimentalWasmJsInterop::class)
private fun EcPublicKey.toJsonWebKey(keyOp: String): JsonWebKey {
    when (this) {
        is EcPublicKeyDoubleCoordinate -> {
            return unsafeJso<JsonWebKey> {
                crv = curve.jwkName
                kty = "EC"
                x = this@toJsonWebKey.x.toBase64Url()
                y = this@toJsonWebKey.y.toBase64Url()
                ext = true
                key_ops = jsArrayOf(keyOp.toJsString())
            }
        }
        is EcPublicKeyOkp -> {
            return unsafeJso<JsonWebKey> {
                crv = curve.jwkName
                kty = "OKP"
                x = this@toJsonWebKey.x.toBase64Url()
                ext = true
                key_ops = jsArrayOf(keyOp.toJsString())
            }
        }
    }
}

private fun EcPrivateKey.toJsonWebKey(keyOp: String): JsonWebKey {
    when (this) {
        is EcPrivateKeyDoubleCoordinate -> {
            return unsafeJso<JsonWebKey> {
                crv = curve.jwkName
                d = this@toJsonWebKey.d.toBase64UrlBytes()
                kty = "EC"
                x = this@toJsonWebKey.x.toBase64Url()
                y = this@toJsonWebKey.y.toBase64Url()
                ext = true
                key_ops = jsArrayOf(keyOp.toJsString())
            }
        }
        is EcPrivateKeyOkp -> {
            return unsafeJso<JsonWebKey> {
                crv = curve.jwkName
                d = this@toJsonWebKey.d.toBase64UrlBytes()
                kty = "OKP"
                x = this@toJsonWebKey.x.toBase64Url()
                ext = true
                key_ops = jsArrayOf(keyOp.toJsString())
            }
        }
    }
}

actual object Crypto {
    // The values of `supportedCurves` and `supportedEncryptionAlgorithms` is currently
    // based on what Chrome supports. Maybe make it based on runtime-detection of what
    // works...

    actual val supportedCurves: Set<EcCurve>
        get() = setOf(
            EcCurve.P256,
            EcCurve.P384,
            EcCurve.P521,
            EcCurve.ED25519,
            EcCurve.X25519,
        )

    @OptIn(ExperimentalWasmJsInterop::class)
    private fun isChaCha20Poly1305Supported(): Boolean {
        if (!hasSubtleSupports()) {
            return false
        }
        return try {
            checkSubtleSupports("encrypt".toJsString(), "ChaCha20-Poly1305".toJsString())
        } catch (_: JsException) {
            false
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            false
        }
    }

    actual val supportedEncryptionAlgorithms: Set<Algorithm>
        get() = buildSet {
            add(Algorithm.A128GCM)
            add(Algorithm.A256GCM)
            add(Algorithm.A128CBC)
            add(Algorithm.A256CBC)
            if (isChaCha20Poly1305Supported()) {
                add(Algorithm.CHACHA20_POLY1305)
            }
        }

    actual val supportedMlDsaAlgorithms: Set<Algorithm>
        get() = setOf(
            Algorithm.ML_DSA_44 to "ML-DSA-44",
            Algorithm.ML_DSA_65 to "ML-DSA-65",
            Algorithm.ML_DSA_87 to "ML-DSA-87"
        ).filter { isOperationSupported("sign", it.second) }
            .map { it.first }
            .toSet()

    actual val supportedMlKemAlgorithms: Set<Algorithm>
        get() = setOf(
            Algorithm.ML_KEM_512 to "ML-KEM-512",
            Algorithm.ML_KEM_768 to "ML-KEM-768",
            Algorithm.ML_KEM_1024 to "ML-KEM-1024"
        ).filter { isOperationSupported("encapsulateBits", it.second) }
            .map { it.first }
            .toSet()

    actual val supportedHybridSigningAlgorithms: Set<Algorithm>
        get() = HybridSigning.supportedAlgorithmsFor(supportedMlDsaAlgorithms, supportedCurves)

    actual val supportedHybridKemAlgorithms: Set<Algorithm>
        get() = HybridKem.supportedAlgorithmsFor(supportedMlKemAlgorithms, supportedCurves)

    internal actual val supportsSeedBackedHybridKem: Boolean = false

    actual val provider: String by lazy {
        "Web Crypto (${window.navigator.userAgent})"
    }

    actual val secureRandom: Random = WebSecureRandom()

    @OptIn(ExperimentalWasmJsInterop::class)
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
            else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
        return try {
            crypto.subtle.digest(algName, message.toBufferSource()).toByteArray()
        } catch (e: JsException) {
            when (algorithm) {
                Algorithm.SHA3_256 -> Sha3.sha3_256(message)
                Algorithm.SHA3_384 -> Sha3.sha3_384(message)
                Algorithm.SHA3_512 -> Sha3.sha3_512(message)
                else -> throw e
            }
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
        val hashAlgName = when (algorithm) {
            Algorithm.HMAC_INSECURE_SHA1 -> "SHA-1"
            Algorithm.HMAC_SHA256 -> "SHA-256"
            Algorithm.HMAC_SHA384 -> "SHA-384"
            Algorithm.HMAC_SHA512 -> "SHA-512"
            else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
        val rawKey = key.data
        val effectiveKey = if (rawKey.isEmpty()) byteArrayOf(0) else rawKey
        val hmacKey = crypto.subtle.importKey(
            format = KeyFormat.Companion.raw,
            keyData = effectiveKey.toBufferSource(),
            algorithm = unsafeJso<HmacImportParams> {
                name = "HMAC"
                hash = hashAlgName.toJsString()
                length = effectiveKey.size*8
            },
            extractable = false,
            keyUsages = jsArrayOf(KeyUsage.sign, KeyUsage.verify)
        )
        val signature = crypto.subtle.sign(
            algorithm = "HMAC",
            key = hmacKey,
            data = message.toBufferSource()
        )
        return signature.toByteArray()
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
        val (webAlgorithm, webImportAlgorithm) = when (algorithm) {
            Algorithm.A128GCM, Algorithm.A192GCM, Algorithm.A256GCM -> {
                val params = unsafeJso<AesGcmParams> {
                    name = "AES-GCM"
                    additionalData = (aad ?: byteArrayOf()).toBufferSource()
                    iv = nonce.toBufferSource()
                    tagLength = 128
                }
                Pair(params, params)
            }
            Algorithm.A128CBC, Algorithm.A192CBC, Algorithm.A256CBC -> {
                val params = unsafeJso<AesCbcParams> {
                    name = "AES-CBC"
                    iv = nonce.toBufferSource()
                }
                Pair(params, params)
            }
            Algorithm.CHACHA20_POLY1305 -> {
                val params = unsafeJso<ChaCha20Poly1305Params> {
                    name = "ChaCha20-Poly1305"
                    additionalData = (aad ?: byteArrayOf()).toBufferSource()
                    iv = nonce.toBufferSource()
                }
                val importParams = unsafeJso<web.crypto.Algorithm> {
                    name = "ChaCha20-Poly1305"
                }
                Pair(params, importParams)
            }
            else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
        val cryptoKey = crypto.subtle.importKey(
            format = KeyFormat.Companion.raw,
            keyData = rawKey.toBufferSource(),
            algorithm = webImportAlgorithm,
            extractable = false,
            keyUsages = jsArrayOf(KeyUsage.encrypt)
        )
        return crypto.subtle.encrypt(
            algorithm = webAlgorithm,
            key = cryptoKey,
            data = messagePlaintext.toBufferSource()
        ).toByteArray()
    }

    actual suspend fun encrypt(
        algorithm: Algorithm,
        key: SecretKey,
        nonce: ByteString,
        messagePlaintext: ByteString,
        aad: ByteString?
    ): ByteString = cryptoEncrypt(algorithm, key, nonce, messagePlaintext, aad)

    @OptIn(ExperimentalWasmJsInterop::class)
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
        val (webAlgorithm, webImportAlgorithm) = when (algorithm) {
            Algorithm.A128GCM, Algorithm.A192GCM, Algorithm.A256GCM -> {
                val params = unsafeJso<AesGcmParams> {
                    name = "AES-GCM"
                    additionalData = (aad ?: byteArrayOf()).toBufferSource()
                    iv = nonce.toBufferSource()
                    tagLength = 128
                }
                Pair(params, params)
            }
            Algorithm.A128CBC, Algorithm.A192CBC, Algorithm.A256CBC -> {
                val params = unsafeJso<AesCbcParams> {
                    name = "AES-CBC"
                    iv = nonce.toBufferSource()
                }
                Pair(params, params)
            }
            Algorithm.CHACHA20_POLY1305 -> {
                val params = unsafeJso<ChaCha20Poly1305Params> {
                    name = "ChaCha20-Poly1305"
                    additionalData = (aad ?: byteArrayOf()).toBufferSource()
                    iv = nonce.toBufferSource()
                }
                val importParams = unsafeJso<web.crypto.Algorithm> {
                    name = "ChaCha20-Poly1305"
                }
                Pair(params, importParams)
            }
            else -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
        val cryptoKey = crypto.subtle.importKey(
            format = KeyFormat.Companion.raw,
            keyData = rawKey.toBufferSource(),
            algorithm = webImportAlgorithm,
            extractable = false,
            keyUsages = jsArrayOf(KeyUsage.decrypt)
        )
        try {
            return crypto.subtle.decrypt(
                algorithm = webAlgorithm,
                key = cryptoKey,
                data = messageCiphertext.toBufferSource()
            ).toByteArray()
        } catch (e : JsException) {
            throw IllegalStateException("Error decrypting", e)
        } catch (e : Exception) {
            if (e is CancellationException) throw e
            throw IllegalStateException("Error decrypting", e)
        }
    }

    actual suspend fun decrypt(
        algorithm: Algorithm,
        key: SecretKey,
        nonce: ByteString,
        messageCiphertext: ByteString,
        aad: ByteString?
    ): ByteString = cryptoDecrypt(algorithm, key, nonce, messageCiphertext, aad)

    @OptIn(ExperimentalWasmJsInterop::class)
    actual suspend fun checkSignature(
        publicKey: EcPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: EcSignature
    ) {
        val digestAlgorithm = validateEcSignatureCheck(publicKey, algorithm, signature)
        when (publicKey.curve) {
            EcCurve.P256,
            EcCurve.P384,
            EcCurve.P521,
            EcCurve.BRAINPOOLP256R1,
            EcCurve.BRAINPOOLP320R1,
            EcCurve.BRAINPOOLP384R1,
            EcCurve.BRAINPOOLP512R1 -> {
                val hashAlgorithmName = when (digestAlgorithm) {
                    Algorithm.SHA256 -> "SHA-256"
                    Algorithm.SHA384 -> "SHA-384"
                    Algorithm.SHA512 -> "SHA-512"
                    else -> throw IllegalArgumentException("Unsupported signature algorithm $algorithm")
                }
                val importedKey = (publicKey as EcPublicKeyDoubleCoordinate)
                    .asUncompressedPointEncoding
                    .withUnsafeByteArray { keyDataArr ->
                        crypto.subtle.importKey(
                            format = KeyFormat.Companion.raw,
                            keyData = keyDataArr.toBufferSource(),
                            algorithm = unsafeJso<EcKeyImportParams> {
                                name = "ECDSA"
                                namedCurve = publicKey.curve.jwkName.toJsString()
                            },
                            extractable = false,
                            keyUsages = jsArrayOf(KeyUsage.verify)
                        )
                    }
                val verified = signature.toCoseEncoded().withUnsafeByteArray { sigArr ->
                    message.withUnsafeByteArray { msgArr ->
                        crypto.subtle.verify(
                            algorithm = unsafeJso<EcdsaParams> {
                                name = "ECDSA"
                                hash = hashAlgorithmName.toJsString()
                            },
                            key = importedKey,
                            signature = sigArr.toBufferSource(),
                            data = msgArr.toBufferSource(),
                        )
                    }
                }
                if (!verified) {
                    throw SignatureVerificationException("Signature verification failed")
                }
            }

            EcCurve.ED448,
            EcCurve.ED25519 -> {
                val importedKey = crypto.subtle.importKey(
                    format = KeyFormat.Companion.jwk,
                    keyData = publicKey.toJsonWebKey("verify"),
                    algorithm = publicKey.curve.jwkName,
                    extractable = false,
                    keyUsages = jsArrayOf(KeyUsage.verify)
                )
                val verified = signature.toCoseEncoded().withUnsafeByteArray { sigArr ->
                    message.withUnsafeByteArray { msgArr ->
                        crypto.subtle.verify(
                            algorithm = publicKey.curve.jwkName,
                            key = importedKey,
                            signature = sigArr.toBufferSource(),
                            data = msgArr.toBufferSource(),
                        )
                    }
                }
                if (!verified) {
                    throw SignatureVerificationException("Signature verification failed")
                }
            }

            EcCurve.X25519,
            EcCurve.X448 -> throw IllegalArgumentException("Unsupported algorithm $algorithm")
        }
    }

    @OptIn(ExperimentalWasmJsInterop::class)
    actual suspend fun checkSignature(
        publicKey: RsaPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: RsaSignature
    ) {
        val (name, hashName, saltLength) = when (algorithm.joseAlgorithmIdentifier) {
            "RS256" -> Triple("RSASSA-PKCS1-v1_5", "SHA-256", 0)
            "RS384" -> Triple("RSASSA-PKCS1-v1_5", "SHA-384", 0)
            "RS512" -> Triple("RSASSA-PKCS1-v1_5", "SHA-512", 0)
            "PS256" -> Triple("RSA-PSS", "SHA-256", 32)
            "PS384" -> Triple("RSA-PSS", "SHA-384", 48)
            "PS512" -> Triple("RSA-PSS", "SHA-512", 64)
            else -> throw IllegalArgumentException("Unsupported RSA algorithm $algorithm")
        }
        val importedKey = publicKey.toSubjectPublicKeyInfo().withUnsafeByteArray { spkiArr ->
            crypto.subtle.importKey(
                format = KeyFormat.Companion.spki,
                keyData = spkiArr.toBufferSource(),
                algorithm = unsafeJso<RsaHashedImportParams> {
                    this.name = name
                    hash = hashName.toJsString()
                },
                extractable = false,
                keyUsages = jsArrayOf(KeyUsage.verify)
            )
        }
        val verificationAlgorithm: web.crypto.Algorithm = if (name == "RSA-PSS") {
            unsafeJso<RsaPssParams> {
                this.name = name
                this.saltLength = saltLength
            }
        } else {
            unsafeJso<web.crypto.Algorithm> {
                this.name = name
            }
        }
        val verified = signature.signature.withUnsafeByteArray { sigArr ->
            message.withUnsafeByteArray { msgArr ->
                crypto.subtle.verify(
                    algorithm = verificationAlgorithm,
                    key = importedKey,
                    signature = sigArr.toBufferSource(),
                    data = msgArr.toBufferSource(),
                )
            }
        }
        if (!verified) {
            throw SignatureVerificationException("Signature verification failed")
        }
    }

    @OptIn(ExperimentalWasmJsInterop::class)
    actual suspend fun checkSignature(
        publicKey: MlDsaPublicKey,
        message: ByteString,
        algorithm: Algorithm,
        signature: MlDsaSignature
    ) {
        checkSignature(publicKey, message, algorithm, signature, ByteString())
    }

    @OptIn(ExperimentalWasmJsInterop::class)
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
        val algName = when (publicKey.algorithm) {
            Algorithm.ML_DSA_44 -> "ML-DSA-44"
            Algorithm.ML_DSA_65 -> "ML-DSA-65"
            Algorithm.ML_DSA_87 -> "ML-DSA-87"
            else -> throw IllegalArgumentException("Unsupported ML-DSA algorithm ${publicKey.algorithm}")
        }
        val importedKey = try {
            publicKey.toSubjectPublicKeyInfo().withUnsafeByteArray { spkiArr ->
                crypto.subtle.importKey(
                    format = KeyFormat.Companion.spki,
                    keyData = spkiArr.toBufferSource(),
                    algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                    extractable = false,
                    keyUsages = jsArrayOf(KeyUsage.verify)
                )
            }
        } catch (_: Throwable) {
            publicKey.encoded.withUnsafeByteArray { rawArr ->
                crypto.subtle.importKey(
                    format = KeyFormat.Companion.raw,
                    keyData = rawArr.toBufferSource(),
                    algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                    extractable = false,
                    keyUsages = jsArrayOf(KeyUsage.verify)
                )
            }
        }
        val verified = signature.signature.withUnsafeByteArray { sigArr ->
            message.withUnsafeByteArray { msgArr ->
                context.withUnsafeByteArray { ctxArr ->
                    val verifyAlgorithm: web.crypto.Algorithm = if (context.isEmpty()) {
                        unsafeJso<web.crypto.Algorithm> { this.name = algName }
                    } else {
                        unsafeJso<ContextParams> {
                            this.name = algName
                            this.context = ctxArr.toBufferSource()
                        }
                    }
                    crypto.subtle.verify(
                        algorithm = verifyAlgorithm,
                        key = importedKey,
                        signature = sigArr.toBufferSource(),
                        data = msgArr.toBufferSource()
                    )
                }
            }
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

    @OptIn(ExperimentalWasmJsInterop::class)
    actual suspend fun createEcPrivateKey(curve: EcCurve): EcPrivateKey {
        when (curve) {
            EcCurve.P256,
            EcCurve.P384,
            EcCurve.P521,
            EcCurve.BRAINPOOLP256R1,
            EcCurve.BRAINPOOLP320R1,
            EcCurve.BRAINPOOLP384R1,
            EcCurve.BRAINPOOLP512R1 -> {
                val key = crypto.subtle.generateKey(
                    algorithm = unsafeJso<EcKeyGenParams> {
                        name = "ECDSA"
                        namedCurve = curve.jwkName.toJsString()
                    },
                    extractable = true,
                    keyUsages = jsArrayOf(KeyUsage.sign, KeyUsage.verify)
                )
                val publicKeyUncompressedPointEncoding = crypto.subtle.exportKey(
                    format = KeyFormat.Companion.raw,
                    key = key.publicKey
                ).toByteArray()
                val privateKeyJwk = crypto.subtle.exportKey(
                    format = KeyFormat.Companion.jwk,
                    key = key.privateKey
                )
                val publicKey = EcPublicKeyDoubleCoordinate.fromUncompressedPointEncoding(
                    curve = curve,
                    encoded = publicKeyUncompressedPointEncoding.wrapAsByteStringUnsafe()
                )
                return EcPrivateKeyDoubleCoordinate(
                    curve = curve,
                    d = privateKeyJwk.d!!.fromBase64UrlBytes(),
                    x = publicKey.x,
                    y = publicKey.y
                )
            }
            EcCurve.ED448,
            EcCurve.ED25519 -> {
                val key = crypto.subtle.generateKey(
                    algorithm = curve.jwkName,
                    extractable = true,
                    keyUsages = jsArrayOf(KeyUsage.sign, KeyUsage.verify)
                ).unsafeCast<CryptoKeyPair>()
                val x = crypto.subtle.exportKey(
                    format = KeyFormat.Companion.raw,
                    key = key.publicKey
                ).toByteArray()
                val privateKeyJwk = crypto.subtle.exportKey(
                    format = KeyFormat.Companion.jwk,
                    key = key.privateKey
                )
                return EcPrivateKeyOkp(
                    curve = curve,
                    d = privateKeyJwk.d!!.fromBase64UrlBytes(),
                    x = x.wrapAsByteStringUnsafe(),
                )
            }
            EcCurve.X25519,
            EcCurve.X448 -> {
                val key = crypto.subtle.generateKey(
                    algorithm = curve.jwkName,
                    extractable = true,
                    keyUsages = jsArrayOf(KeyUsage.deriveBits)
                ).unsafeCast<CryptoKeyPair>()
                val x = crypto.subtle.exportKey(
                    format = KeyFormat.Companion.raw,
                    key = key.publicKey
                ).toByteArray()
                val privateKeyJwk = crypto.subtle.exportKey(
                    format = KeyFormat.Companion.jwk,
                    key = key.privateKey
                )
                return EcPrivateKeyOkp(
                    curve = curve,
                    d = privateKeyJwk.d!!.fromBase64UrlBytes(),
                    x = x.wrapAsByteStringUnsafe(),
                )
            }
        }
    }

    @OptIn(ExperimentalWasmJsInterop::class)
    actual suspend fun createRsaPrivateKey(keySizeBits: Int): RsaPrivateKey {
        val key = crypto.subtle.generateKey(
            algorithm = unsafeJso<RsaHashedKeyGenParams> {
                name = "RSASSA-PKCS1-v1_5"
                modulusLength = keySizeBits
                publicExponent = byteArrayOf(1, 0, 1).toUint8Array()
                hash = "SHA-256".toJsString()
            },
            extractable = true,
            keyUsages = jsArrayOf(KeyUsage.sign, KeyUsage.verify)
        ).unsafeCast<CryptoKeyPair>()
        val pkcs8Bytes = crypto.subtle.exportKey(
            format = "pkcs8".toJsString().unsafeCast<KeyFormat>(),
            key = key.privateKey
        ).unsafeCast<js.buffer.ArrayBufferLike>().toByteArray()
        return try {
            val spkiBytes = crypto.subtle.exportKey(
                format = KeyFormat.Companion.spki,
                key = key.publicKey
            ).toByteArray()
            val pubKey = RsaPublicKey.fromSubjectPublicKeyInfo(spkiBytes.wrapAsByteStringUnsafe())
            RsaPrivateKey.fromPrivateKeyInfo(pkcs8Bytes, pubKey)
        } finally {
            pkcs8Bytes.secureZero()
        }
    }

    @OptIn(ExperimentalWasmJsInterop::class)
    actual suspend fun createMlDsaPrivateKey(
        algorithm: Algorithm
    ): MlDsaPrivateKey {
        val algName = when (algorithm) {
            Algorithm.ML_DSA_44 -> "ML-DSA-44"
            Algorithm.ML_DSA_65 -> "ML-DSA-65"
            Algorithm.ML_DSA_87 -> "ML-DSA-87"
            else -> throw IllegalArgumentException("Unsupported ML-DSA algorithm $algorithm")
        }
        val key = crypto.subtle.generateKey(
            algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
            extractable = true,
            keyUsages = jsArrayOf(KeyUsage.sign, KeyUsage.verify)
        ).unsafeCast<CryptoKeyPair>()
        val pubKey = try {
            val spkiBytes = crypto.subtle.exportKey(
                format = KeyFormat.Companion.spki,
                key = key.publicKey
            ).toByteArray()
            MlDsaPublicKey.fromSubjectPublicKeyInfo(spkiBytes.wrapAsByteStringUnsafe())
        } catch (_: Throwable) {
            val rawBytes = crypto.subtle.exportKey(
                format = KeyFormat.Companion.raw,
                key = key.publicKey
            ).toByteArray()
            MlDsaPublicKey(algorithm, ByteString(rawBytes))
        }
        val privKey = try {
            val pkcs8Bytes = crypto.subtle.exportKey(
                format = "pkcs8".toJsString().unsafeCast<KeyFormat>(),
                key = key.privateKey
            ).unsafeCast<js.buffer.ArrayBufferLike>().toByteArray()
            try {
                MlDsaPrivateKey.fromPrivateKeyInfo(pkcs8Bytes, pubKey)
            } finally {
                pkcs8Bytes.secureZero()
            }
        } catch (_: Throwable) {
            try {
                val rawSeedBytes = crypto.subtle.exportKey(
                    format = "raw-seed".toJsString().unsafeCast<KeyFormat>(),
                    key = key.privateKey
                ).toByteArray()
                try {
                    MlDsaPrivateKey(algorithm, rawSeedBytes, pubKey)
                } finally {
                    rawSeedBytes.secureZero()
                }
            } catch (_: Throwable) {
                val rawBytes = crypto.subtle.exportKey(
                    format = KeyFormat.Companion.raw,
                    key = key.privateKey
                ).toByteArray()
                try {
                    MlDsaPrivateKey(algorithm, rawBytes, pubKey)
                } finally {
                    rawBytes.secureZero()
                }
            }
        }
        return privKey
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
        return HybridKem.createPrivateKeyFromComponents(algorithm)
    }

    @OptIn(ExperimentalWasmJsInterop::class)
    actual suspend fun createMlKemPrivateKey(
        algorithm: Algorithm
    ): MlKemPrivateKey {
        val algName = when (algorithm) {
            Algorithm.ML_KEM_512 -> "ML-KEM-512"
            Algorithm.ML_KEM_768 -> "ML-KEM-768"
            Algorithm.ML_KEM_1024 -> "ML-KEM-1024"
            else -> throw IllegalArgumentException("Unsupported ML-KEM algorithm $algorithm")
        }
        val encUsage = "encapsulateBits".toJsString().unsafeCast<KeyUsage>()
        val decUsage = "decapsulateBits".toJsString().unsafeCast<KeyUsage>()
        val key = try {
            crypto.subtle.generateKey(
                algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                extractable = true,
                keyUsages = jsArrayOf(encUsage, decUsage)
            ).unsafeCast<CryptoKeyPair>()
        } catch (_: Throwable) {
            val encKeyUsage = "encapsulateKey".toJsString().unsafeCast<KeyUsage>()
            val decKeyUsage = "decapsulateKey".toJsString().unsafeCast<KeyUsage>()
            crypto.subtle.generateKey(
                algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                extractable = true,
                keyUsages = jsArrayOf(encKeyUsage, decKeyUsage)
            ).unsafeCast<CryptoKeyPair>()
        }
        val pubKey = try {
            val spkiBytes = crypto.subtle.exportKey(
                format = KeyFormat.Companion.spki,
                key = key.publicKey
            ).toByteArray()
            MlKemPublicKey.fromSubjectPublicKeyInfo(spkiBytes.wrapAsByteStringUnsafe())
        } catch (_: Throwable) {
            val rawBytes = crypto.subtle.exportKey(
                format = KeyFormat.Companion.raw,
                key = key.publicKey
            ).toByteArray()
            MlKemPublicKey(algorithm, ByteString(rawBytes))
        }
        val privKey = try {
            val pkcs8Bytes = crypto.subtle.exportKey(
                format = "pkcs8".toJsString().unsafeCast<KeyFormat>(),
                key = key.privateKey
            ).unsafeCast<js.buffer.ArrayBufferLike>().toByteArray()
            try {
                MlKemPrivateKey.fromPrivateKeyInfo(pkcs8Bytes, pubKey)
            } finally {
                pkcs8Bytes.secureZero()
            }
        } catch (_: Throwable) {
            val rawBytes = crypto.subtle.exportKey(
                format = KeyFormat.Companion.raw,
                key = key.privateKey
            ).toByteArray()
            try {
                MlKemPrivateKey(algorithm, rawBytes, pubKey)
            } finally {
                rawBytes.secureZero()
            }
        }
        return privKey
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
        val signature = when (key.curve) {
            EcCurve.P256,
            EcCurve.P384,
            EcCurve.P521,
            EcCurve.BRAINPOOLP256R1,
            EcCurve.BRAINPOOLP320R1,
            EcCurve.BRAINPOOLP384R1,
            EcCurve.BRAINPOOLP512R1 -> {
                val hashAlgorithmName = when (digestAlgorithm) {
                    Algorithm.SHA256 -> "SHA-256"
                    Algorithm.SHA384 -> "SHA-384"
                    Algorithm.SHA512 -> "SHA-512"
                    else -> throw IllegalArgumentException("Unsupported signature algorithm $signatureAlgorithm")
                }
                val importedKey = crypto.subtle.importKey(
                    format = KeyFormat.Companion.jwk,
                    keyData = key.toJsonWebKey("sign"),
                    algorithm = unsafeJso<EcKeyImportParams> {
                        name = "ECDSA"
                        namedCurve = key.curve.jwkName.toJsString()
                    },
                    extractable = false,
                    keyUsages = jsArrayOf(KeyUsage.sign)
                )
                message.withUnsafeByteArray { msgArr ->
                    crypto.subtle.sign(
                        algorithm = unsafeJso<EcdsaParams> {
                            name = "ECDSA"
                            hash = hashAlgorithmName.toJsString()
                        },
                        key = importedKey,
                        data = msgArr.toBufferSource(),
                    ).toByteArray()
                }
            }
            EcCurve.ED448,
            EcCurve.ED25519 -> {
                val importedKey = crypto.subtle.importKey(
                    format = KeyFormat.Companion.jwk,
                    keyData = key.toJsonWebKey("sign"),
                    algorithm = key.curve.jwkName,
                    extractable = false,
                    keyUsages = jsArrayOf(KeyUsage.sign)
                )
                message.withUnsafeByteArray { msgArr ->
                    crypto.subtle.sign(
                        algorithm = key.curve.jwkName,
                        key = importedKey,
                        data = msgArr.toBufferSource(),
                    ).toByteArray()
                }
            }
            EcCurve.X25519,
            EcCurve.X448 -> {
                throw IllegalStateException("Key with curve ${key.curve} does not support signing")
            }
        }
        val len = signature.size
        return EcSignature(
            r = ByteString(signature, 0, len / 2),
            s = ByteString(signature, len / 2, len)
        )
    }

    @OptIn(ExperimentalWasmJsInterop::class)
    actual suspend fun sign(
        key: RsaPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): RsaSignature {
        val (name, hashName, saltLength) = when (signatureAlgorithm.joseAlgorithmIdentifier) {
            "RS256" -> Triple("RSASSA-PKCS1-v1_5", "SHA-256", 0)
            "RS384" -> Triple("RSASSA-PKCS1-v1_5", "SHA-384", 0)
            "RS512" -> Triple("RSASSA-PKCS1-v1_5", "SHA-512", 0)
            "PS256" -> Triple("RSA-PSS", "SHA-256", 32)
            "PS384" -> Triple("RSA-PSS", "SHA-384", 48)
            "PS512" -> Triple("RSA-PSS", "SHA-512", 64)
            else -> throw IllegalArgumentException("Unsupported RSA signing algorithm $signatureAlgorithm")
        }
        val pkcs8 = key.toPrivateKeyInfo()
        val importedKey = try {
            crypto.subtle.importKey(
                format = "pkcs8".toJsString().unsafeCast<KeyFormat>(),
                keyData = pkcs8.toBufferSource(),
                algorithm = unsafeJso<RsaHashedImportParams> {
                    this.name = name
                    hash = hashName.toJsString()
                },
                extractable = false,
                keyUsages = jsArrayOf(KeyUsage.sign)
            )
        } finally {
            pkcs8.secureZero()
        }
        val signingAlgorithm: web.crypto.Algorithm = if (name == "RSA-PSS") {
            unsafeJso<RsaPssParams> {
                this.name = name
                this.saltLength = saltLength
            }
        } else {
            unsafeJso<web.crypto.Algorithm> {
                this.name = name
            }
        }
        return RsaSignature(
            message.withUnsafeByteArray { msgArr ->
                crypto.subtle.sign(
                    algorithm = signingAlgorithm,
                    key = importedKey,
                    data = msgArr.toBufferSource()
                ).toByteArray().wrapAsByteStringUnsafe()
            }
        )
    }

    @OptIn(ExperimentalWasmJsInterop::class)
    actual suspend fun sign(
        key: MlDsaPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): MlDsaSignature {
        return sign(key, signatureAlgorithm, message, ByteString())
    }

    @OptIn(ExperimentalWasmJsInterop::class)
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
            Algorithm.ML_DSA_44 -> "ML-DSA-44"
            Algorithm.ML_DSA_65 -> "ML-DSA-65"
            Algorithm.ML_DSA_87 -> "ML-DSA-87"
            else -> throw IllegalArgumentException("Unsupported ML-DSA algorithm ${key.algorithm}")
        }
        val importedKey = try {
            val pkcs8 = key.toPkcs8()
            try {
                crypto.subtle.importKey(
                    format = "pkcs8".toJsString().unsafeCast<KeyFormat>(),
                    keyData = pkcs8.toBufferSource(),
                    algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                    extractable = false,
                    keyUsages = jsArrayOf(KeyUsage.sign)
                )
            } finally {
                pkcs8.secureZero()
            }
        } catch (_: Throwable) {
            try {
                crypto.subtle.importKey(
                    format = "raw-seed".toJsString().unsafeCast<KeyFormat>(),
                    keyData = key.encodedKeyMaterial.toBufferSource(),
                    algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                    extractable = false,
                    keyUsages = jsArrayOf(KeyUsage.sign)
                )
            } catch (_: Throwable) {
                crypto.subtle.importKey(
                    format = KeyFormat.Companion.raw,
                    keyData = key.encodedKeyMaterial.toBufferSource(),
                    algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                    extractable = false,
                    keyUsages = jsArrayOf(KeyUsage.sign)
                )
            }
        }
        val sig = message.withUnsafeByteArray { msgArr ->
            context.withUnsafeByteArray { ctxArr ->
                val signAlgorithm: web.crypto.Algorithm = if (context.isEmpty()) {
                    unsafeJso<web.crypto.Algorithm> { this.name = algName }
                } else {
                    unsafeJso<ContextParams> {
                        this.name = algName
                        this.context = ctxArr.toBufferSource()
                    }
                }
                crypto.subtle.sign(
                    algorithm = signAlgorithm,
                    key = importedKey,
                    data = msgArr.toBufferSource()
                ).toByteArray()
            }
        }
        return MlDsaSignature(sig.wrapAsByteStringUnsafe())
    }

    actual suspend fun sign(
        key: HybridPrivateKey,
        signatureAlgorithm: Algorithm,
        message: ByteString
    ): HybridSignature {
        return HybridSigning.sign(key, signatureAlgorithm, message)
    }

    @OptIn(ExperimentalWasmJsInterop::class)
    actual suspend fun kemEncapsulate(
        recipientPublicKey: MlKemPublicKey
    ): KemResult {
        val algName = when (recipientPublicKey.algorithm) {
            Algorithm.ML_KEM_512 -> "ML-KEM-512"
            Algorithm.ML_KEM_768 -> "ML-KEM-768"
            Algorithm.ML_KEM_1024 -> "ML-KEM-1024"
            else -> throw IllegalArgumentException("Unsupported ML-KEM algorithm ${recipientPublicKey.algorithm}")
        }
        val encUsage = "encapsulateBits".toJsString().unsafeCast<KeyUsage>()
        val importedKey = try {
            recipientPublicKey.toSubjectPublicKeyInfo().withUnsafeByteArray { spkiArr ->
                crypto.subtle.importKey(
                    format = KeyFormat.Companion.spki,
                    keyData = spkiArr.toBufferSource(),
                    algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                    extractable = false,
                    keyUsages = jsArrayOf(encUsage)
                )
            }
        } catch (_: Throwable) {
            try {
                recipientPublicKey.encoded.withUnsafeByteArray { rawArr ->
                    crypto.subtle.importKey(
                        format = KeyFormat.Companion.raw,
                        keyData = rawArr.toBufferSource(),
                        algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                        extractable = false,
                        keyUsages = jsArrayOf(encUsage)
                    )
                }
            } catch (_: Throwable) {
                val encKeyUsage = "encapsulateKey".toJsString().unsafeCast<KeyUsage>()
                try {
                    recipientPublicKey.toSubjectPublicKeyInfo().withUnsafeByteArray { spkiArr ->
                        crypto.subtle.importKey(
                            format = KeyFormat.Companion.spki,
                            keyData = spkiArr.toBufferSource(),
                            algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                            extractable = false,
                            keyUsages = jsArrayOf(encKeyUsage)
                        )
                    }
                } catch (_: Throwable) {
                    recipientPublicKey.encoded.withUnsafeByteArray { rawArr ->
                        crypto.subtle.importKey(
                            format = KeyFormat.Companion.raw,
                            keyData = rawArr.toBufferSource(),
                            algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                            extractable = false,
                            keyUsages = jsArrayOf(encKeyUsage)
                        )
                    }
                }
            }
        }
        val alg = unsafeJso<web.crypto.Algorithm> { this.name = algName }
        val encapBits = subtleEncapsulateBitsAsync(crypto.subtle, alg, importedKey).await()
        val sharedSecretBytes = encapBits.sharedKey.toByteArray()
        val sharedSecret = SecureByteString(sharedSecretBytes)
        sharedSecretBytes.secureZero()
        return KemResult(
            sharedSecret = sharedSecret,
            ciphertext = encapBits.ciphertext.toByteArray().wrapAsByteStringUnsafe()
        )
    }

    @OptIn(ExperimentalWasmJsInterop::class)
    actual suspend fun kemDecapsulate(
        key: MlKemPrivateKey,
        ciphertext: ByteString
    ): SecureByteString {
        val algName = when (key.algorithm) {
            Algorithm.ML_KEM_512 -> "ML-KEM-512"
            Algorithm.ML_KEM_768 -> "ML-KEM-768"
            Algorithm.ML_KEM_1024 -> "ML-KEM-1024"
            else -> throw IllegalArgumentException("Unsupported ML-KEM algorithm ${key.algorithm}")
        }
        val decUsage = "decapsulateBits".toJsString().unsafeCast<KeyUsage>()
        val pkcs8 = key.toPkcs8()
        val importedKey = try {
            try {
                crypto.subtle.importKey(
                    format = "pkcs8".toJsString().unsafeCast<KeyFormat>(),
                    keyData = pkcs8.toBufferSource(),
                    algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                    extractable = false,
                    keyUsages = jsArrayOf(decUsage)
                )
            } catch (_: Throwable) {
                try {
                    crypto.subtle.importKey(
                        format = KeyFormat.Companion.raw,
                        keyData = key.encodedKeyMaterial.toBufferSource(),
                        algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                        extractable = false,
                        keyUsages = jsArrayOf(decUsage)
                    )
                } catch (_: Throwable) {
                    val decKeyUsage = "decapsulateKey".toJsString().unsafeCast<KeyUsage>()
                    try {
                        crypto.subtle.importKey(
                            format = "pkcs8".toJsString().unsafeCast<KeyFormat>(),
                            keyData = pkcs8.toBufferSource(),
                            algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                            extractable = false,
                            keyUsages = jsArrayOf(decKeyUsage)
                        )
                    } catch (_: Throwable) {
                        crypto.subtle.importKey(
                            format = KeyFormat.Companion.raw,
                            keyData = key.encodedKeyMaterial.toBufferSource(),
                            algorithm = unsafeJso<web.crypto.Algorithm> { this.name = algName },
                            extractable = false,
                            keyUsages = jsArrayOf(decKeyUsage)
                        )
                    }
                }
            }
        } finally {
            pkcs8.secureZero()
        }
        val alg = unsafeJso<web.crypto.Algorithm> { this.name = algName }
        val sharedKeyBuf = ciphertext.withUnsafeByteArray { ctArr ->
            subtleDecapsulateBitsAsync(crypto.subtle, alg, importedKey, ctArr.toBufferSource()).await()
        }
        val sharedKeyBytes = sharedKeyBuf.toByteArray()
        val sharedSecret = SecureByteString(sharedKeyBytes)
        sharedKeyBytes.secureZero()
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
        throw UnsupportedOperationException("Deriving ML-KEM key from seed is not supported on Web")
    }

    internal actual suspend fun createEcPrivateKeyFromScalar(
        curve: EcCurve,
        scalar: ByteArray
    ): EcPrivateKey {
        throw UnsupportedOperationException("Deriving EC key from scalar is not supported on Web")
    }

    internal actual suspend fun kemEncapsulateDerand(
        recipientPublicKey: MlKemPublicKey,
        randomness: ByteArray
    ): KemResult {
        throw UnsupportedOperationException("Derandomized ML-KEM encapsulation is not supported on Web")
    }

    actual suspend fun keyAgreement(
        key: EcPrivateKey,
        otherKey: EcPublicKey
    ): SecureByteString {
        require(otherKey.curve == key.curve) { "Other key for ECDH is not ${key.curve.name}" }
        val secretBytes = when (key.curve) {
            EcCurve.P256,
            EcCurve.P384,
            EcCurve.P521,
            EcCurve.BRAINPOOLP256R1,
            EcCurve.BRAINPOOLP320R1,
            EcCurve.BRAINPOOLP384R1,
            EcCurve.BRAINPOOLP512R1 -> {
                validateEcPublicKey(otherKey)
                try {
                    val importedKey = crypto.subtle.importKey(
                        format = KeyFormat.Companion.jwk,
                        keyData = key.toJsonWebKey("deriveBits"),
                        algorithm = unsafeJso<EcKeyImportParams> {
                            name = "ECDH"
                            namedCurve = key.curve.jwkName.toJsString()
                        },
                        extractable = false,
                        keyUsages = jsArrayOf(KeyUsage.deriveBits)
                    )
                    val importedOtherKey = (otherKey as EcPublicKeyDoubleCoordinate)
                        .asUncompressedPointEncoding
                        .withUnsafeByteArray { keyDataArr ->
                            crypto.subtle.importKey(
                                format = KeyFormat.Companion.raw,
                                keyData = keyDataArr.toBufferSource(),
                                algorithm = unsafeJso<EcKeyImportParams> {
                                    name = "ECDH"
                                    namedCurve = otherKey.curve.jwkName.toJsString()
                                },
                                extractable = false,
                                keyUsages = jsArrayOf()
                            )
                        }
                    crypto.subtle.deriveBits(
                        algorithm = unsafeJso<EcdhKeyDeriveParams> {
                            name = "ECDH"
                            public = importedOtherKey
                        },
                        baseKey = importedKey
                    ).toByteArray()
                } catch (e: JsException) {
                    throw IllegalArgumentException("Key agreement failed for ${key.curve.name}", e)
                }
            }
            EcCurve.X448,
            EcCurve.X25519 -> {
                validateEcPublicKey(otherKey)
                val foo = try {
                    val importedKey = crypto.subtle.importKey(
                        format = KeyFormat.Companion.jwk,
                        keyData = key.toJsonWebKey("deriveBits"),
                        algorithm = key.curve.jwkName,
                        extractable = false,
                        keyUsages = jsArrayOf(KeyUsage.deriveBits)
                    )
                    val importedOtherKey = crypto.subtle.importKey(
                        format = KeyFormat.Companion.jwk,
                        keyData = otherKey.toJsonWebKey("deriveBits"),
                        algorithm = otherKey.curve.jwkName,
                        extractable = false,
                        keyUsages = jsArrayOf()
                    )
                    crypto.subtle.deriveBits(
                        algorithm = unsafeJso<XdhKeyDeriveParams> {
                            name = key.curve.jwkName
                            public = importedOtherKey
                        },
                        baseKey = importedKey
                    ).toByteArray()
                } catch (e: JsException) {
                    throw IllegalArgumentException("Key agreement failed for ${key.curve.name}", e)
                }
                if (foo.all { it == 0.toByte() }) {
                    foo.secureZero()
                    throw IllegalArgumentException("${key.curve.name} key agreement produced all-zero shared secret")
                }
                foo
            }
            EcCurve.ED448,
            EcCurve.ED25519 -> {
                throw IllegalStateException("Key with curve ${key.curve} does not support key-agreement")
            }
        }
        val sharedSecret = SecureByteString(secretBytes)
        secretBytes.secureZero()
        return sharedSecret
    }
}

private class WebSecureRandom : Random() {
    companion object {
        private const val MAX_CHUNK_SIZE = 65536
    }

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
        var offset = fromIndex
        while (offset < toIndex) {
            val chunkSize = min(toIndex - offset, MAX_CHUNK_SIZE)
            val temp = ByteArray(chunkSize)
            val uint8Array = temp.toUint8Array()
            crypto.getRandomValues(uint8Array)
            val chunkBytes = uint8Array.buffer.toByteArray()
            chunkBytes.copyInto(array, destinationOffset = offset)
            offset += chunkSize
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

