package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.multipaz.securearea.KeyInvalidatedException
import org.multipaz.securearea.KeyLockedException
import org.multipaz.util.appendInt32
import org.multipaz.util.appendInt64
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.deflate
import org.multipaz.util.fromBase64Url
import org.multipaz.util.inflate
import org.multipaz.util.toBase64Url
import kotlin.coroutines.cancellation.CancellationException
import kotlin.math.ceil
import kotlin.random.Random

/**
 * JSON Web Encryption (JWE) support routines.
 */
object JsonWebEncryption {
    /**
     * Default maximum allowed size in bytes for a decompressed JWE payload when the `zip`
     * protected header parameter is present (2 MiB).
     */
    const val DEFAULT_MAX_DECOMPRESSED_SIZE: Int = 2 * 1024 * 1024

    private data class EncAlgSpec(
        val keyDataLenBits: Int,
        val ivLenBytes: Int,
        val tagLenBytes: Int,
        val isGcm: Boolean,
        val cipherAlg: Algorithm,
        val hmacAlg: Algorithm? = null,
    )

    private val encAlgPreferenceOrder: List<Algorithm> = listOf(
        Algorithm.A256GCM,
        Algorithm.A192GCM,
        Algorithm.A128GCM,
        Algorithm.A256CBC_HS512,
        Algorithm.A192CBC_HS384,
        Algorithm.A128CBC_HS256,
    )

    private fun specForEncAlg(encAlg: Algorithm): EncAlgSpec = when (encAlg) {
        Algorithm.A128GCM -> EncAlgSpec(
            keyDataLenBits = 128,
            ivLenBytes = 12,
            tagLenBytes = 16,
            isGcm = true,
            cipherAlg = Algorithm.A128GCM,
        )
        Algorithm.A192GCM -> EncAlgSpec(
            keyDataLenBits = 192,
            ivLenBytes = 12,
            tagLenBytes = 16,
            isGcm = true,
            cipherAlg = Algorithm.A192GCM,
        )
        Algorithm.A256GCM -> EncAlgSpec(
            keyDataLenBits = 256,
            ivLenBytes = 12,
            tagLenBytes = 16,
            isGcm = true,
            cipherAlg = Algorithm.A256GCM,
        )
        Algorithm.A128CBC_HS256 -> EncAlgSpec(
            keyDataLenBits = 256,
            ivLenBytes = 16,
            tagLenBytes = 16,
            isGcm = false,
            cipherAlg = Algorithm.A128CBC,
            hmacAlg = Algorithm.HMAC_SHA256,
        )
        Algorithm.A192CBC_HS384 -> EncAlgSpec(
            keyDataLenBits = 384,
            ivLenBytes = 16,
            tagLenBytes = 24,
            isGcm = false,
            cipherAlg = Algorithm.A192CBC,
            hmacAlg = Algorithm.HMAC_SHA384,
        )
        Algorithm.A256CBC_HS512 -> EncAlgSpec(
            keyDataLenBits = 512,
            ivLenBytes = 16,
            tagLenBytes = 32,
            isGcm = false,
            cipherAlg = Algorithm.A256CBC,
            hmacAlg = Algorithm.HMAC_SHA512,
        )
        else -> throw IllegalArgumentException("encAlg $encAlg not supported")
    }

    /**
     * Returns the JWE `enc` content encryption algorithms supported on this platform in preference order.
     */
    fun supportedEncAlgorithms(): List<Algorithm> {
        val supportedCiphers = Crypto.supportedEncryptionAlgorithms
        return encAlgPreferenceOrder.filter { specForEncAlg(it).cipherAlg in supportedCiphers }
    }

    private fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) {
            return false
        }
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    /**
     * Encrypts a claim set using ECDH-ES.
     *
     * Reference: [RFC 7518 Section 4.6 Key Agreement with Elliptic Curve Diffie-Hellman Ephemeral Static (ECDH-ES)](https://datatracker.ietf.org/doc/html/rfc7518#section-4.6)
     *
     * @param claimsSet the claims set to encrypt.
     * @param recipientPublicKey the public key to encrypt to.
     * @param encAlg the encryption algorithm, one of [Algorithm.A128GCM], [Algorithm.A192GCM],
     *   [Algorithm.A256GCM], [Algorithm.A128CBC_HS256], [Algorithm.A192CBC_HS384], or
     *   [Algorithm.A256CBC_HS512].
     * @param apu agreement PartyUInfo (apu) parameter or `null`.
     * @param apv agreement PartyVInfo (apv) parameter or `null`.
     * @param random the [Random] used to generate a nonce.
     * @param kid if not `null`, this will be included as the value for the `kid` parameter in the header.
     * @param compressionLevel The compression level (`1..9`) to use for DEFLATE compression or `null` to not compress.
     * @return the compact serialization of the JWE.
     * @throws IllegalArgumentException if the encryption algorithm or compression level is not supported.
     */
    @Throws(
        IllegalArgumentException::class,
        CancellationException::class
    )
    suspend fun encrypt(
        claimsSet: JsonObject,
        recipientPublicKey: EcPublicKey,
        encAlg: Algorithm,
        apu: ByteString?,
        apv: ByteString?,
        random: Random = Crypto.secureRandom,
        kid: String? = null,
        compressionLevel: Int? = null
    ): String {
        require(compressionLevel == null || compressionLevel in 1..9) {
            "compressionLevel must be in 1..9 or null, was $compressionLevel"
        }
        require(recipientPublicKey.curve.supportsKeyAgreement) {
            "recipientPublicKey curve ${recipientPublicKey.curve} does not support key agreement"
        }
        val spec = specForEncAlg(encAlg)
        require(spec.cipherAlg in Crypto.supportedEncryptionAlgorithms) {
            "encAlg $encAlg is not supported on this platform"
        }

        return Crypto.createEcPrivateKey(recipientPublicKey.curve).use { senderEphemeralKey ->
            val protectedHeader = buildJsonObject {
                put("alg", "ECDH-ES")
                put("enc", encAlg.joseAlgorithmIdentifier)
                apu?.let { put("apu", it.toByteArray().toBase64Url()) }
                apv?.let { put("apv", it.toByteArray().toBase64Url()) }
                put("epk", senderEphemeralKey.publicKey.toJwk())
                kid?.let { put("kid", it) }
                if (compressionLevel != null) {
                    put("zip", "DEF")
                }
            }
            val protectedHeaderB64 = Json.encodeToString(protectedHeader).encodeToByteArray().toBase64Url()

            val algId = encAlg.joseAlgorithmIdentifier!!.encodeToByteArray()
            val contentEncryptionKey = Crypto.keyAgreement(senderEphemeralKey, recipientPublicKey).use { sharedSecret ->
                concatKDF(
                    sharedSecretZ = sharedSecret,
                    keyDataLenBits = spec.keyDataLenBits,
                    algorithmId = buildByteString { appendInt32(algId.size); append(algId) },
                    partyUInfo = buildByteString { val info = apu ?: ByteString(); appendInt32(info.size); append(info) },
                    partyVInfo = buildByteString { val info = apv ?: ByteString(); appendInt32(info.size); append(info) },
                    suppPubInfo = buildByteString { appendInt32(spec.keyDataLenBits) }
                )
            }
            val nonce = random.nextBytes(spec.ivLenBytes)
            val uncompressed = Json.encodeToString(claimsSet).encodeToByteArray()
            val messageToEncrypt = if (compressionLevel != null) {
                uncompressed.deflate(compressionLevel)
            } else {
                uncompressed
            }
            val aad = protectedHeaderB64.encodeToByteArray()
            val (cipherText, authTag) = contentEncryptionKey.use { cek ->
                if (spec.isGcm) {
                    val cipherTextWithTag = Crypto.encrypt(
                        algorithm = encAlg,
                        key = cek,
                        nonce = nonce,
                        messagePlaintext = messageToEncrypt,
                        aad = aad,
                    )
                    // Auth tag is a single block which is always 16 bytes long for AES-GCM.
                    Pair(
                        cipherTextWithTag.copyOfRange(0, cipherTextWithTag.size - spec.tagLenBytes),
                        cipherTextWithTag.copyOfRange(
                            cipherTextWithTag.size - spec.tagLenBytes,
                            cipherTextWithTag.size
                        )
                    )
                } else {
                    val cekBytes = cek.encoded
                    var macKeyBytes: ByteArray? = null
                    var encKeyBytes: ByteArray? = null
                    try {
                        val keyHalfBytes = cekBytes.size / 2
                        macKeyBytes = cekBytes.copyOfRange(0, keyHalfBytes)
                        encKeyBytes = cekBytes.copyOfRange(keyHalfBytes, cekBytes.size)
                        val ct = SecretKey(encKeyBytes).use { encKey ->
                            Crypto.encrypt(
                                algorithm = spec.cipherAlg,
                                key = encKey,
                                nonce = nonce,
                                messagePlaintext = messageToEncrypt,
                                aad = null,
                            )
                        }
                        val macInput = buildByteString {
                            append(aad)
                            append(nonce)
                            append(ct)
                            appendInt64(aad.size.toLong() * 8L)
                        }.toByteArray()
                        val fullMac = SecretKey(macKeyBytes).use { macKey ->
                            Crypto.mac(
                                algorithm = spec.hmacAlg!!,
                                key = macKey,
                                message = macInput,
                            )
                        }
                        Pair(ct, fullMac.copyOfRange(0, spec.tagLenBytes))
                    } finally {
                        cekBytes.secureZero()
                        macKeyBytes?.secureZero()
                        encKeyBytes?.secureZero()
                    }
                }
            }
            val tagB64 = authTag.toBase64Url()
            "$protectedHeaderB64..${nonce.toBase64Url()}.${cipherText.toBase64Url()}.$tagB64"
        }
    }

    /**
     * Decrypts an encrypted JWT using ECDH-ES.
     *
     * Reference: [RFC 7518 Section 4.6 Key Agreement with Elliptic Curve Diffie-Hellman Ephemeral Static (ECDH-ES)](https://datatracker.ietf.org/doc/html/rfc7518#section-4.6)
     *
     * @param encryptedJwt the compact serialization of the JWE.
     * @param recipientKey the recipients private key corresponding to the public key this was encrypted to.
     * @param maxDecompressedSize the maximum allowed size in bytes for the decompressed payload when
     *   the protected header specifies compression (`zip`). Defaults to
     *   [DEFAULT_MAX_DECOMPRESSED_SIZE]. Passing `0` rejects compressed JWE payloads.
     * @param allowedEncAlgorithms optional allowlist of permitted JWE `enc` algorithms; if non-null,
     *   any JWE using an algorithm outside this set is rejected before key agreement.
     * @param expectedKid optional expected JWE `kid` protected header value; if non-null, the
     *   protected header must contain a matching `kid`.
     * @param expectedApv optional expected raw `apv` bytes; if non-null and `apv` is present in the
     *   protected header, it must match [expectedApv].
     * @param requireApv if `true`, requires the `apv` header parameter to be present (and match
     *   [expectedApv] if non-null).
     * @return the decrypted claims set.
     * @throws IllegalArgumentException if [maxDecompressedSize] is negative, if the JWE format,
     *   encrypted key, IV length, authentication tag length, `epk`, critical (`crit`) header
     *   parameters, `kid`, `apv`, compression (`zip`), or algorithm is invalid, disallowed, or
     *   unsupported, or if the decompressed payload exceeds [maxDecompressedSize] bytes.
     * @throws IllegalStateException if decryption or authentication tag verification fails.
     * @throws KeyLockedException if the key needs unlocking.
     * @throws KeyInvalidatedException if the key is no longer usable.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        KeyLockedException::class,
        KeyInvalidatedException::class,
        CancellationException::class
    )
    suspend fun decrypt(
        encryptedJwt: String,
        recipientKey: AsymmetricKey,
        maxDecompressedSize: Int = DEFAULT_MAX_DECOMPRESSED_SIZE,
        allowedEncAlgorithms: Set<Algorithm>? = null,
        expectedKid: String? = null,
        expectedApv: ByteString? = null,
        requireApv: Boolean = false,
    ): JsonObject {
        require(maxDecompressedSize >= 0) {
            "maxDecompressedSize must be non-negative, was $maxDecompressedSize"
        }
        val splits = encryptedJwt.split(".")
        require(splits.size == 5) { "Malformed JWE" }
        val (protectedHeaderB64, encryptedKeyB64, ivB64, cipherTextB64, authenticationTagB64) = splits
        require(encryptedKeyB64.isEmpty()) {
            "JWE encrypted key must be empty for ECDH-ES"
        }
        val protectedHeader = Json.decodeFromStringBounded(
            JsonObject.serializer(),
            protectedHeaderB64.fromBase64Url().decodeToString()
        )
        JsonWebSignature.validateCriticalHeaders(
            header = protectedHeader,
            standardParameters = JsonWebSignature.STANDARD_JWE_HEADER_PARAMETERS
        )

        val algElement = protectedHeader["alg"] as? JsonPrimitive
        require(algElement != null && algElement.isString && algElement.content == "ECDH-ES") {
            "Unsupported JWE 'alg': ${protectedHeader["alg"]}"
        }

        val encElement = protectedHeader["enc"] as? JsonPrimitive
        require(encElement != null && encElement.isString) {
            "JWE 'enc' header parameter must be a string"
        }
        val encAlg = Algorithm.fromJoseAlgorithmIdentifier(encElement.content)
        val spec = specForEncAlg(encAlg)
        require(spec.cipherAlg in Crypto.supportedEncryptionAlgorithms) {
            "encAlg $encAlg is not supported on this platform"
        }
        if (allowedEncAlgorithms != null) {
            require(encAlg in allowedEncAlgorithms) {
                "JWE 'enc' algorithm '${encElement.content}' is not allowed"
            }
        }
        if (expectedKid != null) {
            val kidElement = protectedHeader["kid"] as? JsonPrimitive
            require(kidElement != null && kidElement.isString && kidElement.content == expectedKid) {
                "JWE 'kid' header parameter does not match expected key id"
            }
        }

        val compressionAlgorithm = protectedHeader["zip"]?.let { zipElement ->
            require(zipElement is JsonPrimitive && zipElement.isString) {
                "JWE 'zip' header parameter must be a string"
            }
            zipElement.content
        }
        if (compressionAlgorithm != null) {
            if (compressionAlgorithm != "DEF") {
                throw IllegalArgumentException("Unsupported compression algorithm $compressionAlgorithm")
            }
            if (maxDecompressedSize == 0) {
                throw IllegalArgumentException("Compressed JWE payloads are not allowed")
            }
        }

        val apu = extractOptionalBase64UrlHeaderParam(protectedHeader, "apu")
        val apvElement = protectedHeader["apv"]
        val apv = extractOptionalBase64UrlHeaderParam(protectedHeader, "apv")
        if (apvElement == null) {
            require(!requireApv) { "JWE 'apv' header parameter is required" }
        } else if (expectedApv != null) {
            require(apv.toByteArray().contentEquals(expectedApv.toByteArray())) {
                "JWE 'apv' does not match expected value"
            }
        }

        val iv = ivB64.fromBase64Url()
        require(iv.size == spec.ivLenBytes) {
            "JWE IV must be ${spec.ivLenBytes} bytes for ${encElement.content}, got ${iv.size}"
        }
        val authTag = authenticationTagB64.fromBase64Url()
        require(authTag.size == spec.tagLenBytes) {
            "JWE authentication tag must be ${spec.tagLenBytes} bytes for ${encElement.content}, got ${authTag.size}"
        }
        val cipherText = cipherTextB64.fromBase64Url()

        val epkElement = protectedHeader["epk"] as? JsonObject
            ?: throw IllegalArgumentException("JWE 'epk' header parameter must be a JSON object")
        val senderEphemeralKey = EcPublicKey.fromJwk(epkElement)
        require(senderEphemeralKey.curve.supportsKeyAgreement) {
            "JWE 'epk' curve ${senderEphemeralKey.curve} does not support key agreement"
        }
        val recipientPublicKey = recipientKey.publicKey
        require(recipientPublicKey is EcPublicKey) {
            "JWE ECDH-ES recipient key must be an EcPublicKey"
        }
        require(senderEphemeralKey.curve == recipientPublicKey.curve) {
            "JWE 'epk' curve ${senderEphemeralKey.curve} does not match recipient key curve ${recipientPublicKey.curve}"
        }

        val algId = encAlg.joseAlgorithmIdentifier!!.encodeToByteArray()
        val contentEncryptionKey = recipientKey.keyAgreement(senderEphemeralKey).use { sharedSecret ->
            concatKDF(
                sharedSecretZ = sharedSecret,
                keyDataLenBits = spec.keyDataLenBits,
                algorithmId = buildByteString { appendInt32(algId.size); append(algId) },
                partyUInfo = buildByteString { appendInt32(apu.size); append(apu) },
                partyVInfo = buildByteString { appendInt32(apv.size); append(apv) },
                suppPubInfo = buildByteString { appendInt32(spec.keyDataLenBits) }
            )
        }
        val aad = protectedHeaderB64.encodeToByteArray()
        val clearText = contentEncryptionKey.use { cek ->
            if (spec.isGcm) {
                Crypto.decrypt(
                    algorithm = encAlg,
                    key = cek,
                    nonce = iv,
                    aad = aad,
                    messageCiphertext = cipherText + authTag
                )
            } else {
                val cekBytes = cek.encoded
                var macKeyBytes: ByteArray? = null
                var encKeyBytes: ByteArray? = null
                try {
                    val keyHalfBytes = cekBytes.size / 2
                    macKeyBytes = cekBytes.copyOfRange(0, keyHalfBytes)
                    encKeyBytes = cekBytes.copyOfRange(keyHalfBytes, cekBytes.size)
                    val macInput = buildByteString {
                        append(aad)
                        append(iv)
                        append(cipherText)
                        appendInt64(aad.size.toLong() * 8L)
                    }.toByteArray()
                    val fullMac = SecretKey(macKeyBytes).use { macKey ->
                        Crypto.mac(
                            algorithm = spec.hmacAlg!!,
                            key = macKey,
                            message = macInput,
                        )
                    }
                    val expectedTag = fullMac.copyOfRange(0, spec.tagLenBytes)
                    if (!constantTimeEquals(expectedTag, authTag)) {
                        throw IllegalStateException("JWE authentication tag verification failed")
                    }
                    SecretKey(encKeyBytes).use { encKey ->
                        Crypto.decrypt(
                            algorithm = spec.cipherAlg,
                            key = encKey,
                            nonce = iv,
                            messageCiphertext = cipherText,
                            aad = null,
                        )
                    }
                } finally {
                    cekBytes.secureZero()
                    macKeyBytes?.secureZero()
                    encKeyBytes?.secureZero()
                }
            }
        }

        val payloadBytes = if (compressionAlgorithm == "DEF") {
            clearText.inflate(maxSize = maxDecompressedSize)
        } else {
            clearText
        }
        return Json.decodeFromStringBounded(
            deserializer = JsonObject.serializer(),
            string = payloadBytes.decodeToString()
        )
    }

    private fun extractOptionalBase64UrlHeaderParam(
        protectedHeader: JsonObject,
        paramName: String,
    ): ByteString {
        val element = protectedHeader[paramName] ?: return ByteString()
        val primitive = element as? JsonPrimitive
        require(primitive != null && primitive.isString) {
            "JWE '$paramName' header parameter must be a string"
        }
        return ByteString(primitive.content.fromBase64Url())
    }

    internal fun extractProtectedHeaderApvBytes(encryptedJwt: String): ByteString? {
        val splits = encryptedJwt.split(".")
        require(splits.size == 5) { "Malformed JWE" }
        val protectedHeader = Json.decodeFromStringBounded(
            JsonObject.serializer(),
            splits[0].fromBase64Url().decodeToString()
        )
        return protectedHeader["apv"]?.let { element ->
            val primitive = element as? JsonPrimitive
            require(primitive != null && primitive.isString) {
                "JWE 'apv' header parameter must be a string"
            }
            ByteString(primitive.content.fromBase64Url())
        }
    }

    /**
     * Implements Concat KDF as specified in RFC 7518, Section 4.6.2.
     *
     * KDF(Z, keydatalen, AlgorithmID, PartyUInfo, PartyVInfo, SuppPubInfo, SuppPrivInfo)
     * For ECDH-ES+AxxxKW, SuppPrivInfo is empty.
     * For ECDH-ES, this KDF is used to derive the KEK for AES Key Wrap.
     */
    internal suspend fun concatKDF(
        sharedSecretZ: SecureByteString,
        keyDataLenBits: Int, // Desired output key length in bits (e.g., 128, 192, 256 for AES Key Wrap)
        algorithmId: ByteString,
        partyUInfo: ByteString,
        partyVInfo: ByteString,
        suppPubInfo: ByteString // e.g., keyDataLenBits as a 32-bit big-endian integer
    ): SecretKey {
        val keyDataLenBytes = keyDataLenBits / 8
        val reps = ceil(keyDataLenBytes.toDouble() / 32.0).toInt() // Assuming SHA-256 (32 bytes output)
        var round = 1

        val ssBytes = sharedSecretZ.encoded
        try {
            val derivedKey = buildByteString {
                var derivedKeySize = 0
                while (derivedKeySize < keyDataLenBytes && round <= reps) {
                    val toDigest = buildByteString {
                        appendInt32(round)
                        append(ssBytes)
                        append(algorithmId)
                        append(partyUInfo)
                        append(partyVInfo)
                        append(suppPubInfo)
                    }
                    // SuppPrivInfo is omitted for ECDH-ES+AxxxKW as per RFC 7518
                    append(Crypto.digest(Algorithm.SHA256, toDigest.toByteArray()))
                    derivedKeySize += 32
                    round++
                }
            }
            val keyBytes = derivedKey.toByteArray(startIndex = 0, endIndex = keyDataLenBytes)
            val result = SecretKey(keyBytes)
            keyBytes.secureZero()
            return result
        } finally {
            ssBytes.secureZero()
        }
    }

}