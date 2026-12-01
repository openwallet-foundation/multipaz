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
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.deflate
import org.multipaz.util.fromBase64Url
import org.multipaz.util.inflate
import org.multipaz.util.toBase64Url
import kotlin.coroutines.cancellation.CancellationException
import kotlin.math.ceil
import kotlin.random.Random

/**
 *  JSON Web Encryption (JWE) support routines
 */
object JsonWebEncryption {
    /**
     * Default maximum allowed size in bytes for a decompressed JWE payload when the `zip`
     * protected header parameter is present (2 MiB).
     */
    const val DEFAULT_MAX_DECOMPRESSED_SIZE: Int = 2 * 1024 * 1024

    /**
     * Encrypts a claim set using ECDH-ES.
     *
     * Reference: [RFC 7518 Section 4.6 Key Agreement with Elliptic Curve Diffie-Hellman Ephemeral Static (ECDH-ES)](https://datatracker.ietf.org/doc/html/rfc7518#section-4.6)
     *
     * @param claimsSet the claims set to encrypt.
     * @param recipientPublicKey the public key to encrypt to.
     * @param encAlg the encryption algorithm, [Algorithm.A128GCM], [Algorithm.A192GCM], or [Algorithm.A256GCM].
     * @param apu agreement PartyUInfo (apu) parameter or `null`.
     * @param apv agreement PartyVInfo (apv) parameter or `null`.
     * @param random the [Random] used to generate a nonce.
     * @param kid if not `null`, this will be included as the value for the `kid` parameter in the header.
     * @param compressionLevel The compression level to use for DEFLATE compression or `null` to not compress.
     * @return the compact serialization of the JWE.
     * @throws IllegalArgumentException if the encryption algorithm is not supported.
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
        val keyDataLenBits = when (encAlg) {
            Algorithm.A128GCM -> 128
            Algorithm.A192GCM -> 192
            Algorithm.A256GCM -> 256
            else -> throw IllegalArgumentException("encAlg $encAlg not supported")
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
                    keyDataLenBits = keyDataLenBits,
                    algorithmId = buildByteString { appendInt32(algId.size); append(algId) },
                    partyUInfo =  buildByteString { val info = apu ?: ByteString(); appendInt32(info.size); append(info) },
                    partyVInfo =  buildByteString { val info = apv ?: ByteString(); appendInt32(info.size); append(info) },
                    suppPubInfo = buildByteString { appendInt32(keyDataLenBits) }
                )
            }
            // 96 bits (12 bytes) is a recommended IV size, but AndroidOpenSSL provider requires
            // it, so just go with that recommendation.
            val nonce = random.nextBytes(12)
            val uncompressed = Json.encodeToString(claimsSet).encodeToByteArray()
            val messageToEncrypt = if (compressionLevel != null) {
                uncompressed.deflate(compressionLevel)
            } else {
                uncompressed
            }
            val cipherTextWithTag = contentEncryptionKey.use { cek ->
                Crypto.encrypt(
                    algorithm = encAlg,
                    key = cek,
                    nonce = nonce,
                    messagePlaintext = messageToEncrypt,
                    aad = protectedHeaderB64.encodeToByteArray(),
                )
            }
            // Auth tag is a single block which is always 16 bytes long for AES, irrespective of
            // the key length.
            val cipherText = cipherTextWithTag.copyOfRange(0, cipherTextWithTag.size - 16)
            val authTag = cipherTextWithTag.copyOfRange(cipherTextWithTag.size - 16, cipherTextWithTag.size)
            protectedHeaderB64 + "." + "." + nonce.toBase64Url() + "." + cipherText.toBase64Url() + "." + authTag.toBase64Url()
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
     * @return the decrypted claims set.
     * @throws IllegalArgumentException if [maxDecompressedSize] is negative, if the JWE format,
     *   encrypted key, IV length, authentication tag length, `epk`, critical (`crit`) header
     *   parameters, compression (`zip`), or algorithm is invalid or unsupported, or if the
     *   decompressed payload exceeds [maxDecompressedSize] bytes.
     * @throws IllegalStateException if decryption fails.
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
        val keyDataLenBits = when (encAlg) {
            Algorithm.A128GCM -> 128
            Algorithm.A192GCM -> 192
            Algorithm.A256GCM -> 256
            else -> throw IllegalArgumentException("encAlg $encAlg not supported")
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

        val iv = ivB64.fromBase64Url()
        require(iv.size == 12) {
            "JWE AES-GCM IV must be 12 bytes, got ${iv.size}"
        }
        val authTag = authenticationTagB64.fromBase64Url()
        require(authTag.size == 16) {
            "JWE AES-GCM authentication tag must be 16 bytes, got ${authTag.size}"
        }
        val cipherText = cipherTextB64.fromBase64Url()

        val epkElement = protectedHeader["epk"] as? JsonObject
            ?: throw IllegalArgumentException("JWE 'epk' header parameter must be a JSON object")
        val senderEphemeralKey = EcPublicKey.fromJwk(epkElement)

        val apu = extractOptionalBase64UrlHeaderParam(protectedHeader, "apu")
        val apv = extractOptionalBase64UrlHeaderParam(protectedHeader, "apv")

        val algId = encAlg.joseAlgorithmIdentifier!!.encodeToByteArray()
        val contentEncryptionKey = recipientKey.keyAgreement(senderEphemeralKey).use { sharedSecret ->
            concatKDF(
                sharedSecretZ = sharedSecret,
                keyDataLenBits = keyDataLenBits,
                algorithmId = buildByteString { appendInt32(algId.size); append(algId) },
                partyUInfo =  buildByteString { appendInt32(apu.size); append(apu) },
                partyVInfo =  buildByteString { appendInt32(apv.size); append(apv) },
                suppPubInfo = buildByteString { appendInt32(keyDataLenBits) }
            )
        }
        val clearText = contentEncryptionKey.use { cek ->
            Crypto.decrypt(
                algorithm = encAlg,
                key = cek,
                nonce = iv,
                aad = protectedHeaderB64.encodeToByteArray(),
                messageCiphertext = cipherText + authTag
            )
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