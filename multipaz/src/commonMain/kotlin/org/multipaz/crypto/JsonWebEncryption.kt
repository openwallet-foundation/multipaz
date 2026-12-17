package org.multipaz.crypto

import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.append
import kotlinx.io.bytestring.buildByteString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.io.bytestring.isEmpty
import kotlinx.io.bytestring.isNotEmpty
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.securearea.KeyInvalidatedException
import org.multipaz.securearea.KeyLockedException
import org.multipaz.util.appendInt32
import org.multipaz.util.appendInt64
import org.multipaz.util.checkJsonNestingDepth
import org.multipaz.util.decodeFromStringBounded
import org.multipaz.util.deflate
import org.multipaz.util.inflate
import org.multipaz.util.toBase64Url
import org.multipaz.util.withUnsafeByteArray
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.math.ceil
import kotlin.random.Random

/**
 * JSON Web Encryption (JWE) support routines.
 *
 * Supports RFC 7516 / RFC 7518 `ECDH-ES` Direct Key Agreement as well as classical JOSE-HPKE
 * (`draft-ietf-jose-hpke-encrypt-22`: `HPKE-0`..`HPKE-7` and `HPKE-0/1/2/3/5/7-KE`) and
 * post-quantum / PQ/T hybrid JOSE-HPKE (`draft-ietf-jose-hpke-pq-pqt-02`: `HPKE-8`, `HPKE-9`,
 * `HPKE-10`, `HPKE-12`, `HPKE-13`, and their `-KE` counterparts) across JWE Compact
 * Serialization, Flattened JWE JSON Serialization, and General JWE JSON Serialization.
 *
 * Note on distinguishing JWS and JWE objects (`draft-ietf-jose-hpke-encrypt-22` Section 8):
 * Integrated Encryption JWEs intentionally omit the `enc` header parameter, so callers MUST NOT
 * distinguish JWS from JWE solely by checking for the presence of `enc`.
 *
 * Note on key separation (`draft-ietf-jose-hpke-encrypt-22` Section 10.1):
 * A KEM key pair SHOULD NOT be reused across multiple HPKE cipher suites or modes, or shared
 * between HPKE and non-HPKE algorithms such as `ECDH-ES`. Use the `allowedAlgAlgorithms`
 * parameter on decryption to enforce the algorithm expected for a given recipient key.
 */
object JsonWebEncryption {
    /**
     * Default maximum allowed size in bytes for a decompressed JWE payload when the `zip`
     * protected header parameter is present (2 MiB).
     */
    const val DEFAULT_MAX_DECOMPRESSED_SIZE: Int = 2 * 1024 * 1024

    /**
     * Default maximum number of recipients permitted in a General JWE JSON Serialization.
     */
    const val DEFAULT_MAX_RECIPIENTS: Int = 64

    private const val HPKE_AEAD_TAG_LEN_BYTES = 16

    /**
     * Pre-shared key parameters for HPKE `mode_psk` (`draft-ietf-jose-hpke-encrypt-22` Section 4).
     *
     * The caller retains ownership of [key] and is responsible for closing it when no longer
     * needed.
     *
     * @property id non-empty pre-shared key identifier (encoded as base64url in the `psk_id` header).
     * @property key non-empty pre-shared secret key (at least 32 bytes recommended per RFC 9180
     *   Section 9.1).
     * @throws IllegalArgumentException if [id] or [key] is empty.
     * @throws IllegalStateException if [key] has been destroyed.
     */
    class Psk(
        val id: ByteString,
        val key: SecretKey,
    ) {
        init {
            require(id.size > 0) { "PSK id must not be empty" }
            require(key.size > 0) { "PSK key must not be empty" }
        }
    }

    /**
     * Target recipient specification for JWE Key Encryption (`HPKE-*-KE`) in General JWE JSON
     * Serialization.
     *
     * @property algorithm a JOSE-HPKE Key Encryption algorithm ([Algorithm.isJoseHpkeKeyEncryption]).
     * @property publicKey the recipient's public key matching [algorithm]'s HPKE KEM
     *   ([EcPublicKey], [MlKemPublicKey], or [HybridKemPublicKey]).
     * @property kid optional `kid` header parameter placed in this recipient's unprotected header.
     * @property psk optional pre-shared key enabling HPKE `mode_psk` for this recipient.
     * @property extraInfo optional `recipient_extra_info` appended to `Recipient_structure`
     *   (`draft-ietf-jose-hpke-encrypt-22` Section 6.1).
     * @property unprotectedHeader optional additional per-recipient unprotected header parameters
     *   (must not collide with library-managed headers or shared headers, and must not contain
     *   `crit`, `zip`, or `enc`).
     */
    class Recipient(
        val algorithm: Algorithm,
        val publicKey: PublicKey,
        val kid: String? = null,
        val psk: Psk? = null,
        val extraInfo: ByteString = ByteString(),
        val unprotectedHeader: JsonObject? = null,
    )

    /**
     * Decryption outcome for an individual recipient entry in a JWE JSON Serialization
     * (`draft-ietf-jose-hpke-encrypt-22` Section 7.2 Step 21).
     *
     * @property recipientIndex zero-based index of the recipient entry.
     * @property succeeded `true` if this recipient's key/ciphertext decrypted and validated
     *   successfully.
     * @property failureReason diagnostic reason if [succeeded] is `false`, or `null` on success.
     */
    data class RecipientStatus(
        val recipientIndex: Int,
        val succeeded: Boolean,
        val failureReason: String? = null,
    )

    /**
     * Result of decrypting a JWE (Compact or JSON Serialization).
     *
     * @property plaintext the decrypted payload bytes.
     * @property joseHeader the effective JOSE Header for the recipient that decrypted the JWE
     *   (union of protected, shared unprotected, and per-recipient unprotected headers).
     * @property protectedHeader the decoded JWE Protected Header, or `null` if absent (JSON
     *   Serialization only).
     * @property unprotectedHeader the JWE Shared Unprotected Header, or `null` if absent.
     * @property aad the JWE Additional Authenticated Data, or `null` if absent.
     * @property recipientIndex zero-based index of the first recipient that decrypted successfully
     *   (`0` for Compact and Flattened JSON Serializations).
     * @property recipientStatuses per-recipient decryption status entries in recipient order.
     */
    class DecryptionResult(
        val plaintext: ByteString,
        val joseHeader: JsonObject,
        val protectedHeader: JsonObject?,
        val unprotectedHeader: JsonObject?,
        val aad: ByteString?,
        val recipientIndex: Int,
        val recipientStatuses: List<RecipientStatus>,
    ) {
        /**
         * Decodes [plaintext] as strict UTF-8 JSON into a bounded [JsonObject].
         *
         * @return the decoded JSON object.
         * @throws IllegalArgumentException if [plaintext] is not valid UTF-8 or not a valid JSON
         *   object within the nesting depth limit.
         */
        @Throws(IllegalArgumentException::class)
        fun plaintextAsJsonObject(): JsonObject {
            val text = decodeStrictUtf8(plaintext, "JWE plaintext")
            return try {
                Json.decodeFromStringBounded(
                    deserializer = JsonObject.serializer(),
                    string = text,
                )
            } catch (e: SerializationException) {
                throw IllegalArgumentException("JWE plaintext is not a valid JSON object", e)
            }
        }
    }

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

    private val hpkeIntegratedOrder: List<Algorithm> = listOf(
        Algorithm.HPKE_0,
        Algorithm.HPKE_1,
        Algorithm.HPKE_2,
        Algorithm.HPKE_3,
        Algorithm.HPKE_4,
        Algorithm.HPKE_5,
        Algorithm.HPKE_6,
        Algorithm.HPKE_7,
        Algorithm.HPKE_8,
        Algorithm.HPKE_9,
        Algorithm.HPKE_10,
        Algorithm.HPKE_12,
        Algorithm.HPKE_13,
    )

    private val hpkeKeyEncryptionOrder: List<Algorithm> = listOf(
        Algorithm.HPKE_0_KE,
        Algorithm.HPKE_1_KE,
        Algorithm.HPKE_2_KE,
        Algorithm.HPKE_3_KE,
        Algorithm.HPKE_5_KE,
        Algorithm.HPKE_7_KE,
        Algorithm.HPKE_8_KE,
        Algorithm.HPKE_9_KE,
        Algorithm.HPKE_10_KE,
        Algorithm.HPKE_12_KE,
        Algorithm.HPKE_13_KE,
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

    private fun isHpkeAlgSupportedOnPlatform(alg: Algorithm): Boolean {
        val suite = alg.hpkeCipherSuite ?: return false
        if (suite.aead.alg !in Crypto.supportedEncryptionAlgorithms) {
            return false
        }
        val curve = suite.kem.curve
        if (curve != null) {
            return curve in Crypto.supportedCurves
        }
        val kemAlg = suite.kem.kemAlgorithm ?: return false
        return when {
            kemAlg.isMlKem -> kemAlg in Crypto.supportedMlKemAlgorithms
            kemAlg.isHybridKem -> kemAlg in Crypto.supportedHybridKemAlgorithms
            else -> false
        }
    }

    /**
     * Returns the JWE `enc` content encryption algorithms supported on this platform in preference
     * order.
     *
     * @return the supported JWE `enc` algorithms in preference order.
     */
    fun supportedEncAlgorithms(): List<Algorithm> {
        val supportedCiphers = Crypto.supportedEncryptionAlgorithms
        return encAlgPreferenceOrder.filter { specForEncAlg(it).cipherAlg in supportedCiphers }
    }

    /**
     * Returns the JOSE-HPKE Integrated Encryption algorithms (`HPKE-0`..`HPKE-7`, `HPKE-8`,
     * `HPKE-9`, `HPKE-10`, `HPKE-12`, `HPKE-13`) supported on this platform.
     *
     * @return the supported JOSE-HPKE Integrated Encryption algorithms.
     */
    fun supportedHpkeIntegratedAlgorithms(): List<Algorithm> =
        hpkeIntegratedOrder.filter(::isHpkeAlgSupportedOnPlatform)

    /**
     * Returns the JOSE-HPKE Key Encryption algorithms (`HPKE-0/1/2/3/5/7-KE`, `HPKE-8/9/10/12/13-KE`)
     * supported on this platform.
     *
     * @return the supported JOSE-HPKE Key Encryption algorithms.
     */
    fun supportedHpkeKeyEncryptionAlgorithms(): List<Algorithm> =
        hpkeKeyEncryptionOrder.filter(::isHpkeAlgSupportedOnPlatform)

    /**
     * Returns all JOSE-HPKE algorithms (both Integrated Encryption and Key Encryption) supported
     * on this platform.
     *
     * @return all supported JOSE-HPKE algorithms.
     */
    fun supportedHpkeAlgorithms(): List<Algorithm> =
        supportedHpkeIntegratedAlgorithms() + supportedHpkeKeyEncryptionAlgorithms()

    private fun constantTimeEquals(a: ByteString, b: ByteString): Boolean {
        if (a.size != b.size) {
            return false
        }
        var diff = 0
        for (i in 0 until a.size) {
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
        val parts = encryptEcdhEsInternal(
            plaintext = Json.encodeToString(claimsSet).encodeToByteString(),
            recipientPublicKey = recipientPublicKey,
            encAlg = encAlg,
            apu = apu,
            apv = apv,
            aad = null,
            random = random,
            kid = kid,
            compressionLevel = compressionLevel,
            protectedHeaderAdditionalClaims = null,
            unprotectedHeader = null,
            recipientUnprotectedHeader = null,
        )
        return "${parts.protectedHeaderB64}..${parts.iv!!.toBase64Url()}." +
            "${parts.ciphertext.toBase64Url()}.${parts.tag!!.toBase64Url()}"
    }

    /**
     * Encrypts an arbitrary byte payload into a JWE Compact Serialization using JOSE-HPKE
     * (`draft-ietf-jose-hpke-encrypt-22` and `draft-ietf-jose-hpke-pq-pqt-02`).
     *
     * Supports both Integrated Encryption ([Algorithm.HPKE_0]..[Algorithm.HPKE_7],
     * [Algorithm.HPKE_8], [Algorithm.HPKE_9], [Algorithm.HPKE_10], [Algorithm.HPKE_12],
     * [Algorithm.HPKE_13], where [encAlg] MUST be `null`) and Key Encryption
     * ([Algorithm.HPKE_0_KE]..[Algorithm.HPKE_7_KE], [Algorithm.HPKE_8_KE]..[Algorithm.HPKE_13_KE],
     * where [encAlg] MUST be non-`null`), in both `mode_base` (`psk == null`) and `mode_psk`
     * (`psk != null`).
     *
     * @param plaintext the raw payload bytes to encrypt.
     * @param recipientPublicKey the recipient's public key matching [alg]'s HPKE KEM
     *   ([EcPublicKey], [MlKemPublicKey], or [HybridKemPublicKey]).
     * @param alg a JOSE-HPKE algorithm ([Algorithm.isJoseHpke]).
     * @param encAlg the JWE content encryption algorithm (`enc`) for Key Encryption, or `null` for
     *   Integrated Encryption.
     * @param kid optional `kid` header parameter placed in the protected header.
     * @param info optional application context info: passed as HPKE `info` in Integrated Encryption
     *   (Section 5) or as `recipient_extra_info` inside `Recipient_structure` in Key Encryption
     *   (Section 6.1).
     * @param psk optional pre-shared key enabling HPKE `mode_psk` (emits `psk_id` in the protected
     *   header). The caller retains ownership of [Psk.key].
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param protectedHeaderAdditionalClaims optional additional header parameters to merge into
     *   the protected header (must not collide with library-managed parameters, and must not
     *   include `enc` or `ek` for Integrated Encryption).
     * @param random the [Random] used to generate the CEK and IV in Key Encryption mode.
     * @return the JWE Compact Serialization string.
     * @throws IllegalArgumentException if [alg], [encAlg], [recipientPublicKey], [compressionLevel],
     *   or [protectedHeaderAdditionalClaims] is invalid or unsupported on this platform.
     * @throws IllegalStateException if [psk] contains a destroyed [SecretKey].
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class
    )
    suspend fun encryptHpke(
        plaintext: ByteString,
        recipientPublicKey: PublicKey,
        alg: Algorithm,
        encAlg: Algorithm? = null,
        kid: String? = null,
        info: ByteString = ByteString(),
        psk: Psk? = null,
        compressionLevel: Int? = null,
        protectedHeaderAdditionalClaims: JsonObject? = null,
        random: Random = Crypto.secureRandom,
    ): String {
        require(alg.isJoseHpke) { "Algorithm $alg is not a JOSE-HPKE algorithm" }
        val parts = encryptSingleRecipientHpkeInternal(
            plaintext = plaintext,
            recipientPublicKey = recipientPublicKey,
            alg = alg,
            encAlg = encAlg,
            aad = null,
            kid = kid,
            info = info,
            psk = psk,
            compressionLevel = compressionLevel,
            protectedHeaderAdditionalClaims = protectedHeaderAdditionalClaims,
            unprotectedHeader = null,
            recipientUnprotectedHeader = null,
            random = random,
        )
        val ivB64 = parts.iv?.toBase64Url() ?: ""
        val tagB64 = parts.tag?.toBase64Url() ?: ""
        return "${parts.protectedHeaderB64}.${parts.encryptedKey.toBase64Url()}." +
            "$ivB64.${parts.ciphertext.toBase64Url()}.$tagB64"
    }

    /**
     * Encrypts a JSON claims set into a JWE Compact Serialization using JOSE-HPKE
     * (`draft-ietf-jose-hpke-encrypt-22` and `draft-ietf-jose-hpke-pq-pqt-02`).
     *
     * Convenience wrapper over [encryptHpke] that UTF-8 encodes [claimsSet] as JSON.
     *
     * @param claimsSet the JSON claims set to encrypt.
     * @param recipientPublicKey the recipient's public key matching [alg]'s HPKE KEM
     *   ([EcPublicKey], [MlKemPublicKey], or [HybridKemPublicKey]).
     * @param alg a JOSE-HPKE algorithm ([Algorithm.isJoseHpke]).
     * @param encAlg the JWE content encryption algorithm (`enc`) for Key Encryption, or `null` for
     *   Integrated Encryption.
     * @param kid optional `kid` header parameter placed in the protected header.
     * @param info optional application context info (HPKE `info` in Integrated Encryption, or
     *   `recipient_extra_info` in Key Encryption).
     * @param psk optional pre-shared key enabling HPKE `mode_psk`. The caller retains ownership of
     *   [Psk.key].
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param protectedHeaderAdditionalClaims optional additional header parameters to merge into
     *   the protected header.
     * @param random the [Random] used to generate the CEK and IV in Key Encryption mode.
     * @return the JWE Compact Serialization string.
     * @throws IllegalArgumentException if any argument is invalid or unsupported on this platform.
     * @throws IllegalStateException if [psk] contains a destroyed [SecretKey].
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class
    )
    suspend fun encryptHpke(
        claimsSet: JsonObject,
        recipientPublicKey: PublicKey,
        alg: Algorithm,
        encAlg: Algorithm? = null,
        kid: String? = null,
        info: ByteString = ByteString(),
        psk: Psk? = null,
        compressionLevel: Int? = null,
        protectedHeaderAdditionalClaims: JsonObject? = null,
        random: Random = Crypto.secureRandom,
    ): String = encryptHpke(
        plaintext = Json.encodeToString(claimsSet).encodeToByteString(),
        recipientPublicKey = recipientPublicKey,
        alg = alg,
        encAlg = encAlg,
        kid = kid,
        info = info,
        psk = psk,
        compressionLevel = compressionLevel,
        protectedHeaderAdditionalClaims = protectedHeaderAdditionalClaims,
        random = random,
    )

    /**
     * Encrypts an arbitrary byte payload into a Flattened JWE JSON Serialization
     * (RFC 7516 Section 7.2.2, `draft-ietf-jose-hpke-encrypt-22`, and
     * `draft-ietf-jose-hpke-pq-pqt-02`).
     *
     * Supports JOSE-HPKE Integrated Encryption, JOSE-HPKE Key Encryption (classical, PQ, and PQ/T
     * hybrid), and [Algorithm.ECDH_ES].
     * All library-managed header parameters (`alg`, `enc`, `ek`/`epk`, `kid`, `psk_id`, `zip`) are
     * placed in the JWE Protected Header for maximum integrity protection.
     *
     * @param plaintext the raw payload bytes to encrypt.
     * @param recipientPublicKey the recipient's public key ([EcPublicKey], [MlKemPublicKey], or
     *   [HybridKemPublicKey] depending on [alg]).
     * @param alg one of the JOSE-HPKE algorithms or [Algorithm.ECDH_ES].
     * @param encAlg content encryption algorithm (`null` for Integrated Encryption; required for
     *   Key Encryption and `ECDH-ES`).
     * @param aad optional JWE Additional Authenticated Data (`aad` member).
     * @param kid optional `kid` header parameter placed in the protected header.
     * @param info optional HPKE `info` (Integrated Encryption) or `recipient_extra_info` (Key
     *   Encryption). Must be empty for `ECDH-ES`.
     * @param psk optional pre-shared key enabling HPKE `mode_psk`. Must be `null` for `ECDH-ES`.
     * @param apu optional `apu` parameter (`ECDH-ES` only; must be `null` for HPKE).
     * @param apv optional `apv` parameter (`ECDH-ES` only; must be `null` for HPKE).
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param protectedHeaderAdditionalClaims optional additional protected header parameters.
     * @param unprotectedHeader optional JWE Shared Unprotected Header (`unprotected` member).
     * @param recipientUnprotectedHeader optional JWE Per-Recipient Unprotected Header (`header`
     *   member).
     * @param random the [Random] used for CEK/IV generation.
     * @return the Flattened JWE JSON Serialization as a [JsonObject].
     * @throws IllegalArgumentException if any parameter or header combination is invalid or
     *   unsupported on this platform.
     * @throws IllegalStateException if [psk] contains a destroyed [SecretKey].
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class
    )
    suspend fun encryptFlattenedJson(
        plaintext: ByteString,
        recipientPublicKey: PublicKey,
        alg: Algorithm,
        encAlg: Algorithm? = null,
        aad: ByteString? = null,
        kid: String? = null,
        info: ByteString = ByteString(),
        psk: Psk? = null,
        apu: ByteString? = null,
        apv: ByteString? = null,
        compressionLevel: Int? = null,
        protectedHeaderAdditionalClaims: JsonObject? = null,
        unprotectedHeader: JsonObject? = null,
        recipientUnprotectedHeader: JsonObject? = null,
        random: Random = Crypto.secureRandom,
    ): JsonObject {
        val parts = when {
            alg.isJoseHpke -> {
                require(apu == null && apv == null) {
                    "JWE 'apu' and 'apv' parameters are not used with JOSE-HPKE"
                }
                encryptSingleRecipientHpkeInternal(
                    plaintext = plaintext,
                    recipientPublicKey = recipientPublicKey,
                    alg = alg,
                    encAlg = encAlg,
                    aad = aad,
                    kid = kid,
                    info = info,
                    psk = psk,
                    compressionLevel = compressionLevel,
                    protectedHeaderAdditionalClaims = protectedHeaderAdditionalClaims,
                    unprotectedHeader = unprotectedHeader,
                    recipientUnprotectedHeader = recipientUnprotectedHeader,
                    random = random,
                )
            }
            alg == Algorithm.ECDH_ES -> {
                require(recipientPublicKey is EcPublicKey) {
                    "ECDH-ES requires an EcPublicKey recipient public key"
                }
                require(encAlg != null) { "encAlg must be provided for ECDH-ES" }
                require(psk == null) { "psk is not supported for ECDH-ES" }
                require(info.size == 0) { "info is not supported for ECDH-ES" }
                encryptEcdhEsInternal(
                    plaintext = plaintext,
                    recipientPublicKey = recipientPublicKey,
                    encAlg = encAlg,
                    apu = apu,
                    apv = apv,
                    aad = aad,
                    random = random,
                    kid = kid,
                    compressionLevel = compressionLevel,
                    protectedHeaderAdditionalClaims = protectedHeaderAdditionalClaims,
                    unprotectedHeader = unprotectedHeader,
                    recipientUnprotectedHeader = recipientUnprotectedHeader,
                )
            }
            else -> throw IllegalArgumentException("Unsupported JWE algorithm $alg")
        }
        return buildJsonObject {
            put("protected", parts.protectedHeaderB64)
            if (unprotectedHeader != null && unprotectedHeader.isNotEmpty()) {
                put("unprotected", unprotectedHeader)
            }
            if (recipientUnprotectedHeader != null && recipientUnprotectedHeader.isNotEmpty()) {
                put("header", recipientUnprotectedHeader)
            }
            if (parts.aadB64 != null) {
                put("aad", parts.aadB64)
            }
            if (parts.encryptedKey.isNotEmpty()) {
                put("encrypted_key", parts.encryptedKey.toBase64Url())
            }
            if (parts.iv != null) {
                put("iv", parts.iv.toBase64Url())
            }
            put("ciphertext", parts.ciphertext.toBase64Url())
            if (parts.tag != null) {
                put("tag", parts.tag.toBase64Url())
            }
        }
    }

    /**
     * Encrypts a JSON claims set into a Flattened JWE JSON Serialization
     * (RFC 7516 Section 7.2.2 and `draft-ietf-jose-hpke-encrypt-22`).
     *
     * Convenience wrapper over [encryptFlattenedJson] that UTF-8 encodes [claimsSet] as JSON.
     *
     * @param claimsSet the JSON claims set to encrypt.
     * @param recipientPublicKey the recipient's public key.
     * @param alg one of the JOSE-HPKE algorithms or [Algorithm.ECDH_ES].
     * @param encAlg content encryption algorithm (`null` for Integrated Encryption; required for
     *   Key Encryption and `ECDH-ES`).
     * @param aad optional JWE Additional Authenticated Data (`aad` member).
     * @param kid optional `kid` header parameter placed in the protected header.
     * @param info optional HPKE `info` (Integrated Encryption) or `recipient_extra_info` (Key
     *   Encryption).
     * @param psk optional pre-shared key enabling HPKE `mode_psk`.
     * @param apu optional `apu` parameter (`ECDH-ES` only).
     * @param apv optional `apv` parameter (`ECDH-ES` only).
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param protectedHeaderAdditionalClaims optional additional protected header parameters.
     * @param unprotectedHeader optional JWE Shared Unprotected Header (`unprotected` member).
     * @param recipientUnprotectedHeader optional JWE Per-Recipient Unprotected Header (`header`
     *   member).
     * @param random the [Random] used for CEK/IV generation.
     * @return the Flattened JWE JSON Serialization as a [JsonObject].
     * @throws IllegalArgumentException if any parameter or header combination is invalid or
     *   unsupported on this platform.
     * @throws IllegalStateException if [psk] contains a destroyed [SecretKey].
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class
    )
    suspend fun encryptFlattenedJson(
        claimsSet: JsonObject,
        recipientPublicKey: PublicKey,
        alg: Algorithm,
        encAlg: Algorithm? = null,
        aad: ByteString? = null,
        kid: String? = null,
        info: ByteString = ByteString(),
        psk: Psk? = null,
        apu: ByteString? = null,
        apv: ByteString? = null,
        compressionLevel: Int? = null,
        protectedHeaderAdditionalClaims: JsonObject? = null,
        unprotectedHeader: JsonObject? = null,
        recipientUnprotectedHeader: JsonObject? = null,
        random: Random = Crypto.secureRandom,
    ): JsonObject = encryptFlattenedJson(
        plaintext = Json.encodeToString(claimsSet).encodeToByteString(),
        recipientPublicKey = recipientPublicKey,
        alg = alg,
        encAlg = encAlg,
        aad = aad,
        kid = kid,
        info = info,
        psk = psk,
        apu = apu,
        apv = apv,
        compressionLevel = compressionLevel,
        protectedHeaderAdditionalClaims = protectedHeaderAdditionalClaims,
        unprotectedHeader = unprotectedHeader,
        recipientUnprotectedHeader = recipientUnprotectedHeader,
        random = random,
    )

    /**
     * Encrypts an arbitrary byte payload into a General JWE JSON Serialization
     * (RFC 7516 Section 7.2.1 and `draft-ietf-jose-hpke-encrypt-22` Section 6) targeting one or
     * more JOSE-HPKE Key Encryption recipients.
     *
     * Generates a single random Content Encryption Key (CEK) of the size required by [encAlg] and
     * encrypts it independently to each entry in [recipients] using HPKE Key Encryption with each
     * recipient's `Recipient_structure`. Per-recipient `alg`, `ek`, optional `kid`, and optional
     * `psk_id` are placed in each recipient's `"header"` object while `enc` (and optional `zip`)
     * is integrity-protected in `"protected"`.
     *
     * @param plaintext the raw payload bytes to encrypt.
     * @param encAlg the JWE content encryption algorithm (`enc`).
     * @param recipients non-empty list of Key Encryption recipients.
     * @param aad optional JWE Additional Authenticated Data (`aad` member).
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param protectedHeaderAdditionalClaims optional additional parameters in `"protected"`.
     * @param unprotectedHeader optional JWE Shared Unprotected Header (`"unprotected"` member).
     * @param random the [Random] used to generate the CEK and IV.
     * @return the General JWE JSON Serialization as a [JsonObject].
     * @throws IllegalArgumentException if [recipients] is empty, any recipient uses an invalid or
     *   unsupported algorithm/curve, [encAlg] or [compressionLevel] is unsupported, or header
     *   parameters collide.
     * @throws IllegalStateException if any recipient's [Psk] contains a destroyed [SecretKey].
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class
    )
    suspend fun encryptGeneralJson(
        plaintext: ByteString,
        encAlg: Algorithm,
        recipients: List<Recipient>,
        aad: ByteString? = null,
        compressionLevel: Int? = null,
        protectedHeaderAdditionalClaims: JsonObject? = null,
        unprotectedHeader: JsonObject? = null,
        random: Random = Crypto.secureRandom,
    ): JsonObject {
        require(recipients.isNotEmpty()) { "recipients must not be empty" }
        require(compressionLevel == null || compressionLevel in 1..9) {
            "compressionLevel must be in 1..9 or null, was $compressionLevel"
        }
        val spec = specForEncAlg(encAlg)
        require(spec.cipherAlg in Crypto.supportedEncryptionAlgorithms) {
            "encAlg $encAlg is not supported on this platform"
        }

        val protectedManagedKeys = setOf("enc", "zip")
        val perRecipientForbiddenInShared = setOf("alg", "ek", "psk_id")
        validateAdditionalHeaders(
            additional = protectedHeaderAdditionalClaims,
            forbiddenKeys = protectedManagedKeys + perRecipientForbiddenInShared,
            layerName = "protected",
        )
        validateAdditionalHeaders(
            additional = unprotectedHeader,
            forbiddenKeys = setOf("crit", "zip", "enc", "apv") + perRecipientForbiddenInShared,
            layerName = "unprotected",
        )
        val sharedKeys = buildSet {
            add("enc")
            if (compressionLevel != null) add("zip")
            protectedHeaderAdditionalClaims?.keys?.let(::addAll)
        }
        if (unprotectedHeader != null) {
            val overlap = sharedKeys.intersect(unprotectedHeader.keys)
            require(overlap.isEmpty()) {
                "Header parameter(s) $overlap present in both protected and unprotected headers"
            }
        }
        val allSharedKeys = sharedKeys + (unprotectedHeader?.keys ?: emptySet())

        for ((index, recipient) in recipients.withIndex()) {
            require(recipient.algorithm.isJoseHpkeKeyEncryption) {
                "Recipient $index algorithm ${recipient.algorithm} is not a JOSE-HPKE Key Encryption algorithm"
            }
            validateHpkeAlgAndPublicKey(recipient.algorithm, recipient.publicKey)
            recipient.psk?.let { require(it.key.size > 0) { "PSK key must not be empty" } }
            val recipientManaged = buildSet {
                add("alg")
                add("ek")
                add("psk_id")
                if (recipient.kid != null) add("kid")
            }
            validateAdditionalHeaders(
                additional = recipient.unprotectedHeader,
                forbiddenKeys = setOf("crit", "zip", "enc", "apv") + recipientManaged + allSharedKeys,
                layerName = "recipients[$index].header",
            )
            if (recipient.kid != null) {
                require("kid" !in allSharedKeys) {
                    "Header parameter 'kid' collides with shared header for recipient $index"
                }
            }
        }
        // draft-ietf-jose-hpke-pq-pqt-02 Section 5: when PQ/PQ-T Key Encryption algorithms are used
        // in a multi-recipient General JWE, all recipients MUST use a quantum-resistant algorithm.
        if (recipients.size > 1 && recipients.any { it.algorithm.isJoseHpkeQuantumResistant }) {
            require(recipients.all { it.algorithm.isJoseHpkeQuantumResistant }) {
                "General JWE JSON Serialization with a quantum-resistant JOSE-HPKE recipient " +
                    "must use quantum-resistant Key Management algorithms for all recipients"
            }
        }

        val protectedHeader = buildJsonObject {
            put("enc", encAlg.joseAlgorithmIdentifier!!)
            if (compressionLevel != null) {
                put("zip", "DEF")
            }
            protectedHeaderAdditionalClaims?.forEach { (k, v) -> put(k, v) }
        }
        val protectedHeaderB64 = Json.encodeToString(protectedHeader).encodeToByteString().toBase64Url()
        val aadB64 = aad?.toBase64Url()
        val jweAad = computeJweAad(protectedHeaderB64, aadB64)

        val cekBytes = random.nextBytes(spec.keyDataLenBits / 8)
        try {
            val recipientEntries = buildJsonArray {
                for (recipient in recipients) {
                    val recipientInfo = buildRecipientStructure(encAlg, recipient.extraInfo)
                    val (encapsulatedKey, encryptedCek) = hpkeSealBytes(
                        alg = recipient.algorithm,
                        recipientPublicKey = recipient.publicKey,
                        info = recipientInfo,
                        aad = byteArrayOf(),
                        plaintext = cekBytes,
                        psk = recipient.psk,
                    )
                    val recipientHeader = buildJsonObject {
                        put("alg", recipient.algorithm.joseAlgorithmIdentifier!!)
                        put("ek", encapsulatedKey.toBase64Url())
                        recipient.kid?.let { put("kid", it) }
                        recipient.psk?.let { put("psk_id", it.id.toBase64Url()) }
                        recipient.unprotectedHeader?.forEach { (k, v) -> put(k, v) }
                    }
                    add(
                        buildJsonObject {
                            put("header", recipientHeader)
                            put("encrypted_key", encryptedCek.toBase64Url())
                        }
                    )
                }
            }
            val iv = random.nextBytes(spec.ivLenBytes).wrapAsByteStringUnsafe()
            val messageToEncrypt = compressIfNeeded(plaintext, compressionLevel)
            val (cipherText, authTag) = SecretKey(cekBytes).use { cek ->
                encryptContent(
                    encAlg = encAlg,
                    spec = spec,
                    cek = cek,
                    iv = iv,
                    plaintext = messageToEncrypt,
                    aad = jweAad,
                )
            }
            return buildJsonObject {
                put("protected", protectedHeaderB64)
                if (unprotectedHeader != null && unprotectedHeader.isNotEmpty()) {
                    put("unprotected", unprotectedHeader)
                }
                if (aadB64 != null) {
                    put("aad", aadB64)
                }
                put("iv", iv.toBase64Url())
                put("ciphertext", cipherText.toBase64Url())
                put("tag", authTag.toBase64Url())
                put("recipients", recipientEntries)
            }
        } finally {
            cekBytes.secureZero()
        }
    }

    /**
     * Encrypts a JSON claims set into a General JWE JSON Serialization targeting one or more
     * JOSE-HPKE Key Encryption recipients.
     *
     * Convenience wrapper over [encryptGeneralJson] that UTF-8 encodes [claimsSet] as JSON.
     *
     * @param claimsSet the JSON claims set to encrypt.
     * @param encAlg the JWE content encryption algorithm (`enc`).
     * @param recipients non-empty list of Key Encryption recipients.
     * @param aad optional JWE Additional Authenticated Data (`aad` member).
     * @param compressionLevel optional DEFLATE compression level (`1..9`) to emit `zip="DEF"`.
     * @param protectedHeaderAdditionalClaims optional additional parameters in `"protected"`.
     * @param unprotectedHeader optional JWE Shared Unprotected Header (`"unprotected"` member).
     * @param random the [Random] used to generate the CEK and IV.
     * @return the General JWE JSON Serialization as a [JsonObject].
     * @throws IllegalArgumentException if any parameter or header combination is invalid or
     *   unsupported on this platform.
     * @throws IllegalStateException if any recipient's [Psk] contains a destroyed [SecretKey].
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        CancellationException::class
    )
    suspend fun encryptGeneralJson(
        claimsSet: JsonObject,
        encAlg: Algorithm,
        recipients: List<Recipient>,
        aad: ByteString? = null,
        compressionLevel: Int? = null,
        protectedHeaderAdditionalClaims: JsonObject? = null,
        unprotectedHeader: JsonObject? = null,
        random: Random = Crypto.secureRandom,
    ): JsonObject = encryptGeneralJson(
        plaintext = Json.encodeToString(claimsSet).encodeToByteString(),
        encAlg = encAlg,
        recipients = recipients,
        aad = aad,
        compressionLevel = compressionLevel,
        protectedHeaderAdditionalClaims = protectedHeaderAdditionalClaims,
        unprotectedHeader = unprotectedHeader,
        random = random,
    )

    /**
     * Decrypts a JWE Compact Serialization into a JSON claims set.
     *
     * Supports `ECDH-ES` (RFC 7518 Section 4.6) as well as classical and PQ/PQ-T JOSE-HPKE
     * Integrated Encryption (`HPKE-0`..`HPKE-7`, `HPKE-8`, `HPKE-9`, `HPKE-10`, `HPKE-12`,
     * `HPKE-13`) and Key Encryption (`HPKE-0/1/2/3/5/7-KE`, `HPKE-8/9/10/12/13-KE`) per
     * `draft-ietf-jose-hpke-encrypt-22` and `draft-ietf-jose-hpke-pq-pqt-02`.
     *
     * Per `draft-ietf-jose-hpke-encrypt-22` Section 10.1, callers SHOULD pass
     * [allowedAlgAlgorithms] to restrict decryption to the algorithm expected for [recipientKey]
     * (for example, `setOf(Algorithm.ECDH_ES)` or `setOf(Algorithm.HPKE_0)`).
     *
     * @param encryptedJwt the compact serialization of the JWE.
     * @param recipientKey the recipient's private key corresponding to the public key this was
     *   encrypted to.
     * @param maxDecompressedSize the maximum allowed size in bytes for the decompressed payload
     *   when the protected header specifies compression (`zip`). Defaults to
     *   [DEFAULT_MAX_DECOMPRESSED_SIZE]. Passing `0` rejects compressed JWE payloads.
     * @param allowedEncAlgorithms optional allowlist of permitted JWE `enc` algorithms; if
     *   non-null, any JWE using an algorithm outside this set (including Integrated Encryption JWEs,
     *   which have no `enc` header) is rejected before key agreement.
     * @param expectedKid optional expected JWE `kid` protected header value; if non-null, the
     *   protected header must contain a matching `kid`.
     * @param expectedApv optional expected raw `apv` bytes; if non-null and `apv` is present in
     *   the protected header, it must match [expectedApv].
     * @param requireApv if `true`, requires the `apv` header parameter to be present (and match
     *   [expectedApv] if non-null); rejects HPKE JWEs that do not carry `apv`.
     * @param allowedAlgAlgorithms optional allowlist of permitted JWE `alg` algorithms; if
     *   non-null, any JWE using an algorithm outside this set is rejected before key agreement.
     * @param info optional HPKE `info` (Integrated Encryption) or `recipient_extra_info` (Key
     *   Encryption).
     * @param psk optional fixed pre-shared key for HPKE `mode_psk`; mutually exclusive with
     *   [pskResolver]. When non-null, requires `psk_id` in the header matching [Psk.id] (rejects
     *   `mode_base` and `ECDH-ES` downgrades). The caller retains ownership of [Psk.key].
     * @param pskResolver optional suspending callback resolving a `psk_id` to a [SecretKey] for
     *   HPKE `mode_psk`; mutually exclusive with [psk]. [JsonWebEncryption] does NOT close the
     *   returned [SecretKey].
     * @param requirePsk if `true`, requires HPKE `mode_psk` (`psk_id` header present) and rejects
     *   `mode_base` and `ECDH-ES`. Defaults to `true` when [psk] or [pskResolver] is non-null,
     *   and `false` otherwise. Passing `false` with [pskResolver] allows opportunistic `mode_base`
     *   decryption when `psk_id` is absent; passing `false` with a fixed [psk] is rejected.
     * @return the decrypted JSON claims set.
     * @throws IllegalArgumentException if arguments, JWE structure, base64url encoding, UTF-8,
     *   JSON keys, header parameters, policy constraints, or decompressed size are invalid or
     *   disallowed.
     * @throws IllegalStateException if cryptographic decryption or authentication fails, or if a
     *   supplied [SecretKey] has been destroyed.
     * @throws KeyLockedException if [recipientKey] needs unlocking.
     * @throws KeyInvalidatedException if [recipientKey] is no longer usable.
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
        allowedAlgAlgorithms: Set<Algorithm>? = null,
        info: ByteString = ByteString(),
        psk: Psk? = null,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)? = null,
        requirePsk: Boolean = (psk != null || pskResolver != null),
    ): JsonObject = decryptRaw(
        jwe = encryptedJwt,
        recipientKey = recipientKey,
        maxDecompressedSize = maxDecompressedSize,
        allowedEncAlgorithms = allowedEncAlgorithms,
        allowedAlgAlgorithms = allowedAlgAlgorithms,
        expectedKid = expectedKid,
        expectedApv = expectedApv,
        requireApv = requireApv,
        info = info,
        psk = psk,
        pskResolver = pskResolver,
        requirePsk = requirePsk,
    ).plaintextAsJsonObject()

    /**
     * Decrypts a JWE Compact Serialization into raw plaintext bytes and header metadata.
     *
     * Supports `ECDH-ES` as well as classical and PQ/PQ-T JOSE-HPKE Integrated Encryption
     * (`HPKE-0`..`HPKE-7`, `HPKE-8`, `HPKE-9`, `HPKE-10`, `HPKE-12`, `HPKE-13`) and Key
     * Encryption (`HPKE-0/1/2/3/5/7-KE`, `HPKE-8/9/10/12/13-KE`) per
     * `draft-ietf-jose-hpke-encrypt-22` and `draft-ietf-jose-hpke-pq-pqt-02`.
     *
     * @param jwe the JWE Compact Serialization string.
     * @param recipientKey the recipient's private key.
     * @param maxDecompressedSize maximum allowed size in bytes for decompressed payloads (`0`
     *   rejects compressed payloads).
     * @param allowedEncAlgorithms optional allowlist of permitted `enc` algorithms (rejects
     *   Integrated Encryption if non-null).
     * @param allowedAlgAlgorithms optional allowlist of permitted `alg` algorithms.
     * @param expectedKid optional expected `kid` header value.
     * @param expectedApv optional expected raw `apv` bytes.
     * @param requireApv if `true`, requires `apv` to be present.
     * @param info optional HPKE `info` (Integrated Encryption) or `recipient_extra_info` (Key
     *   Encryption).
     * @param psk optional fixed pre-shared key for HPKE `mode_psk` (mutually exclusive with
     *   [pskResolver]); caller retains ownership of [Psk.key].
     * @param pskResolver optional callback resolving `psk_id` to a [SecretKey] (mutually exclusive
     *   with [psk]); [JsonWebEncryption] does NOT close the returned [SecretKey].
     * @param requirePsk if `true`, requires HPKE `mode_psk` and rejects `mode_base` / `ECDH-ES`.
     *   Defaults to `true` when [psk] or [pskResolver] is non-null, and `false` otherwise. Passing
     *   `false` with [pskResolver] allows opportunistic `mode_base` decryption when `psk_id` is
     *   absent; passing `false` with a fixed [psk] is rejected.
     * @return the [DecryptionResult] containing raw plaintext bytes and headers.
     * @throws IllegalArgumentException if arguments, JWE structure, headers, policy, or
     *   decompressed size are invalid or disallowed.
     * @throws IllegalStateException if cryptographic decryption or authentication fails, or if a
     *   supplied [SecretKey] has been destroyed.
     * @throws KeyLockedException if [recipientKey] needs unlocking.
     * @throws KeyInvalidatedException if [recipientKey] is no longer usable.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        KeyLockedException::class,
        KeyInvalidatedException::class,
        CancellationException::class
    )
    suspend fun decryptRaw(
        jwe: String,
        recipientKey: AsymmetricKey,
        maxDecompressedSize: Int = DEFAULT_MAX_DECOMPRESSED_SIZE,
        allowedEncAlgorithms: Set<Algorithm>? = null,
        allowedAlgAlgorithms: Set<Algorithm>? = null,
        expectedKid: String? = null,
        expectedApv: ByteString? = null,
        requireApv: Boolean = false,
        info: ByteString = ByteString(),
        psk: Psk? = null,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)? = null,
        requirePsk: Boolean = (psk != null || pskResolver != null),
    ): DecryptionResult {
        validateDecryptOptions(maxDecompressedSize, maxRecipients = 1, psk = psk, pskResolver = pskResolver, requirePsk = requirePsk)
        val splits = jwe.split(".")
        require(splits.size == 5) { "Malformed JWE" }
        val (protectedHeaderB64, encryptedKeyB64, ivB64, cipherTextB64, authenticationTagB64) = splits
        require(protectedHeaderB64.isNotEmpty()) { "JWE protected header must not be empty" }
        val protectedHeader = parseProtectedHeader(protectedHeaderB64)
        val encryptedKey = decodeStrictBase64Url(encryptedKeyB64, "encrypted key")
        val iv = decodeStrictBase64Url(ivB64, "IV")
        val cipherText = decodeStrictBase64Url(cipherTextB64, "ciphertext")
        val authTag = decodeStrictBase64Url(authenticationTagB64, "authentication tag")

        val parsed = ParsedJwe(
            protectedHeaderB64 = protectedHeaderB64,
            protectedHeader = protectedHeader,
            unprotectedHeader = null,
            aadB64 = null,
            aad = null,
            iv = iv.wrapAsByteStringUnsafe(),
            cipherText = cipherText.wrapAsByteStringUnsafe(),
            authTag = authTag.wrapAsByteStringUnsafe(),
            recipients = listOf(
                ParsedRecipient(
                    unprotectedHeader = null,
                    encryptedKey = encryptedKey.wrapAsByteStringUnsafe(),
                )
            ),
            isCompact = true,
        )
        return decryptParsedJwe(
            parsed = parsed,
            recipientKeys = listOf(recipientKey),
            maxDecompressedSize = maxDecompressedSize,
            allowedEncAlgorithms = allowedEncAlgorithms,
            allowedAlgAlgorithms = allowedAlgAlgorithms,
            expectedKid = expectedKid,
            expectedApv = expectedApv,
            requireApv = requireApv,
            info = info,
            psk = psk,
            pskResolver = pskResolver,
            requirePsk = requirePsk,
        )
    }

    /**
     * Decrypts a Flattened or General JWE JSON Serialization from its raw JSON string using a
     * single [recipientKey].
     *
     * This is the recommended entry point for untrusted JSON wire inputs because it enforces JSON
     * nesting depth bounds and rejects duplicate JSON keys across the entire JWE JSON structure
     * before parsing (`draft-ietf-jose-hpke-encrypt-22` Section 7.2 Step 4).
     *
     * @param jweJson the raw JWE JSON Serialization string (Flattened or General).
     * @param recipientKey the recipient's private key.
     * @param maxDecompressedSize maximum allowed size in bytes for decompressed payloads (`0`
     *   rejects compressed payloads).
     * @param maxRecipients maximum allowed number of entries in `"recipients"` for General JSON.
     * @param allowedEncAlgorithms optional allowlist of permitted `enc` algorithms (rejects
     *   Integrated Encryption if non-null).
     * @param allowedAlgAlgorithms optional allowlist of permitted `alg` algorithms.
     * @param expectedKid optional expected `kid` header value.
     * @param expectedApv optional expected raw `apv` bytes.
     * @param requireApv if `true`, requires `apv` to be present.
     * @param info optional HPKE `info` (Integrated Encryption) or `recipient_extra_info` (Key
     *   Encryption).
     * @param psk optional fixed pre-shared key for HPKE `mode_psk` (mutually exclusive with
     *   [pskResolver]); caller retains ownership of [Psk.key].
     * @param pskResolver optional callback resolving `psk_id` to a [SecretKey] (mutually exclusive
     *   with [psk]); [JsonWebEncryption] does NOT close the returned [SecretKey].
     * @param requirePsk if `true`, requires HPKE `mode_psk` and rejects `mode_base` / `ECDH-ES`.
     *   Defaults to `true` when [psk] or [pskResolver] is non-null, and `false` otherwise. Passing
     *   `false` with [pskResolver] allows opportunistic `mode_base` decryption when `psk_id` is
     *   absent; passing `false` with a fixed [psk] is rejected.
     * @return the [DecryptionResult] containing raw plaintext bytes, headers, AAD, and per-recipient
     *   status entries.
     * @throws IllegalArgumentException if arguments, JSON syntax, duplicate keys, JWE structure,
     *   headers, policy, or decompressed size are invalid or disallowed.
     * @throws IllegalStateException if cryptographic decryption or authentication fails, or if a
     *   supplied [SecretKey] has been destroyed.
     * @throws KeyLockedException if [recipientKey] needs unlocking.
     * @throws KeyInvalidatedException if [recipientKey] is no longer usable.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        KeyLockedException::class,
        KeyInvalidatedException::class,
        CancellationException::class
    )
    suspend fun decryptJson(
        jweJson: String,
        recipientKey: AsymmetricKey,
        maxDecompressedSize: Int = DEFAULT_MAX_DECOMPRESSED_SIZE,
        maxRecipients: Int = DEFAULT_MAX_RECIPIENTS,
        allowedEncAlgorithms: Set<Algorithm>? = null,
        allowedAlgAlgorithms: Set<Algorithm>? = null,
        expectedKid: String? = null,
        expectedApv: ByteString? = null,
        requireApv: Boolean = false,
        info: ByteString = ByteString(),
        psk: Psk? = null,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)? = null,
        requirePsk: Boolean = (psk != null || pskResolver != null),
    ): DecryptionResult = decryptJson(
        jweJson = jweJson,
        recipientKeys = listOf(recipientKey),
        maxDecompressedSize = maxDecompressedSize,
        maxRecipients = maxRecipients,
        allowedEncAlgorithms = allowedEncAlgorithms,
        allowedAlgAlgorithms = allowedAlgAlgorithms,
        expectedKid = expectedKid,
        expectedApv = expectedApv,
        requireApv = requireApv,
        info = info,
        psk = psk,
        pskResolver = pskResolver,
        requirePsk = requirePsk,
    )

    /**
     * Decrypts a Flattened or General JWE JSON Serialization from its raw JSON string using one or
     * more candidate [recipientKeys].
     *
     * Evaluates every recipient entry in a General JWE JSON Serialization and reports per-recipient
     * success/failure in [DecryptionResult.recipientStatuses] per `draft-ietf-jose-hpke-encrypt-22`
     * Section 7.2 Step 21.
     *
     * @param jweJson the raw JWE JSON Serialization string (Flattened or General).
     * @param recipientKeys non-empty list of candidate recipient private keys.
     * @param maxDecompressedSize maximum allowed size in bytes for decompressed payloads (`0`
     *   rejects compressed payloads).
     * @param maxRecipients maximum allowed number of entries in `"recipients"` for General JSON.
     * @param allowedEncAlgorithms optional allowlist of permitted `enc` algorithms (rejects
     *   Integrated Encryption if non-null).
     * @param allowedAlgAlgorithms optional allowlist of permitted `alg` algorithms.
     * @param expectedKid optional expected `kid` header value.
     * @param expectedApv optional expected raw `apv` bytes.
     * @param requireApv if `true`, requires `apv` to be present.
     * @param info optional HPKE `info` (Integrated Encryption) or `recipient_extra_info` (Key
     *   Encryption).
     * @param psk optional fixed pre-shared key for HPKE `mode_psk` (mutually exclusive with
     *   [pskResolver]); caller retains ownership of [Psk.key].
     * @param pskResolver optional callback resolving `psk_id` to a [SecretKey] (mutually exclusive
     *   with [psk]); [JsonWebEncryption] does NOT close the returned [SecretKey].
     * @param requirePsk if `true`, requires HPKE `mode_psk` and rejects `mode_base` / `ECDH-ES`.
     *   Defaults to `true` when [psk] or [pskResolver] is non-null, and `false` otherwise. Passing
     *   `false` with [pskResolver] allows opportunistic `mode_base` decryption when `psk_id` is
     *   absent; passing `false` with a fixed [psk] is rejected.
     * @return the [DecryptionResult] containing raw plaintext bytes, headers, AAD, and per-recipient
     *   status entries.
     * @throws IllegalArgumentException if [recipientKeys] is empty, or if arguments, JSON syntax,
     *   duplicate keys, JWE structure, headers, policy, or decompressed size are invalid or
     *   disallowed.
     * @throws IllegalStateException if cryptographic decryption or authentication fails for all
     *   matching recipients, if multiple succeeding recipients decrypt to inconsistent plaintexts,
     *   or if a supplied [SecretKey] has been destroyed.
     * @throws KeyLockedException if a matching key in [recipientKeys] needs unlocking.
     * @throws KeyInvalidatedException if a matching key in [recipientKeys] is no longer usable.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        KeyLockedException::class,
        KeyInvalidatedException::class,
        CancellationException::class
    )
    suspend fun decryptJson(
        jweJson: String,
        recipientKeys: List<AsymmetricKey>,
        maxDecompressedSize: Int = DEFAULT_MAX_DECOMPRESSED_SIZE,
        maxRecipients: Int = DEFAULT_MAX_RECIPIENTS,
        allowedEncAlgorithms: Set<Algorithm>? = null,
        allowedAlgAlgorithms: Set<Algorithm>? = null,
        expectedKid: String? = null,
        expectedApv: ByteString? = null,
        requireApv: Boolean = false,
        info: ByteString = ByteString(),
        psk: Psk? = null,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)? = null,
        requirePsk: Boolean = (psk != null || pskResolver != null),
    ): DecryptionResult {
        validateDecryptOptions(maxDecompressedSize, maxRecipients, psk, pskResolver, requirePsk)
        require(recipientKeys.isNotEmpty()) { "recipientKeys must not be empty" }
        val jweObj = parseJsonObjectStrict(jweJson, "JWE JSON")
        return decryptJsonObjectInternal(
            jwe = jweObj,
            recipientKeys = recipientKeys,
            maxDecompressedSize = maxDecompressedSize,
            maxRecipients = maxRecipients,
            allowedEncAlgorithms = allowedEncAlgorithms,
            allowedAlgAlgorithms = allowedAlgAlgorithms,
            expectedKid = expectedKid,
            expectedApv = expectedApv,
            requireApv = requireApv,
            info = info,
            psk = psk,
            pskResolver = pskResolver,
            requirePsk = requirePsk,
        )
    }

    /**
     * Decrypts a pre-parsed Flattened or General JWE JSON Serialization [JsonObject] using a single
     * [recipientKey].
     *
     * Note: Because [jwe] is already parsed into a [JsonObject], duplicate JSON keys within the
     * outer JWE object or within pre-parsed `unprotected` / `header` objects cannot be detected
     * here (duplicate keys inside the base64url-encoded `protected` header and cross-header
     * collisions across `protected`, `unprotected`, and per-recipient `header` are still strictly
     * rejected). Prefer the [String] overload of [decryptJson] for untrusted wire inputs.
     *
     * @param jwe the pre-parsed JWE JSON Serialization object.
     * @param recipientKey the recipient's private key.
     * @param maxDecompressedSize maximum allowed size in bytes for decompressed payloads (`0`
     *   rejects compressed payloads).
     * @param maxRecipients maximum allowed number of entries in `"recipients"` for General JSON.
     * @param allowedEncAlgorithms optional allowlist of permitted `enc` algorithms (rejects
     *   Integrated Encryption if non-null).
     * @param allowedAlgAlgorithms optional allowlist of permitted `alg` algorithms.
     * @param expectedKid optional expected `kid` header value.
     * @param expectedApv optional expected raw `apv` bytes.
     * @param requireApv if `true`, requires `apv` to be present.
     * @param info optional HPKE `info` (Integrated Encryption) or `recipient_extra_info` (Key
     *   Encryption).
     * @param psk optional fixed pre-shared key for HPKE `mode_psk` (mutually exclusive with
     *   [pskResolver]); caller retains ownership of [Psk.key].
     * @param pskResolver optional callback resolving `psk_id` to a [SecretKey] (mutually exclusive
     *   with [psk]); [JsonWebEncryption] does NOT close the returned [SecretKey].
     * @param requirePsk if `true`, requires HPKE `mode_psk` and rejects `mode_base` / `ECDH-ES`.
     *   Defaults to `true` when [psk] or [pskResolver] is non-null, and `false` otherwise. Passing
     *   `false` with [pskResolver] allows opportunistic `mode_base` decryption when `psk_id` is
     *   absent; passing `false` with a fixed [psk] is rejected.
     * @return the [DecryptionResult].
     * @throws IllegalArgumentException if arguments, JWE structure, headers, policy, or
     *   decompressed size are invalid or disallowed.
     * @throws IllegalStateException if cryptographic decryption or authentication fails, or if a
     *   supplied [SecretKey] has been destroyed.
     * @throws KeyLockedException if [recipientKey] needs unlocking.
     * @throws KeyInvalidatedException if [recipientKey] is no longer usable.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        KeyLockedException::class,
        KeyInvalidatedException::class,
        CancellationException::class
    )
    suspend fun decryptJson(
        jwe: JsonObject,
        recipientKey: AsymmetricKey,
        maxDecompressedSize: Int = DEFAULT_MAX_DECOMPRESSED_SIZE,
        maxRecipients: Int = DEFAULT_MAX_RECIPIENTS,
        allowedEncAlgorithms: Set<Algorithm>? = null,
        allowedAlgAlgorithms: Set<Algorithm>? = null,
        expectedKid: String? = null,
        expectedApv: ByteString? = null,
        requireApv: Boolean = false,
        info: ByteString = ByteString(),
        psk: Psk? = null,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)? = null,
        requirePsk: Boolean = (psk != null || pskResolver != null),
    ): DecryptionResult = decryptJson(
        jwe = jwe,
        recipientKeys = listOf(recipientKey),
        maxDecompressedSize = maxDecompressedSize,
        maxRecipients = maxRecipients,
        allowedEncAlgorithms = allowedEncAlgorithms,
        allowedAlgAlgorithms = allowedAlgAlgorithms,
        expectedKid = expectedKid,
        expectedApv = expectedApv,
        requireApv = requireApv,
        info = info,
        psk = psk,
        pskResolver = pskResolver,
        requirePsk = requirePsk,
    )

    /**
     * Decrypts a pre-parsed Flattened or General JWE JSON Serialization [JsonObject] using one or
     * more candidate [recipientKeys].
     *
     * Note: Because [jwe] is already parsed into a [JsonObject], duplicate JSON keys within the
     * outer JWE object or within pre-parsed `unprotected` / `header` objects cannot be detected
     * here (duplicate keys inside the base64url-encoded `protected` header and cross-header
     * collisions across `protected`, `unprotected`, and per-recipient `header` are still strictly
     * rejected). Prefer the [String] overload of [decryptJson] for untrusted wire inputs.
     *
     * @param jwe the pre-parsed JWE JSON Serialization object.
     * @param recipientKeys non-empty list of candidate recipient private keys.
     * @param maxDecompressedSize maximum allowed size in bytes for decompressed payloads (`0`
     *   rejects compressed payloads).
     * @param maxRecipients maximum allowed number of entries in `"recipients"` for General JSON.
     * @param allowedEncAlgorithms optional allowlist of permitted `enc` algorithms (rejects
     *   Integrated Encryption if non-null).
     * @param allowedAlgAlgorithms optional allowlist of permitted `alg` algorithms.
     * @param expectedKid optional expected `kid` header value.
     * @param expectedApv optional expected raw `apv` bytes.
     * @param requireApv if `true`, requires `apv` to be present.
     * @param info optional HPKE `info` (Integrated Encryption) or `recipient_extra_info` (Key
     *   Encryption).
     * @param psk optional fixed pre-shared key for HPKE `mode_psk` (mutually exclusive with
     *   [pskResolver]); caller retains ownership of [Psk.key].
     * @param pskResolver optional callback resolving `psk_id` to a [SecretKey] (mutually exclusive
     *   with [psk]); [JsonWebEncryption] does NOT close the returned [SecretKey].
     * @param requirePsk if `true`, requires HPKE `mode_psk` and rejects `mode_base` / `ECDH-ES`.
     *   Defaults to `true` when [psk] or [pskResolver] is non-null, and `false` otherwise. Passing
     *   `false` with [pskResolver] allows opportunistic `mode_base` decryption when `psk_id` is
     *   absent; passing `false` with a fixed [psk] is rejected.
     * @return the [DecryptionResult].
     * @throws IllegalArgumentException if [recipientKeys] is empty, or if arguments, JWE
     *   structure, headers, policy, or decompressed size are invalid or disallowed.
     * @throws IllegalStateException if cryptographic decryption or authentication fails for all
     *   matching recipients, if multiple succeeding recipients decrypt to inconsistent plaintexts,
     *   or if a supplied [SecretKey] has been destroyed.
     * @throws KeyLockedException if a matching key in [recipientKeys] needs unlocking.
     * @throws KeyInvalidatedException if a matching key in [recipientKeys] is no longer usable.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        KeyLockedException::class,
        KeyInvalidatedException::class,
        CancellationException::class
    )
    suspend fun decryptJson(
        jwe: JsonObject,
        recipientKeys: List<AsymmetricKey>,
        maxDecompressedSize: Int = DEFAULT_MAX_DECOMPRESSED_SIZE,
        maxRecipients: Int = DEFAULT_MAX_RECIPIENTS,
        allowedEncAlgorithms: Set<Algorithm>? = null,
        allowedAlgAlgorithms: Set<Algorithm>? = null,
        expectedKid: String? = null,
        expectedApv: ByteString? = null,
        requireApv: Boolean = false,
        info: ByteString = ByteString(),
        psk: Psk? = null,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)? = null,
        requirePsk: Boolean = (psk != null || pskResolver != null),
    ): DecryptionResult {
        validateDecryptOptions(maxDecompressedSize, maxRecipients, psk, pskResolver, requirePsk)
        require(recipientKeys.isNotEmpty()) { "recipientKeys must not be empty" }
        return decryptJsonObjectInternal(
            jwe = jwe,
            recipientKeys = recipientKeys,
            maxDecompressedSize = maxDecompressedSize,
            maxRecipients = maxRecipients,
            allowedEncAlgorithms = allowedEncAlgorithms,
            allowedAlgAlgorithms = allowedAlgAlgorithms,
            expectedKid = expectedKid,
            expectedApv = expectedApv,
            requireApv = requireApv,
            info = info,
            psk = psk,
            pskResolver = pskResolver,
            requirePsk = requirePsk,
        )
    }

    private data class SingleRecipientEncryptionParts(
        val protectedHeaderB64: String,
        val aadB64: String?,
        val encryptedKey: ByteString,
        val iv: ByteString?,
        val ciphertext: ByteString,
        val tag: ByteString?,
    )

    private data class ParsedRecipient(
        val unprotectedHeader: JsonObject?,
        val encryptedKey: ByteString,
    )

    private data class ParsedJwe(
        val protectedHeaderB64: String,
        val protectedHeader: JsonObject?,
        val unprotectedHeader: JsonObject?,
        val aadB64: String?,
        val aad: ByteString?,
        val iv: ByteString,
        val cipherText: ByteString,
        val authTag: ByteString,
        val recipients: List<ParsedRecipient>,
        val isCompact: Boolean,
    )

    private suspend fun encryptEcdhEsInternal(
        plaintext: ByteString,
        recipientPublicKey: EcPublicKey,
        encAlg: Algorithm,
        apu: ByteString?,
        apv: ByteString?,
        aad: ByteString?,
        random: Random,
        kid: String?,
        compressionLevel: Int?,
        protectedHeaderAdditionalClaims: JsonObject?,
        unprotectedHeader: JsonObject?,
        recipientUnprotectedHeader: JsonObject?,
    ): SingleRecipientEncryptionParts {
        require(compressionLevel == null || compressionLevel in 1..9) {
            "compressionLevel must be in 1..9 or null, was $compressionLevel"
        }
        require(recipientPublicKey.curve.supportsKeyAgreement) {
            "recipientPublicKey curve ${recipientPublicKey.curve} does not support key agreement"
        }
        require(recipientPublicKey.curve in Crypto.supportedCurves) {
            "recipientPublicKey curve ${recipientPublicKey.curve} is not supported on this platform"
        }
        val spec = specForEncAlg(encAlg)
        require(spec.cipherAlg in Crypto.supportedEncryptionAlgorithms) {
            "encAlg $encAlg is not supported on this platform"
        }

        val managedProtected = buildSet {
            add("alg")
            add("enc")
            add("epk")
            if (apu != null) add("apu")
            if (apv != null) add("apv")
            if (kid != null) add("kid")
            if (compressionLevel != null) add("zip")
        }
        validateSingleRecipientAdditionalHeaders(
            managedProtected = managedProtected,
            extraForbiddenProtected = setOf("zip", "apu", "apv", "psk_id"),
            extraForbiddenUnprotected = setOf("crit", "zip", "apu", "apv", "psk_id"),
            protectedHeaderAdditionalClaims = protectedHeaderAdditionalClaims,
            unprotectedHeader = unprotectedHeader,
            recipientUnprotectedHeader = recipientUnprotectedHeader,
        )

        return Crypto.createEcPrivateKey(recipientPublicKey.curve).use { senderEphemeralKey ->
            val protectedHeader = buildJsonObject {
                put("alg", "ECDH-ES")
                put("enc", encAlg.joseAlgorithmIdentifier!!)
                apu?.let { put("apu", it.toBase64Url()) }
                apv?.let { put("apv", it.toBase64Url()) }
                put("epk", senderEphemeralKey.publicKey.toJwk())
                kid?.let { put("kid", it) }
                if (compressionLevel != null) {
                    put("zip", "DEF")
                }
                protectedHeaderAdditionalClaims?.forEach { (k, v) -> put(k, v) }
            }
            val protectedHeaderB64 = Json.encodeToString(protectedHeader).encodeToByteString().toBase64Url()
            val aadB64 = aad?.toBase64Url()
            val jweAad = computeJweAad(protectedHeaderB64, aadB64)

            val algId = encAlg.joseAlgorithmIdentifier!!.encodeToByteArray()
            val contentEncryptionKey = Crypto.keyAgreement(senderEphemeralKey, recipientPublicKey).use { sharedSecret ->
                concatKDF(
                    sharedSecretZ = sharedSecret,
                    keyDataLenBits = spec.keyDataLenBits,
                    algorithmId = buildByteString { appendInt32(algId.size); append(algId) },
                    partyUInfo = buildByteString { val u = apu ?: ByteString(); appendInt32(u.size); append(u) },
                    partyVInfo = buildByteString { val v = apv ?: ByteString(); appendInt32(v.size); append(v) },
                    suppPubInfo = buildByteString { appendInt32(spec.keyDataLenBits) }
                )
            }
            val iv = random.nextBytes(spec.ivLenBytes).wrapAsByteStringUnsafe()
            val messageToEncrypt = compressIfNeeded(plaintext, compressionLevel)
            val (cipherText, authTag) = contentEncryptionKey.use { cek ->
                encryptContent(
                    encAlg = encAlg,
                    spec = spec,
                    cek = cek,
                    iv = iv,
                    plaintext = messageToEncrypt,
                    aad = jweAad,
                )
            }
            SingleRecipientEncryptionParts(
                protectedHeaderB64 = protectedHeaderB64,
                aadB64 = aadB64,
                encryptedKey = ByteString(),
                iv = iv,
                ciphertext = cipherText,
                tag = authTag,
            )
        }
    }

    private suspend fun encryptSingleRecipientHpkeInternal(
        plaintext: ByteString,
        recipientPublicKey: PublicKey,
        alg: Algorithm,
        encAlg: Algorithm?,
        aad: ByteString?,
        kid: String?,
        info: ByteString,
        psk: Psk?,
        compressionLevel: Int?,
        protectedHeaderAdditionalClaims: JsonObject?,
        unprotectedHeader: JsonObject?,
        recipientUnprotectedHeader: JsonObject?,
        random: Random,
    ): SingleRecipientEncryptionParts {
        require(compressionLevel == null || compressionLevel in 1..9) {
            "compressionLevel must be in 1..9 or null, was $compressionLevel"
        }
        validateHpkeAlgAndPublicKey(alg, recipientPublicKey)
        psk?.let { require(it.key.size > 0) { "PSK key must not be empty" } }

        if (alg.isJoseHpkeIntegrated) {
            require(encAlg == null) {
                "encAlg must be null for Integrated Encryption algorithm $alg"
            }
            val managedProtected = buildSet {
                add("alg")
                if (kid != null) add("kid")
                if (psk != null) add("psk_id")
                if (compressionLevel != null) add("zip")
            }
            validateSingleRecipientAdditionalHeaders(
                managedProtected = managedProtected,
                extraForbiddenProtected = setOf("enc", "ek", "zip", "psk_id"),
                extraForbiddenUnprotected = setOf("crit", "zip", "enc", "ek", "alg", "psk_id", "apv"),
                protectedHeaderAdditionalClaims = protectedHeaderAdditionalClaims,
                unprotectedHeader = unprotectedHeader,
                recipientUnprotectedHeader = recipientUnprotectedHeader,
            )
            val protectedHeader = buildJsonObject {
                put("alg", alg.joseAlgorithmIdentifier!!)
                kid?.let { put("kid", it) }
                psk?.let { put("psk_id", it.id.toBase64Url()) }
                if (compressionLevel != null) {
                    put("zip", "DEF")
                }
                protectedHeaderAdditionalClaims?.forEach { (k, v) -> put(k, v) }
            }
            val protectedHeaderB64 = Json.encodeToString(protectedHeader).encodeToByteString().toBase64Url()
            val aadB64 = aad?.toBase64Url()
            val jweAad = computeJweAad(protectedHeaderB64, aadB64)
            val messageToEncrypt = compressIfNeeded(plaintext, compressionLevel)
            val (encapsulatedKey, hpkeCiphertext) = hpkeSeal(
                alg = alg,
                recipientPublicKey = recipientPublicKey,
                info = info,
                aad = jweAad,
                plaintext = messageToEncrypt,
                psk = psk,
            )
            return SingleRecipientEncryptionParts(
                protectedHeaderB64 = protectedHeaderB64,
                aadB64 = aadB64,
                encryptedKey = encapsulatedKey,
                iv = null,
                ciphertext = hpkeCiphertext,
                tag = null,
            )
        } else {
            require(alg.isJoseHpkeKeyEncryption) { "Unsupported JOSE-HPKE algorithm $alg" }
            require(encAlg != null) {
                "encAlg must be provided for Key Encryption algorithm $alg"
            }
            val spec = specForEncAlg(encAlg)
            require(spec.cipherAlg in Crypto.supportedEncryptionAlgorithms) {
                "encAlg $encAlg is not supported on this platform"
            }
            val managedProtected = buildSet {
                add("alg")
                add("enc")
                add("ek")
                if (kid != null) add("kid")
                if (psk != null) add("psk_id")
                if (compressionLevel != null) add("zip")
            }
            validateSingleRecipientAdditionalHeaders(
                managedProtected = managedProtected,
                extraForbiddenProtected = setOf("zip", "psk_id"),
                extraForbiddenUnprotected = setOf("crit", "zip", "psk_id", "apv"),
                protectedHeaderAdditionalClaims = protectedHeaderAdditionalClaims,
                unprotectedHeader = unprotectedHeader,
                recipientUnprotectedHeader = recipientUnprotectedHeader,
            )
            val cekBytes = random.nextBytes(spec.keyDataLenBits / 8)
            try {
                val recipientInfo = buildRecipientStructure(encAlg, info)
                val (encapsulatedKey, encryptedCek) = hpkeSealBytes(
                    alg = alg,
                    recipientPublicKey = recipientPublicKey,
                    info = recipientInfo,
                    aad = byteArrayOf(),
                    plaintext = cekBytes,
                    psk = psk,
                )
                val protectedHeader = buildJsonObject {
                    put("alg", alg.joseAlgorithmIdentifier!!)
                    kid?.let { put("kid", it) }
                    put("enc", encAlg.joseAlgorithmIdentifier!!)
                    put("ek", encapsulatedKey.toBase64Url())
                    psk?.let { put("psk_id", it.id.toBase64Url()) }
                    if (compressionLevel != null) {
                        put("zip", "DEF")
                    }
                    protectedHeaderAdditionalClaims?.forEach { (k, v) -> put(k, v) }
                }
                val protectedHeaderB64 = Json.encodeToString(protectedHeader).encodeToByteString().toBase64Url()
                val aadB64 = aad?.toBase64Url()
                val jweAad = computeJweAad(protectedHeaderB64, aadB64)
                val iv = random.nextBytes(spec.ivLenBytes).wrapAsByteStringUnsafe()
                val messageToEncrypt = compressIfNeeded(plaintext, compressionLevel)
                val (cipherText, authTag) = SecretKey(cekBytes).use { cek ->
                    encryptContent(
                        encAlg = encAlg,
                        spec = spec,
                        cek = cek,
                        iv = iv,
                        plaintext = messageToEncrypt,
                        aad = jweAad,
                    )
                }
                return SingleRecipientEncryptionParts(
                    protectedHeaderB64 = protectedHeaderB64,
                    aadB64 = aadB64,
                    encryptedKey = encryptedCek,
                    iv = iv,
                    ciphertext = cipherText,
                    tag = authTag,
                )
            } finally {
                cekBytes.secureZero()
            }
        }
    }

    private fun validateSingleRecipientAdditionalHeaders(
        managedProtected: Set<String>,
        extraForbiddenProtected: Set<String>,
        extraForbiddenUnprotected: Set<String>,
        protectedHeaderAdditionalClaims: JsonObject?,
        unprotectedHeader: JsonObject?,
        recipientUnprotectedHeader: JsonObject?,
    ) {
        validateAdditionalHeaders(
            additional = protectedHeaderAdditionalClaims,
            forbiddenKeys = managedProtected + extraForbiddenProtected,
            layerName = "protected",
        )
        val allProtectedKeys = managedProtected + (protectedHeaderAdditionalClaims?.keys ?: emptySet())
        validateAdditionalHeaders(
            additional = unprotectedHeader,
            forbiddenKeys = allProtectedKeys + extraForbiddenUnprotected,
            layerName = "unprotected",
        )
        val allAboveKeys = allProtectedKeys + (unprotectedHeader?.keys ?: emptySet())
        validateAdditionalHeaders(
            additional = recipientUnprotectedHeader,
            forbiddenKeys = allAboveKeys + extraForbiddenUnprotected,
            layerName = "header",
        )
    }

    private fun validateAdditionalHeaders(
        additional: JsonObject?,
        forbiddenKeys: Set<String>,
        layerName: String,
    ) {
        if (additional == null) return
        for (key in additional.keys) {
            require(key !in forbiddenKeys) {
                "Header parameter '$key' is not allowed or collides in JWE $layerName header"
            }
        }
    }

    private fun validateHpkePlatformSupport(alg: Algorithm, suite: Hpke.CipherSuite) {
        val expectedCurve = suite.kem.curve
        if (expectedCurve != null) {
            require(expectedCurve in Crypto.supportedCurves) {
                "Curve $expectedCurve required by $alg is not supported on this platform"
            }
        } else {
            val kemAlg = suite.kem.kemAlgorithm
                ?: throw IllegalArgumentException("Unsupported HPKE KEM ${suite.kem} for $alg")
            when {
                kemAlg.isMlKem -> require(kemAlg in Crypto.supportedMlKemAlgorithms) {
                    "ML-KEM algorithm $kemAlg required by $alg is not supported on this platform"
                }
                kemAlg.isHybridKem -> require(kemAlg in Crypto.supportedHybridKemAlgorithms) {
                    "Hybrid KEM algorithm $kemAlg required by $alg is not supported on this platform"
                }
                else -> throw IllegalArgumentException("Unsupported HPKE KEM ${suite.kem} for $alg")
            }
        }
        require(suite.aead.alg in Crypto.supportedEncryptionAlgorithms) {
            "AEAD ${suite.aead.alg} required by $alg is not supported on this platform"
        }
    }

    private fun validateHpkeAlgAndPublicKey(alg: Algorithm, publicKey: PublicKey) {
        val suite = alg.hpkeCipherSuite
            ?: throw IllegalArgumentException("Algorithm $alg is not a JOSE-HPKE algorithm")
        val expectedCurve = suite.kem.curve
        if (expectedCurve != null) {
            require(publicKey is EcPublicKey) {
                "Recipient public key must be an EcPublicKey for $alg, got ${publicKey::class.simpleName}"
            }
            require(publicKey.curve == expectedCurve) {
                "Recipient public key curve ${publicKey.curve} does not match $expectedCurve required by $alg"
            }
        } else {
            val kemAlg = suite.kem.kemAlgorithm
                ?: throw IllegalArgumentException("Unsupported HPKE KEM ${suite.kem} for $alg")
            when {
                kemAlg.isMlKem -> {
                    require(publicKey is MlKemPublicKey) {
                        "Recipient public key must be an MlKemPublicKey for $alg, got ${publicKey::class.simpleName}"
                    }
                    require(publicKey.algorithm == kemAlg) {
                        "Recipient public key algorithm ${publicKey.algorithm} does not match $kemAlg required by $alg"
                    }
                }
                kemAlg.isHybridKem -> {
                    require(publicKey is HybridKemPublicKey) {
                        "Recipient public key must be a HybridKemPublicKey for $alg, got ${publicKey::class.simpleName}"
                    }
                    require(publicKey.algorithm == kemAlg) {
                        "Recipient public key algorithm ${publicKey.algorithm} does not match $kemAlg required by $alg"
                    }
                }
                else -> throw IllegalArgumentException("Unsupported HPKE KEM ${suite.kem} for $alg")
            }
        }
        validateHpkePlatformSupport(alg, suite)
    }

    private suspend fun hpkeSeal(
        alg: Algorithm,
        recipientPublicKey: PublicKey,
        info: ByteString,
        aad: ByteString,
        plaintext: ByteString,
        psk: Psk?,
    ): Pair<ByteString, ByteString> {
        val suite = alg.hpkeCipherSuite!!
        val pskBytes = psk?.key?.encoded
        return try {
            Hpke.getEncrypter(
                cipherSuite = suite,
                receiverPublicKey = recipientPublicKey,
                info = info,
                psk = pskBytes,
                pskId = psk?.id,
            ).use { encrypter ->
                val ciphertext = encrypter.encrypt(plaintext = plaintext, aad = aad)
                Pair(encrypter.encapsulatedKey, ciphertext)
            }
        } finally {
            pskBytes?.secureZero()
        }
    }

    private suspend fun hpkeSealBytes(
        alg: Algorithm,
        recipientPublicKey: PublicKey,
        info: ByteString,
        aad: ByteArray,
        plaintext: ByteArray,
        psk: Psk?,
    ): Pair<ByteString, ByteString> {
        val suite = alg.hpkeCipherSuite!!
        val pskBytes = psk?.key?.encoded
        return try {
            Hpke.getEncrypter(
                cipherSuite = suite,
                receiverPublicKey = recipientPublicKey,
                info = info,
                psk = pskBytes,
                pskId = psk?.id,
            ).use { encrypter ->
                val ciphertext = encrypter.encryptBytes(plaintext = plaintext, aad = aad)
                Pair(encrypter.encapsulatedKey, ciphertext.wrapAsByteStringUnsafe())
            }
        } finally {
            pskBytes?.secureZero()
        }
    }

    private suspend fun hpkeOpen(
        alg: Algorithm,
        recipientKey: AsymmetricKey,
        encapsulatedKey: ByteString,
        info: ByteString,
        aad: ByteString,
        ciphertext: ByteString,
        pskBytes: ByteArray?,
        pskId: ByteString?,
    ): ByteString {
        val suite = alg.hpkeCipherSuite!!
        return try {
            Hpke.getDecrypter(
                cipherSuite = suite,
                receiverPrivateKey = recipientKey,
                encapsulatedKey = encapsulatedKey,
                info = info,
                psk = pskBytes,
                pskId = pskId,
            ).use { decrypter ->
                decrypter.decrypt(ciphertext = ciphertext, aad = aad)
            }
        } finally {
            pskBytes?.secureZero()
        }
    }

    private suspend fun hpkeOpenBytes(
        alg: Algorithm,
        recipientKey: AsymmetricKey,
        encapsulatedKey: ByteString,
        info: ByteString,
        aad: ByteArray,
        ciphertext: ByteString,
        pskBytes: ByteArray?,
        pskId: ByteString?,
    ): ByteArray {
        val suite = alg.hpkeCipherSuite!!
        return try {
            Hpke.getDecrypter(
                cipherSuite = suite,
                receiverPrivateKey = recipientKey,
                encapsulatedKey = encapsulatedKey,
                info = info,
                psk = pskBytes,
                pskId = pskId,
            ).use { decrypter ->
                ciphertext.withUnsafeByteArray { ciphertextArr ->
                    decrypter.decryptBytes(ciphertext = ciphertextArr, aad = aad)
                }
            }
        } finally {
            pskBytes?.secureZero()
        }
    }

    private suspend fun encryptContent(
        encAlg: Algorithm,
        spec: EncAlgSpec,
        cek: SecretKey,
        iv: ByteString,
        plaintext: ByteString,
        aad: ByteString,
    ): Pair<ByteString, ByteString> {
        if (spec.isGcm) {
            val cipherTextWithTag = Crypto.encrypt(
                algorithm = encAlg,
                key = cek,
                nonce = iv,
                messagePlaintext = plaintext,
                aad = aad,
            )
            return Pair(
                cipherTextWithTag.substring(0, cipherTextWithTag.size - spec.tagLenBytes),
                cipherTextWithTag.substring(
                    cipherTextWithTag.size - spec.tagLenBytes,
                    cipherTextWithTag.size
                )
            )
        }
        val cekBytes = cek.encoded
        var macKeyBytes: ByteArray? = null
        var encKeyBytes: ByteArray? = null
        return try {
            val keyHalfBytes = cekBytes.size / 2
            macKeyBytes = cekBytes.copyOfRange(0, keyHalfBytes)
            encKeyBytes = cekBytes.copyOfRange(keyHalfBytes, cekBytes.size)
            val ct = SecretKey(encKeyBytes).use { encKey ->
                Crypto.encrypt(
                    algorithm = spec.cipherAlg,
                    key = encKey,
                    nonce = iv,
                    messagePlaintext = plaintext,
                    aad = null,
                )
            }
            val macInput = buildByteString {
                append(aad)
                append(iv)
                append(ct)
                appendInt64(aad.size.toLong() * 8L)
            }
            val fullMac = SecretKey(macKeyBytes).use { macKey ->
                Crypto.mac(
                    algorithm = spec.hmacAlg!!,
                    key = macKey,
                    message = macInput,
                )
            }
            Pair(ct, fullMac.substring(0, spec.tagLenBytes))
        } finally {
            cekBytes.secureZero()
            macKeyBytes?.secureZero()
            encKeyBytes?.secureZero()
        }
    }

    private suspend fun decryptContent(
        encAlg: Algorithm,
        spec: EncAlgSpec,
        cek: SecretKey,
        iv: ByteString,
        cipherText: ByteString,
        authTag: ByteString,
        aad: ByteString,
    ): ByteString {
        if (spec.isGcm) {
            return Crypto.decrypt(
                algorithm = encAlg,
                key = cek,
                nonce = iv,
                aad = aad,
                messageCiphertext = buildByteString {
                    append(cipherText)
                    append(authTag)
                },
            )
        }
        val cekBytes = cek.encoded
        var macKeyBytes: ByteArray? = null
        var encKeyBytes: ByteArray? = null
        return try {
            val keyHalfBytes = cekBytes.size / 2
            macKeyBytes = cekBytes.copyOfRange(0, keyHalfBytes)
            encKeyBytes = cekBytes.copyOfRange(keyHalfBytes, cekBytes.size)
            val macInput = buildByteString {
                append(aad)
                append(iv)
                append(cipherText)
                appendInt64(aad.size.toLong() * 8L)
            }
            val fullMac = SecretKey(macKeyBytes).use { macKey ->
                Crypto.mac(
                    algorithm = spec.hmacAlg!!,
                    key = macKey,
                    message = macInput,
                )
            }
            val expectedTag = fullMac.substring(0, spec.tagLenBytes)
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

    private suspend fun compressIfNeeded(plaintext: ByteString, compressionLevel: Int?): ByteString =
        if (compressionLevel != null) plaintext.deflate(compressionLevel) else plaintext

    private suspend fun decompressIfNeeded(
        clearText: ByteString,
        compressionAlgorithm: String?,
        maxDecompressedSize: Int,
    ): ByteString = if (compressionAlgorithm == "DEF") {
        clearText.inflate(maxSize = maxDecompressedSize)
    } else {
        clearText
    }

    private fun validateDecryptOptions(
        maxDecompressedSize: Int,
        maxRecipients: Int,
        psk: Psk?,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)?,
        requirePsk: Boolean,
    ) {
        require(maxDecompressedSize >= 0) {
            "maxDecompressedSize must be non-negative, was $maxDecompressedSize"
        }
        require(maxRecipients > 0) {
            "maxRecipients must be positive, was $maxRecipients"
        }
        require(!(psk != null && pskResolver != null)) {
            "psk and pskResolver are mutually exclusive"
        }
        if (psk != null) {
            require(requirePsk) {
                "requirePsk must be true when a fixed psk is provided"
            }
            // Ensure caller-supplied PSK SecretKey has not been destroyed before processing recipients.
            require(psk.key.size > 0) { "PSK key must not be empty" }
        }
        if (requirePsk) {
            require(psk != null || pskResolver != null) {
                "requirePsk is true but neither psk nor pskResolver was provided"
            }
        }
    }

    private suspend fun decryptJsonObjectInternal(
        jwe: JsonObject,
        recipientKeys: List<AsymmetricKey>,
        maxDecompressedSize: Int,
        maxRecipients: Int,
        allowedEncAlgorithms: Set<Algorithm>?,
        allowedAlgAlgorithms: Set<Algorithm>?,
        expectedKid: String?,
        expectedApv: ByteString?,
        requireApv: Boolean,
        info: ByteString,
        psk: Psk?,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)?,
        requirePsk: Boolean,
    ): DecryptionResult {
        val hasRecipients = jwe.containsKey("recipients")
        if (hasRecipients) {
            require(!jwe.containsKey("header") && !jwe.containsKey("encrypted_key")) {
                "General JWE JSON Serialization must not contain top-level 'header' or 'encrypted_key'"
            }
        }

        val protectedHeaderB64: String
        val protectedHeader: JsonObject?
        if (jwe.containsKey("protected")) {
            val protElem = jwe["protected"] as? JsonPrimitive
            require(protElem != null && protElem.isString && protElem.content.isNotEmpty()) {
                "JWE 'protected' member must be a non-empty string"
            }
            protectedHeaderB64 = protElem.content
            protectedHeader = parseProtectedHeader(protectedHeaderB64)
        } else {
            protectedHeaderB64 = ""
            protectedHeader = null
        }

        val unprotectedHeader: JsonObject? = if (jwe.containsKey("unprotected")) {
            jwe["unprotected"] as? JsonObject
                ?: throw IllegalArgumentException("JWE 'unprotected' member must be a JSON object")
        } else {
            null
        }

        val aadB64: String?
        val aad: ByteString?
        if (jwe.containsKey("aad")) {
            val aadElem = jwe["aad"] as? JsonPrimitive
            require(aadElem != null && aadElem.isString) {
                "JWE 'aad' member must be a string"
            }
            aadB64 = aadElem.content
            aad = ByteString(decodeStrictBase64Url(aadB64, "aad"))
        } else {
            aadB64 = null
            aad = null
        }

        val iv: ByteArray = if (jwe.containsKey("iv")) {
            val ivElem = jwe["iv"] as? JsonPrimitive
            require(ivElem != null && ivElem.isString) {
                "JWE 'iv' member must be a string"
            }
            decodeStrictBase64Url(ivElem.content, "IV")
        } else {
            byteArrayOf()
        }

        val cipherTextElem = jwe["ciphertext"] as? JsonPrimitive
        require(cipherTextElem != null && cipherTextElem.isString) {
            "JWE 'ciphertext' member must be a string"
        }
        val cipherText = decodeStrictBase64Url(cipherTextElem.content, "ciphertext")

        val authTag: ByteArray = if (jwe.containsKey("tag")) {
            val tagElem = jwe["tag"] as? JsonPrimitive
            require(tagElem != null && tagElem.isString) {
                "JWE 'tag' member must be a string"
            }
            decodeStrictBase64Url(tagElem.content, "authentication tag")
        } else {
            byteArrayOf()
        }

        val recipients: List<ParsedRecipient> = if (hasRecipients) {
            val recipientsElem = jwe["recipients"] as? JsonArray
                ?: throw IllegalArgumentException("JWE 'recipients' member must be a JSON array")
            require(recipientsElem.isNotEmpty()) {
                "JWE 'recipients' array must not be empty"
            }
            require(recipientsElem.size <= maxRecipients) {
                "JWE 'recipients' count (${recipientsElem.size}) exceeds maxRecipients ($maxRecipients)"
            }
            recipientsElem.mapIndexed { idx, entry ->
                val obj = entry as? JsonObject
                    ?: throw IllegalArgumentException("JWE recipients[$idx] must be a JSON object")
                val header = if (obj.containsKey("header")) {
                    obj["header"] as? JsonObject
                        ?: throw IllegalArgumentException("JWE recipients[$idx].header must be a JSON object")
                } else {
                    null
                }
                val encKey = if (obj.containsKey("encrypted_key")) {
                    val ekElem = obj["encrypted_key"] as? JsonPrimitive
                    require(ekElem != null && ekElem.isString) {
                        "JWE recipients[$idx].encrypted_key must be a string"
                    }
                    decodeStrictBase64Url(ekElem.content, "recipients[$idx].encrypted_key")
                } else {
                    byteArrayOf()
                }
                ParsedRecipient(unprotectedHeader = header, encryptedKey = encKey.wrapAsByteStringUnsafe())
            }
        } else {
            val header = if (jwe.containsKey("header")) {
                jwe["header"] as? JsonObject
                    ?: throw IllegalArgumentException("JWE 'header' member must be a JSON object")
            } else {
                null
            }
            val encKey = if (jwe.containsKey("encrypted_key")) {
                val ekElem = jwe["encrypted_key"] as? JsonPrimitive
                require(ekElem != null && ekElem.isString) {
                    "JWE 'encrypted_key' member must be a string"
                }
                decodeStrictBase64Url(ekElem.content, "encrypted_key")
            } else {
                byteArrayOf()
            }
            listOf(ParsedRecipient(unprotectedHeader = header, encryptedKey = encKey.wrapAsByteStringUnsafe()))
        }

        val parsed = ParsedJwe(
            protectedHeaderB64 = protectedHeaderB64,
            protectedHeader = protectedHeader,
            unprotectedHeader = unprotectedHeader,
            aadB64 = aadB64,
            aad = aad,
            iv = iv.wrapAsByteStringUnsafe(),
            cipherText = cipherText.wrapAsByteStringUnsafe(),
            authTag = authTag.wrapAsByteStringUnsafe(),
            recipients = recipients,
            isCompact = false,
        )
        return decryptParsedJwe(
            parsed = parsed,
            recipientKeys = recipientKeys,
            maxDecompressedSize = maxDecompressedSize,
            allowedEncAlgorithms = allowedEncAlgorithms,
            allowedAlgAlgorithms = allowedAlgAlgorithms,
            expectedKid = expectedKid,
            expectedApv = expectedApv,
            requireApv = requireApv,
            info = info,
            psk = psk,
            pskResolver = pskResolver,
            requirePsk = requirePsk,
        )
    }

    private suspend fun decryptParsedJwe(
        parsed: ParsedJwe,
        recipientKeys: List<AsymmetricKey>,
        maxDecompressedSize: Int,
        allowedEncAlgorithms: Set<Algorithm>?,
        allowedAlgAlgorithms: Set<Algorithm>?,
        expectedKid: String?,
        expectedApv: ByteString?,
        requireApv: Boolean,
        info: ByteString,
        psk: Psk?,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)?,
        requirePsk: Boolean,
    ): DecryptionResult {
        // Validate protected-only header parameters cannot appear in unprotected headers.
        if (parsed.unprotectedHeader != null) {
            require("crit" !in parsed.unprotectedHeader) {
                "JWE 'crit' header parameter must only appear in the protected header"
            }
            require("zip" !in parsed.unprotectedHeader) {
                "JWE 'zip' header parameter must only appear in the protected header"
            }
        }
        val compressionAlgorithm = parsed.protectedHeader?.get("zip")?.let { zipElement ->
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

        val jweAad = computeJweAad(parsed.protectedHeaderB64, parsed.aadB64)
        val isMultiRecipient = parsed.recipients.size > 1

        // Merge and validate header disjointness for every recipient first (RFC 7516 Section 5.2 / draft Section 7.2 Step 4),
        // and enforce Step 7 (Integrated Encryption & Direct Key Agreement must have exactly one recipient).
        val mergedHeaders = parsed.recipients.mapIndexed { idx, rcpt ->
            if (rcpt.unprotectedHeader != null) {
                require("crit" !in rcpt.unprotectedHeader) {
                    "JWE 'crit' header parameter must only appear in the protected header"
                }
                require("zip" !in rcpt.unprotectedHeader) {
                    "JWE 'zip' header parameter must only appear in the protected header"
                }
            }
            val merged = mergeDisjointHeaders(
                protectedHeader = parsed.protectedHeader,
                unprotectedHeader = parsed.unprotectedHeader,
                recipientHeader = rcpt.unprotectedHeader,
                recipientIndex = idx,
            )
            if (isMultiRecipient) {
                val algStr = (merged["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                val parsedAlg = algStr?.let { parseKnownJweAlgOrNull(it) }
                require(
                    algStr != "dir" &&
                        (parsedAlg == null || (!parsedAlg.isJoseHpkeIntegrated && parsedAlg != Algorithm.ECDH_ES))
                ) {
                    "JWE algorithm '$algStr' requires exactly one recipient"
                }
            }
            merged
        }

        // draft-ietf-jose-hpke-pq-pqt-02 Section 5: when any recipient uses a PQ or PQ/T Key
        // Encryption algorithm in a multi-recipient General JWE, fail closed unless every
        // recipient declares a quantum-resistant JOSE-HPKE Key Encryption algorithm.
        if (isMultiRecipient) {
            val recipientAlgs = mergedHeaders.map { hdr ->
                val algStr = (hdr["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                algStr to algStr?.let { parseKnownJweAlgOrNull(it) }
            }
            if (recipientAlgs.any { (_, alg) -> alg?.isJoseHpkeQuantumResistant == true }) {
                val nonQr = recipientAlgs.firstOrNull { (algStr, alg) ->
                    !isQuantumResistantMultiRecipientJweAlg(algStr, alg)
                }
                require(nonQr == null) {
                    "Multi-recipient JWE mixes quantum-resistant JOSE-HPKE with non-quantum-resistant " +
                        "algorithm '${nonQr?.first ?: "<missing>"}'"
                }
            }
        }

        // Single-recipient path (Compact, Flattened JSON, or 1-recipient General JSON)
        if (!isMultiRecipient) {
            val joseHeader = mergedHeaders[0]
            val rcpt = parsed.recipients[0]
            val clearText = decryptSingleRecipientWithKeys(
                parsed = parsed,
                recipient = rcpt,
                joseHeader = joseHeader,
                jweAad = jweAad,
                recipientKeys = recipientKeys,
                allowedEncAlgorithms = allowedEncAlgorithms,
                allowedAlgAlgorithms = allowedAlgAlgorithms,
                expectedKid = expectedKid,
                expectedApv = expectedApv,
                requireApv = requireApv,
                info = info,
                psk = psk,
                pskResolver = pskResolver,
                requirePsk = requirePsk,
            )
            val payloadBytes = decompressIfNeeded(clearText, compressionAlgorithm, maxDecompressedSize)
            return DecryptionResult(
                plaintext = payloadBytes,
                joseHeader = joseHeader,
                protectedHeader = parsed.protectedHeader,
                unprotectedHeader = parsed.unprotectedHeader,
                aad = parsed.aad,
                recipientIndex = 0,
                recipientStatuses = listOf(RecipientStatus(recipientIndex = 0, succeeded = true)),
            )
        }

        // Multi-recipient General JWE JSON path (Key Encryption only)
        // Shared 'enc' must be present in protected or shared unprotected header.
        val sharedEncElement = (parsed.protectedHeader?.get("enc") ?: parsed.unprotectedHeader?.get("enc")) as? JsonPrimitive
        require(sharedEncElement != null && sharedEncElement.isString) {
            "Multi-recipient JWE 'enc' header parameter must be a string in protected or shared unprotected header"
        }
        val encAlg = parseSupportedEncAlg(sharedEncElement.content, allowedEncAlgorithms)
        val encSpec = specForEncAlg(encAlg)
        require(parsed.iv.size == encSpec.ivLenBytes) {
            "JWE IV must be ${encSpec.ivLenBytes} bytes for ${sharedEncElement.content}, got ${parsed.iv.size}"
        }
        require(parsed.authTag.size == encSpec.tagLenBytes) {
            "JWE authentication tag must be ${encSpec.tagLenBytes} bytes for ${sharedEncElement.content}, got ${parsed.authTag.size}"
        }

        val statuses = mutableListOf<RecipientStatus>()
        var firstWinnerIndex = -1
        var firstWinnerHeader: JsonObject? = null
        var firstClearText: ByteString? = null
        var hadCryptoFailure = false
        var lastPolicyError: IllegalArgumentException? = null
        var lastCryptoError: IllegalStateException? = null

        for (idx in parsed.recipients.indices) {
            val rcpt = parsed.recipients[idx]
            val joseHeader = mergedHeaders[idx]
            val decryptedClearText: ByteString? = try {
                decryptMultiRecipientEntry(
                    parsed = parsed,
                    recipient = rcpt,
                    joseHeader = joseHeader,
                    encAlg = encAlg,
                    encSpec = encSpec,
                    jweAad = jweAad,
                    recipientKeys = recipientKeys,
                    allowedAlgAlgorithms = allowedAlgAlgorithms,
                    expectedKid = expectedKid,
                    expectedApv = expectedApv,
                    requireApv = requireApv,
                    info = info,
                    psk = psk,
                    pskResolver = pskResolver,
                    requirePsk = requirePsk,
                )
            } catch (e: KeyLockedException) {
                throw e
            } catch (e: KeyInvalidatedException) {
                throw e
            } catch (e: CancellationException) {
                throw e
            } catch (e: IllegalStateException) {
                hadCryptoFailure = true
                lastCryptoError = e
                statuses.add(
                    RecipientStatus(
                        recipientIndex = idx,
                        succeeded = false,
                        failureReason = e.message ?: "Decryption failed",
                    )
                )
                null
            } catch (e: IllegalArgumentException) {
                lastPolicyError = e
                statuses.add(
                    RecipientStatus(
                        recipientIndex = idx,
                        succeeded = false,
                        failureReason = e.message ?: "Recipient ineligible",
                    )
                )
                null
            }
            if (decryptedClearText != null) {
                if (firstClearText == null) {
                    firstWinnerIndex = idx
                    firstWinnerHeader = joseHeader
                    firstClearText = decryptedClearText
                } else if (decryptedClearText != firstClearText) {
                    throw IllegalStateException("Inconsistent decrypted plaintext across recipients")
                }
                statuses.add(RecipientStatus(recipientIndex = idx, succeeded = true))
            }
        }

        val winningClearText = firstClearText
        if (winningClearText == null) {
            if (hadCryptoFailure) {
                throw IllegalStateException(
                    "JWE decryption failed for all recipients",
                    lastCryptoError,
                )
            }
            throw lastPolicyError
                ?: IllegalArgumentException("No eligible JWE recipient matched the provided key(s)")
        }

        val payloadBytes = decompressIfNeeded(winningClearText, compressionAlgorithm, maxDecompressedSize)
        return DecryptionResult(
            plaintext = payloadBytes,
            joseHeader = firstWinnerHeader!!,
            protectedHeader = parsed.protectedHeader,
            unprotectedHeader = parsed.unprotectedHeader,
            aad = parsed.aad,
            recipientIndex = firstWinnerIndex,
            recipientStatuses = statuses,
        )
    }

    private suspend fun decryptSingleRecipientWithKeys(
        parsed: ParsedJwe,
        recipient: ParsedRecipient,
        joseHeader: JsonObject,
        jweAad: ByteString,
        recipientKeys: List<AsymmetricKey>,
        allowedEncAlgorithms: Set<Algorithm>?,
        allowedAlgAlgorithms: Set<Algorithm>?,
        expectedKid: String?,
        expectedApv: ByteString?,
        requireApv: Boolean,
        info: ByteString,
        psk: Psk?,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)?,
        requirePsk: Boolean,
    ): ByteString {
        val algElement = joseHeader["alg"] as? JsonPrimitive
        require(algElement != null && algElement.isString) {
            "JWE 'alg' header parameter must be a string"
        }
        val alg = parseKnownJweAlgOrNull(algElement.content)
            ?: throw IllegalArgumentException("Unsupported JWE 'alg': ${joseHeader["alg"]}")
        if (allowedAlgAlgorithms != null) {
            require(alg in allowedAlgAlgorithms) {
                "JWE 'alg' algorithm '${algElement.content}' is not allowed"
            }
        }

        // Validate crit header in protected header with algorithm-appropriate supported extensions.
        val supportedCrit = when {
            alg.isJoseHpkeIntegrated -> setOf("psk_id")
            alg.isJoseHpkeKeyEncryption -> setOf("ek", "psk_id")
            else -> emptySet()
        }
        if (parsed.protectedHeader != null) {
            JsonWebSignature.validateCriticalHeaders(
                header = parsed.protectedHeader,
                standardParameters = JsonWebSignature.STANDARD_JWE_HEADER_PARAMETERS,
                supportedCriticalHeaders = supportedCrit,
            )
        }

        if (expectedKid != null) {
            val kidElement = joseHeader["kid"] as? JsonPrimitive
            require(kidElement != null && kidElement.isString && kidElement.content == expectedKid) {
                "JWE 'kid' header parameter does not match expected key id"
            }
        }

        return when {
            alg == Algorithm.ECDH_ES -> {
                require(psk == null && !requirePsk) {
                    "PSK mode is required but JWE uses 'ECDH-ES'"
                }
                decryptEcdhEsRecipient(
                    parsed = parsed,
                    recipient = recipient,
                    joseHeader = joseHeader,
                    jweAad = jweAad,
                    recipientKeys = recipientKeys,
                    allowedEncAlgorithms = allowedEncAlgorithms,
                    expectedApv = expectedApv,
                    requireApv = requireApv,
                )
            }
            alg.isJoseHpkeIntegrated -> {
                decryptHpkeIntegratedRecipient(
                    parsed = parsed,
                    recipient = recipient,
                    joseHeader = joseHeader,
                    alg = alg,
                    jweAad = jweAad,
                    recipientKeys = recipientKeys,
                    allowedEncAlgorithms = allowedEncAlgorithms,
                    expectedApv = expectedApv,
                    requireApv = requireApv,
                    info = info,
                    psk = psk,
                    pskResolver = pskResolver,
                    requirePsk = requirePsk,
                )
            }
            alg.isJoseHpkeKeyEncryption -> {
                val encElement = joseHeader["enc"] as? JsonPrimitive
                require(encElement != null && encElement.isString) {
                    "JWE 'enc' header parameter must be a string"
                }
                val encAlg = parseSupportedEncAlg(encElement.content, allowedEncAlgorithms)
                val encSpec = specForEncAlg(encAlg)
                require(parsed.iv.size == encSpec.ivLenBytes) {
                    "JWE IV must be ${encSpec.ivLenBytes} bytes for ${encElement.content}, got ${parsed.iv.size}"
                }
                require(parsed.authTag.size == encSpec.tagLenBytes) {
                    "JWE authentication tag must be ${encSpec.tagLenBytes} bytes for ${encElement.content}, got ${parsed.authTag.size}"
                }
                decryptHpkeKeyEncryptionRecipient(
                    parsed = parsed,
                    recipient = recipient,
                    joseHeader = joseHeader,
                    alg = alg,
                    encAlg = encAlg,
                    encSpec = encSpec,
                    jweAad = jweAad,
                    recipientKeys = recipientKeys,
                    expectedApv = expectedApv,
                    requireApv = requireApv,
                    info = info,
                    psk = psk,
                    pskResolver = pskResolver,
                    requirePsk = requirePsk,
                )
            }
            else -> throw IllegalArgumentException("Unsupported JWE 'alg': ${joseHeader["alg"]}")
        }
    }

    private suspend fun decryptMultiRecipientEntry(
        parsed: ParsedJwe,
        recipient: ParsedRecipient,
        joseHeader: JsonObject,
        encAlg: Algorithm,
        encSpec: EncAlgSpec,
        jweAad: ByteString,
        recipientKeys: List<AsymmetricKey>,
        allowedAlgAlgorithms: Set<Algorithm>?,
        expectedKid: String?,
        expectedApv: ByteString?,
        requireApv: Boolean,
        info: ByteString,
        psk: Psk?,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)?,
        requirePsk: Boolean,
    ): ByteString {
        val algElement = joseHeader["alg"] as? JsonPrimitive
        require(algElement != null && algElement.isString) {
            "JWE 'alg' header parameter must be a string"
        }
        val alg = parseKnownJweAlgOrNull(algElement.content)
            ?: throw IllegalArgumentException("Unsupported JWE 'alg': ${algElement.content}")
        require(alg.isJoseHpkeKeyEncryption) {
            "Algorithm $alg is not a JOSE-HPKE Key Encryption algorithm"
        }
        if (allowedAlgAlgorithms != null) {
            require(alg in allowedAlgAlgorithms) {
                "JWE 'alg' algorithm '${algElement.content}' is not allowed"
            }
        }
        if (parsed.protectedHeader != null) {
            JsonWebSignature.validateCriticalHeaders(
                header = parsed.protectedHeader,
                standardParameters = JsonWebSignature.STANDARD_JWE_HEADER_PARAMETERS,
                supportedCriticalHeaders = setOf("ek", "psk_id"),
            )
        }
        if (expectedKid != null) {
            val kidElement = joseHeader["kid"] as? JsonPrimitive
            require(kidElement != null && kidElement.isString && kidElement.content == expectedKid) {
                "JWE 'kid' header parameter does not match expected key id"
            }
        }
        return decryptHpkeKeyEncryptionRecipient(
            parsed = parsed,
            recipient = recipient,
            joseHeader = joseHeader,
            alg = alg,
            encAlg = encAlg,
            encSpec = encSpec,
            jweAad = jweAad,
            recipientKeys = recipientKeys,
            expectedApv = expectedApv,
            requireApv = requireApv,
            info = info,
            psk = psk,
            pskResolver = pskResolver,
            requirePsk = requirePsk,
        )
    }

    private suspend fun decryptEcdhEsRecipient(
        parsed: ParsedJwe,
        recipient: ParsedRecipient,
        joseHeader: JsonObject,
        jweAad: ByteString,
        recipientKeys: List<AsymmetricKey>,
        allowedEncAlgorithms: Set<Algorithm>?,
        expectedApv: ByteString?,
        requireApv: Boolean,
    ): ByteString {
        require(recipient.encryptedKey.isEmpty()) {
            "JWE encrypted key must be empty for ECDH-ES"
        }
        val encElement = joseHeader["enc"] as? JsonPrimitive
        require(encElement != null && encElement.isString) {
            "JWE 'enc' header parameter must be a string"
        }
        val encAlg = parseSupportedEncAlg(encElement.content, allowedEncAlgorithms)
        val spec = specForEncAlg(encAlg)

        val apu = extractOptionalBase64UrlHeaderParam(joseHeader, "apu")
        val apvElement = joseHeader["apv"]
        val apv = extractOptionalBase64UrlHeaderParam(joseHeader, "apv")
        if (apvElement == null) {
            require(!requireApv) { "JWE 'apv' header parameter is required" }
        } else if (expectedApv != null) {
            require(apv == expectedApv) {
                "JWE 'apv' does not match expected value"
            }
        }

        require(parsed.iv.size == spec.ivLenBytes) {
            "JWE IV must be ${spec.ivLenBytes} bytes for ${encElement.content}, got ${parsed.iv.size}"
        }
        require(parsed.authTag.size == spec.tagLenBytes) {
            "JWE authentication tag must be ${spec.tagLenBytes} bytes for ${encElement.content}, got ${parsed.authTag.size}"
        }

        val epkElement = joseHeader["epk"] as? JsonObject
            ?: throw IllegalArgumentException("JWE 'epk' header parameter must be a JSON object")
        val senderEphemeralKey = EcPublicKey.fromJwk(epkElement)
        require(senderEphemeralKey.curve.supportsKeyAgreement) {
            "JWE 'epk' curve ${senderEphemeralKey.curve} does not support key agreement"
        }

        val matchingKeys = recipientKeys.filter { key ->
            val pub = key.publicKey
            pub is EcPublicKey && pub.curve == senderEphemeralKey.curve
        }
        if (matchingKeys.isEmpty()) {
            val firstPub = recipientKeys.first().publicKey
            if (firstPub !is EcPublicKey) {
                throw IllegalArgumentException("JWE ECDH-ES recipient key must be an EcPublicKey")
            }
            throw IllegalArgumentException(
                "JWE 'epk' curve ${senderEphemeralKey.curve} does not match recipient key curve ${firstPub.curve}"
            )
        }

        val algId = encAlg.joseAlgorithmIdentifier!!.encodeToByteArray()
        var lastError: IllegalStateException? = null
        for (key in matchingKeys) {
            try {
                val contentEncryptionKey = key.keyAgreement(senderEphemeralKey).use { sharedSecret ->
                    concatKDF(
                        sharedSecretZ = sharedSecret,
                        keyDataLenBits = spec.keyDataLenBits,
                        algorithmId = buildByteString { appendInt32(algId.size); append(algId) },
                        partyUInfo = buildByteString { appendInt32(apu.size); append(apu) },
                        partyVInfo = buildByteString { appendInt32(apv.size); append(apv) },
                        suppPubInfo = buildByteString { appendInt32(spec.keyDataLenBits) }
                    )
                }
                return contentEncryptionKey.use { cek ->
                    decryptContent(
                        encAlg = encAlg,
                        spec = spec,
                        cek = cek,
                        iv = parsed.iv,
                        cipherText = parsed.cipherText,
                        authTag = parsed.authTag,
                        aad = jweAad,
                    )
                }
            } catch (e: IllegalStateException) {
                lastError = e
            }
        }
        throw lastError ?: IllegalStateException("JWE decryption failed")
    }

    private suspend fun decryptHpkeIntegratedRecipient(
        parsed: ParsedJwe,
        recipient: ParsedRecipient,
        joseHeader: JsonObject,
        alg: Algorithm,
        jweAad: ByteString,
        recipientKeys: List<AsymmetricKey>,
        allowedEncAlgorithms: Set<Algorithm>?,
        expectedApv: ByteString?,
        requireApv: Boolean,
        info: ByteString,
        psk: Psk?,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)?,
        requirePsk: Boolean,
    ): ByteString {
        // Section 5: protected header MUST contain 'alg'.
        require(parsed.protectedHeader != null && "alg" in parsed.protectedHeader) {
            "JWE 'alg' must be in the protected header for Integrated Encryption ($alg)"
        }
        // Section 5: 'enc' MUST NOT be present; if caller constrained allowedEncAlgorithms, reject.
        require("enc" !in joseHeader) {
            "JWE 'enc' header parameter must not be present for Integrated Encryption ($alg)"
        }
        require(allowedEncAlgorithms == null) {
            "JWE Integrated Encryption ($alg) has no 'enc' header and cannot satisfy allowedEncAlgorithms"
        }
        // Section 5: 'ek' MUST NOT be present.
        require("ek" !in joseHeader) {
            "JWE 'ek' header parameter must not be present for Integrated Encryption ($alg)"
        }
        // Section 5: 'psk_id', if present, MUST be in the protected header.
        if ("psk_id" in joseHeader) {
            require("psk_id" in parsed.protectedHeader) {
                "JWE 'psk_id' must be in the protected header for Integrated Encryption ($alg)"
            }
        }
        validateOptionalApvPolicyForHpke(parsed, recipient, expectedApv, requireApv)

        // Section 5: IV and Authentication Tag MUST be empty octet sequences.
        require(parsed.iv.isEmpty()) {
            "JWE IV must be empty for Integrated Encryption ($alg)"
        }
        require(parsed.authTag.isEmpty()) {
            "JWE authentication tag must be empty for Integrated Encryption ($alg)"
        }

        val suite = alg.hpkeCipherSuite!!
        validateHpkePlatformSupport(alg, suite)
        require(recipient.encryptedKey.size == suite.kem.nEnc) {
            "JWE encrypted key (encapsulated secret) must be ${suite.kem.nEnc} bytes for $alg, " +
                "got ${recipient.encryptedKey.size}"
        }
        require(parsed.cipherText.size >= HPKE_AEAD_TAG_LEN_BYTES) {
            "JWE ciphertext is too short for Integrated Encryption ($alg)"
        }

        val matchingKeys = selectMatchingHpkeKeys(recipientKeys, suite, alg)
        val (pskBytes, pskId) = resolvePskForDecrypt(
            joseHeader = joseHeader,
            psk = psk,
            pskResolver = pskResolver,
            requirePsk = requirePsk,
        )
        try {
            var lastError: IllegalStateException? = null
            for (key in matchingKeys) {
                val pskCopy = pskBytes?.copyOf()
                try {
                    return hpkeOpen(
                        alg = alg,
                        recipientKey = key,
                        encapsulatedKey = recipient.encryptedKey,
                        info = info,
                        aad = jweAad,
                        ciphertext = parsed.cipherText,
                        pskBytes = pskCopy,
                        pskId = pskId,
                    )
                } catch (e: IllegalStateException) {
                    lastError = e
                }
            }
            throw lastError ?: IllegalStateException("JWE HPKE decryption failed")
        } finally {
            pskBytes?.secureZero()
        }
    }

    private suspend fun decryptHpkeKeyEncryptionRecipient(
        parsed: ParsedJwe,
        recipient: ParsedRecipient,
        joseHeader: JsonObject,
        alg: Algorithm,
        encAlg: Algorithm,
        encSpec: EncAlgSpec,
        jweAad: ByteString,
        recipientKeys: List<AsymmetricKey>,
        expectedApv: ByteString?,
        requireApv: Boolean,
        info: ByteString,
        psk: Psk?,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)?,
        requirePsk: Boolean,
    ): ByteString {
        validateOptionalApvPolicyForHpke(parsed, recipient, expectedApv, requireApv)

        val suite = alg.hpkeCipherSuite!!
        validateHpkePlatformSupport(alg, suite)

        val ekElement = joseHeader["ek"] as? JsonPrimitive
        require(ekElement != null && ekElement.isString && ekElement.content.isNotEmpty()) {
            "JWE 'ek' header parameter must be a non-empty string for Key Encryption ($alg)"
        }
        val encapsulatedKey = decodeStrictBase64Url(ekElement.content, "ek")
        require(encapsulatedKey.size == suite.kem.nEnc) {
            "JWE 'ek' must be ${suite.kem.nEnc} bytes for $alg, got ${encapsulatedKey.size}"
        }

        val expectedCekBytes = encSpec.keyDataLenBits / 8
        val expectedEncryptedKeyBytes = expectedCekBytes + HPKE_AEAD_TAG_LEN_BYTES
        require(recipient.encryptedKey.size == expectedEncryptedKeyBytes) {
            "JWE encrypted key must be $expectedEncryptedKeyBytes bytes for $alg with $encAlg, " +
                "got ${recipient.encryptedKey.size}"
        }

        val matchingKeys = selectMatchingHpkeKeys(recipientKeys, suite, alg)
        val recipientInfo = buildRecipientStructure(encAlg, info)
        val (pskBytes, pskId) = resolvePskForDecrypt(
            joseHeader = joseHeader,
            psk = psk,
            pskResolver = pskResolver,
            requirePsk = requirePsk,
        )
        try {
            var lastError: IllegalStateException? = null
            for (key in matchingKeys) {
                val pskCopy = pskBytes?.copyOf()
                var cekBytes: ByteArray? = null
                try {
                    cekBytes = hpkeOpenBytes(
                        alg = alg,
                        recipientKey = key,
                        encapsulatedKey = encapsulatedKey.wrapAsByteStringUnsafe(),
                        info = recipientInfo,
                        aad = byteArrayOf(),
                        ciphertext = recipient.encryptedKey,
                        pskBytes = pskCopy,
                        pskId = pskId,
                    )
                    if (cekBytes.size != expectedCekBytes) {
                        throw IllegalStateException(
                            "Decrypted CEK length ${cekBytes.size} does not match expected $expectedCekBytes"
                        )
                    }
                    return SecretKey(cekBytes).use { cek ->
                        decryptContent(
                            encAlg = encAlg,
                            spec = encSpec,
                            cek = cek,
                            iv = parsed.iv,
                            cipherText = parsed.cipherText,
                            authTag = parsed.authTag,
                            aad = jweAad,
                        )
                    }
                } catch (e: IllegalStateException) {
                    lastError = e
                } finally {
                    cekBytes?.secureZero()
                }
            }
            throw lastError ?: IllegalStateException("JWE HPKE Key Encryption decryption failed")
        } finally {
            pskBytes?.secureZero()
        }
    }

    private fun validateOptionalApvPolicyForHpke(
        parsed: ParsedJwe,
        recipient: ParsedRecipient,
        expectedApv: ByteString?,
        requireApv: Boolean,
    ) {
        require(parsed.unprotectedHeader == null || "apv" !in parsed.unprotectedHeader) {
            "JWE 'apv' header parameter must not appear in unprotected headers for JOSE-HPKE"
        }
        require(recipient.unprotectedHeader == null || "apv" !in recipient.unprotectedHeader) {
            "JWE 'apv' header parameter must not appear in unprotected headers for JOSE-HPKE"
        }
        val protectedHeader = parsed.protectedHeader
        val apvElement = protectedHeader?.get("apv")
        if (apvElement == null) {
            require(!requireApv) { "JWE 'apv' header parameter is required" }
        } else {
            val apv = extractOptionalBase64UrlHeaderParam(protectedHeader, "apv")
            if (expectedApv != null) {
                require(apv == expectedApv) {
                    "JWE 'apv' does not match expected value"
                }
            }
        }
    }

    private fun selectMatchingHpkeKeys(
        recipientKeys: List<AsymmetricKey>,
        suite: Hpke.CipherSuite,
        alg: Algorithm,
    ): List<AsymmetricKey> {
        val expectedCurve = suite.kem.curve
        if (expectedCurve != null) {
            val matching = recipientKeys.filter { key ->
                val pub = key.publicKey
                pub is EcPublicKey && pub.curve == expectedCurve
            }
            if (matching.isEmpty()) {
                val firstPub = recipientKeys.first().publicKey
                if (firstPub !is EcPublicKey) {
                    throw IllegalArgumentException("JWE $alg recipient key must be an EcPublicKey")
                }
                throw IllegalArgumentException(
                    "Recipient key curve ${firstPub.curve} does not match $expectedCurve required by $alg"
                )
            }
            return matching
        }
        val kemAlg = suite.kem.kemAlgorithm
            ?: throw IllegalArgumentException("Unsupported HPKE KEM ${suite.kem} for $alg")
        return when {
            kemAlg.isMlKem -> {
                val matching = recipientKeys.filter { key ->
                    val pub = key.publicKey
                    pub is MlKemPublicKey && pub.algorithm == kemAlg
                }
                if (matching.isEmpty()) {
                    val firstPub = recipientKeys.first().publicKey
                    if (firstPub !is MlKemPublicKey) {
                        throw IllegalArgumentException("JWE $alg recipient key must be an MlKemPublicKey")
                    }
                    throw IllegalArgumentException(
                        "Recipient key algorithm ${firstPub.algorithm} does not match $kemAlg required by $alg"
                    )
                }
                matching
            }
            kemAlg.isHybridKem -> {
                val matching = recipientKeys.filter { key ->
                    val pub = key.publicKey
                    pub is HybridKemPublicKey && pub.algorithm == kemAlg
                }
                if (matching.isEmpty()) {
                    val firstPub = recipientKeys.first().publicKey
                    if (firstPub !is HybridKemPublicKey) {
                        throw IllegalArgumentException("JWE $alg recipient key must be a HybridKemPublicKey")
                    }
                    throw IllegalArgumentException(
                        "Recipient key algorithm ${firstPub.algorithm} does not match $kemAlg required by $alg"
                    )
                }
                matching
            }
            else -> throw IllegalArgumentException("Unsupported HPKE KEM ${suite.kem} for $alg")
        }
    }

    private fun isQuantumResistantMultiRecipientJweAlg(
        algStr: String?,
        parsedAlg: Algorithm?,
    ): Boolean = algStr != null &&
        parsedAlg != null &&
        parsedAlg.isJoseHpkeKeyEncryption &&
        parsedAlg.isJoseHpkeQuantumResistant

    private suspend fun resolvePskForDecrypt(
        joseHeader: JsonObject,
        psk: Psk?,
        pskResolver: (suspend (pskId: ByteString) -> SecretKey?)?,
        requirePsk: Boolean,
    ): Pair<ByteArray?, ByteString?> {
        val pskIdElement = joseHeader["psk_id"]
        if (pskIdElement == null) {
            require(psk == null && !requirePsk) {
                "HPKE PSK mode is required but JWE header omits 'psk_id'"
            }
            return Pair(null, null)
        }
        val pskIdPrim = pskIdElement as? JsonPrimitive
        require(pskIdPrim != null && pskIdPrim.isString && pskIdPrim.content.isNotEmpty()) {
            "JWE 'psk_id' header parameter must be a non-empty string"
        }
        val headerPskId = decodeStrictBase64Url(pskIdPrim.content, "psk_id").wrapAsByteStringUnsafe()
        require(headerPskId.isNotEmpty()) {
            "JWE 'psk_id' must decode to a non-empty byte sequence"
        }

        if (psk != null) {
            require(psk.id == headerPskId) {
                "JWE 'psk_id' does not match expected PSK id"
            }
            val pskBytes = psk.key.encoded
            require(pskBytes.isNotEmpty()) { "PSK key must not be empty" }
            return Pair(pskBytes, headerPskId)
        }
        if (pskResolver != null) {
            val resolvedKey = pskResolver(headerPskId)
                ?: throw IllegalArgumentException("No pre-shared key found for JWE 'psk_id'")
            val pskBytes = resolvedKey.encoded
            require(pskBytes.isNotEmpty()) { "Resolved PSK key must not be empty" }
            return Pair(pskBytes, headerPskId)
        }
        throw IllegalArgumentException(
            "JWE specifies 'psk_id' (HPKE mode_psk) but no PSK or pskResolver was provided"
        )
    }

    private fun parseSupportedEncAlg(
        encName: String,
        allowedEncAlgorithms: Set<Algorithm>?,
    ): Algorithm {
        val encAlg = Algorithm.fromJoseAlgorithmIdentifier(encName)
        val spec = specForEncAlg(encAlg)
        require(spec.cipherAlg in Crypto.supportedEncryptionAlgorithms) {
            "encAlg $encAlg is not supported on this platform"
        }
        if (allowedEncAlgorithms != null) {
            require(encAlg in allowedEncAlgorithms) {
                "JWE 'enc' algorithm '$encName' is not allowed"
            }
        }
        return encAlg
    }

    private fun parseKnownJweAlgOrNull(algName: String): Algorithm? {
        val alg = try {
            Algorithm.fromJoseAlgorithmIdentifier(algName)
        } catch (_: IllegalArgumentException) {
            return null
        }
        return if (alg == Algorithm.ECDH_ES || alg.isJoseHpke) alg else null
    }

    private fun mergeDisjointHeaders(
        protectedHeader: JsonObject?,
        unprotectedHeader: JsonObject?,
        recipientHeader: JsonObject?,
        recipientIndex: Int,
    ): JsonObject {
        val seen = HashSet<String>()
        return buildJsonObject {
            protectedHeader?.forEach { (k, v) ->
                seen.add(k)
                put(k, v)
            }
            unprotectedHeader?.forEach { (k, v) ->
                require(seen.add(k)) {
                    "Duplicate JWE header parameter '$k' across protected and unprotected headers"
                }
                put(k, v)
            }
            recipientHeader?.forEach { (k, v) ->
                require(seen.add(k)) {
                    "Duplicate JWE header parameter '$k' in recipient[$recipientIndex] header"
                }
                put(k, v)
            }
        }
    }

    private fun computeJweAad(protectedHeaderB64: String, aadB64: String?): ByteString =
        if (aadB64 == null) {
            protectedHeaderB64.encodeToByteString()
        } else {
            "$protectedHeaderB64.$aadB64".encodeToByteString()
        }

    /**
     * Builds the binary `Recipient_structure` used as the HPKE `info` parameter for JOSE-HPKE
     * Key Encryption (`draft-ietf-jose-hpke-encrypt-22` Section 6.1).
     *
     * Encoding: `ASCII("JOSE-HPKE rcpt") || BYTE(255) || ASCII(enc) || BYTE(255) || recipient_extra_info`.
     */
    internal fun buildRecipientStructure(
        encAlg: Algorithm,
        recipientExtraInfo: ByteString = ByteString(),
    ): ByteString {
        val encId = encAlg.joseAlgorithmIdentifier
            ?: throw IllegalArgumentException("encAlg $encAlg has no JOSE identifier")
        return buildByteString {
            append("JOSE-HPKE rcpt".encodeToByteArray())
            append(0xFF.toByte())
            append(encId.encodeToByteArray())
            append(0xFF.toByte())
            append(recipientExtraInfo)
        }
    }

    private fun parseProtectedHeader(protectedHeaderB64: String): JsonObject {
        val headerBytes = decodeStrictBase64Url(protectedHeaderB64, "protected header")
        val headerString = decodeStrictUtf8(headerBytes, "JWE protected header")
        return parseJsonObjectStrict(headerString, "JWE protected header")
    }

    private fun parseJsonObjectStrict(jsonString: String, context: String): JsonObject {
        checkJsonNestingDepth(jsonString)
        StrictJsonScanner(jsonString).validate()
        return try {
            Json.decodeFromStringBounded(
                deserializer = JsonObject.serializer(),
                string = jsonString,
            )
        } catch (e: SerializationException) {
            throw IllegalArgumentException("Malformed JSON in $context", e)
        }
    }

    private fun decodeStrictUtf8(bytes: ByteString, context: String): String =
        bytes.withUnsafeByteArray { decodeStrictUtf8(it, context) }

    private fun decodeStrictUtf8(bytes: ByteArray, context: String): String = try {
        bytes.decodeToString(throwOnInvalidSequence = true)
    } catch (e: CharacterCodingException) {
        throw IllegalArgumentException("Invalid UTF-8 in $context", e)
    }

    @OptIn(ExperimentalEncodingApi::class)
    private fun decodeStrictBase64Url(encoded: String, fieldName: String): ByteArray {
        if (encoded.isEmpty()) {
            return ByteArray(0)
        }
        for (i in encoded.indices) {
            val c = encoded[i]
            val valid = (c in 'A'..'Z') || (c in 'a'..'z') || (c in '0'..'9') || c == '-' || c == '_'
            if (!valid) {
                throw IllegalArgumentException("JWE $fieldName contains invalid base64url character")
            }
        }
        val rem = encoded.length % 4
        if (rem == 1) {
            throw IllegalArgumentException("JWE $fieldName has invalid base64url length")
        }
        if (rem == 2 || rem == 3) {
            val lastVal = base64UrlSextet(encoded[encoded.length - 1])
            val unusedMask = if (rem == 2) 0x0F else 0x03
            if ((lastVal and unusedMask) != 0) {
                throw IllegalArgumentException("JWE $fieldName has non-canonical base64url trailing bits")
            }
        }
        return Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT).decode(encoded)
    }

    private fun base64UrlSextet(c: Char): Int = when (c) {
        in 'A'..'Z' -> c - 'A'
        in 'a'..'z' -> c - 'a' + 26
        in '0'..'9' -> c - '0' + 52
        '-' -> 62
        '_' -> 63
        else -> throw IllegalArgumentException("Invalid base64url character")
    }

    /**
     * Single-pass RFC 8259 scanner enforcing no duplicate keys within any JSON object (after
     * unescaping `\uXXXX` and other string escapes). Call [checkJsonNestingDepth] beforehand to
     * bound recursion depth.
     */
    private class StrictJsonScanner(private val json: String) {
        private var pos = 0

        fun validate() {
            skipWhitespace()
            parseValue()
            skipWhitespace()
            require(pos == json.length) { "Unexpected trailing content in JSON" }
        }

        private fun skipWhitespace() {
            while (pos < json.length) {
                when (json[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }

        private fun parseValue() {
            require(pos < json.length) { "Unexpected end of JSON" }
            when (json[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                else -> parsePrimitive()
            }
        }

        private fun parseObject() {
            pos++ // '{'
            skipWhitespace()
            if (pos < json.length && json[pos] == '}') {
                pos++
                return
            }
            val keys = HashSet<String>()
            while (true) {
                require(pos < json.length && json[pos] == '"') {
                    "Expected string key in JSON object"
                }
                val key = parseString()
                require(keys.add(key)) { "Duplicate key '$key' in JSON object" }
                skipWhitespace()
                require(pos < json.length && json[pos] == ':') {
                    "Expected ':' after JSON object key"
                }
                pos++
                skipWhitespace()
                parseValue()
                skipWhitespace()
                require(pos < json.length) { "Unterminated JSON object" }
                when (json[pos]) {
                    ',' -> {
                        pos++
                        skipWhitespace()
                    }
                    '}' -> {
                        pos++
                        return
                    }
                    else -> throw IllegalArgumentException("Expected ',' or '}' in JSON object")
                }
            }
        }

        private fun parseArray() {
            pos++ // '['
            skipWhitespace()
            if (pos < json.length && json[pos] == ']') {
                pos++
                return
            }
            while (true) {
                parseValue()
                skipWhitespace()
                require(pos < json.length) { "Unterminated JSON array" }
                when (json[pos]) {
                    ',' -> {
                        pos++
                        skipWhitespace()
                    }
                    ']' -> {
                        pos++
                        return
                    }
                    else -> throw IllegalArgumentException("Expected ',' or ']' in JSON array")
                }
            }
        }

        private fun parseString(): String {
            pos++ // '"'
            val sb = StringBuilder()
            while (pos < json.length) {
                val c = json[pos++]
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> {
                        require(pos < json.length) { "Unterminated escape sequence in JSON string" }
                        when (val esc = json[pos++]) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                require(pos + 4 <= json.length) {
                                    "Truncated unicode escape in JSON string"
                                }
                                var code = 0
                                for (i in 0 until 4) {
                                    val h = json[pos++]
                                    val digit = when (h) {
                                        in '0'..'9' -> h - '0'
                                        in 'a'..'f' -> h - 'a' + 10
                                        in 'A'..'F' -> h - 'A' + 10
                                        else -> throw IllegalArgumentException(
                                            "Invalid hex digit in JSON unicode escape"
                                        )
                                    }
                                    code = (code shl 4) or digit
                                }
                                sb.append(code.toChar())
                            }
                            else -> throw IllegalArgumentException("Invalid escape '\\$esc' in JSON string")
                        }
                    }
                    c.code < 0x20 -> throw IllegalArgumentException(
                        "Unescaped control character in JSON string"
                    )
                    else -> sb.append(c)
                }
            }
            throw IllegalArgumentException("Unterminated JSON string")
        }

        private fun parsePrimitive() {
            val start = pos
            while (pos < json.length) {
                when (json[pos]) {
                    ' ', '\t', '\r', '\n', ',', ']', '}' -> break
                    else -> pos++
                }
            }
            require(pos > start) { "Unexpected token in JSON" }
        }
    }

    private fun extractOptionalBase64UrlHeaderParam(
        header: JsonObject,
        paramName: String,
    ): ByteString {
        val element = header[paramName] ?: return ByteString()
        val primitive = element as? JsonPrimitive
        require(primitive != null && primitive.isString) {
            "JWE '$paramName' header parameter must be a string"
        }
        return ByteString(decodeStrictBase64Url(primitive.content, paramName))
    }

    internal fun extractProtectedHeaderApvBytes(encryptedJwt: String): ByteString? {
        val splits = encryptedJwt.split(".")
        require(splits.size == 5) { "Malformed JWE" }
        val protectedHeader = parseProtectedHeader(splits[0])
        return protectedHeader["apv"]?.let { element ->
            val primitive = element as? JsonPrimitive
            require(primitive != null && primitive.isString) {
                "JWE 'apv' header parameter must be a string"
            }
            ByteString(decodeStrictBase64Url(primitive.content, "apv"))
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
        keyDataLenBits: Int,
        algorithmId: ByteString,
        partyUInfo: ByteString,
        partyVInfo: ByteString,
        suppPubInfo: ByteString,
    ): SecretKey {
        val keyDataLenBytes = keyDataLenBits / 8
        val reps = ceil(keyDataLenBytes.toDouble() / 32.0).toInt()
        val ssBytes = sharedSecretZ.encoded
        val derivedKey = ByteArray(reps * 32)
        val inputLen = 4 + ssBytes.size + algorithmId.size + partyUInfo.size + partyVInfo.size + suppPubInfo.size
        val toDigest = ByteArray(inputLen)
        try {
            var offset = 4
            ssBytes.copyInto(toDigest, offset); offset += ssBytes.size
            algorithmId.copyInto(toDigest, offset); offset += algorithmId.size
            partyUInfo.copyInto(toDigest, offset); offset += partyUInfo.size
            partyVInfo.copyInto(toDigest, offset); offset += partyVInfo.size
            suppPubInfo.copyInto(toDigest, offset)

            var outOffset = 0
            for (round in 1..reps) {
                toDigest[0] = (round ushr 24).toByte()
                toDigest[1] = (round ushr 16).toByte()
                toDigest[2] = (round ushr 8).toByte()
                toDigest[3] = round.toByte()
                // SuppPrivInfo is omitted for ECDH-ES+AxxxKW as per RFC 7518
                val roundDigest = Crypto.digestBytes(Algorithm.SHA256, toDigest)
                try {
                    roundDigest.copyInto(derivedKey, outOffset)
                } finally {
                    roundDigest.secureZero()
                }
                outOffset += 32
            }
            val keyBytes = derivedKey.copyOfRange(0, keyDataLenBytes)
            return try {
                SecretKey(keyBytes)
            } finally {
                keyBytes.secureZero()
            }
        } finally {
            ssBytes.secureZero()
            toDigest.secureZero()
            derivedKey.secureZero()
        }
    }
}
