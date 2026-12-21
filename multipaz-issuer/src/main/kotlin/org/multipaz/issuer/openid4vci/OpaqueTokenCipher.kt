package org.multipaz.issuer.openid4vci

import kotlinx.coroutines.CancellationException
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Uint
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.SecretKey
import org.multipaz.crypto.secureZero
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.util.concurrent.ConcurrentHashMap
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration

/**
 * Standard OpenID4VCI purpose tags bound as AES-256-GCM associated data (AAD) in tokens produced
 * by [OpaqueTokenCipher].
 *
 * @property tag Single-byte domain-separation tag stored in plaintext prefix and authenticated via AAD.
 */
enum class OpaqueTokenPurpose(val tag: Byte) {
    /** Pushed Authorization Request `request_uri` opaque code. */
    PAR_CODE(1),

    /** OAuth 2.0 Authorization Code. */
    AUTHORIZATION_CODE(2),

    /** OpenID4VCI Pre-Authorized Code. */
    PRE_AUTHORIZED_CODE(3),

    /** DPoP-bound OAuth 2.0 Access Token. */
    ACCESS_TOKEN(4),

    /** DPoP-bound OAuth 2.0 Refresh Token. */
    REFRESH_TOKEN(5),
}

/**
 * AES-256-GCM authenticated cipher for encrypting and decrypting opaque short-lived protocol tokens
 * (PAR codes, authorization codes, pre-authorized codes, access tokens, refresh tokens, and optional
 * host-defined domain tokens).
 *
 * Each token embeds a single-byte purpose tag (also passed as GCM AAD so cross-purpose substitution
 * fails decryption), the UTF-8 identifier bytes (up to 255 bytes), and a CBOR-encoded epoch-second
 * expiration timestamp.
 *
 * Call [close] during shutdown to zeroize the underlying symmetric key material.
 *
 * @param secretKey Symmetric 256-bit AES key used for GCM encryption and decryption.
 * @param clock Clock source used to compute and validate expiration timestamps.
 * @param random Cryptographically secure random source used to generate 96-bit GCM nonces.
 */
class OpaqueTokenCipher(
    private val secretKey: SecretKey,
    private val clock: Clock = Clock.System,
    private val random: Random = Crypto.secureRandom,
) : AutoCloseable {

    /**
     * Encrypts [id] bound to [purpose] and expiring after [expiresIn].
     *
     * @param purpose Standard [OpaqueTokenPurpose] domain tag.
     * @param id Identifier string to encrypt (UTF-8 encoding must not exceed 255 bytes).
     * @param expiresIn Positive token lifetime.
     * @return Base64url-encoded nonce + GCM ciphertext token.
     * @throws IllegalArgumentException if [id] exceeds 255 UTF-8 bytes or [expiresIn] is non-positive.
     */
    suspend fun encrypt(
        purpose: OpaqueTokenPurpose,
        id: String,
        expiresIn: Duration,
    ): String = encrypt(purpose.tag, id, expiresIn)

    /**
     * Decrypts and validates a token produced by [encrypt] for [expectedPurpose].
     *
     * @param expectedPurpose Expected [OpaqueTokenPurpose] domain tag.
     * @param token Base64url-encoded opaque token string.
     * @return Decrypted identifier string.
     * @throws IllegalArgumentException if [token] is malformed, fails authentication, has the wrong
     *   purpose tag, or is expired.
     */
    suspend fun decrypt(
        expectedPurpose: OpaqueTokenPurpose,
        token: String,
    ): String = decrypt(expectedPurpose.tag, token)

    /**
     * Encrypts [id] bound to a caller-specified single-byte [purposeTag] and expiring after [expiresIn].
     *
     * Host applications that share the same key material for custom domain tokens (for example,
     * admin session cookies) should reserve tag values outside `1..5` (used by [OpaqueTokenPurpose]).
     *
     * @param purposeTag Single-byte domain-separation tag authenticated via GCM AAD.
     * @param id Identifier string to encrypt (UTF-8 encoding must not exceed 255 bytes).
     * @param expiresIn Positive token lifetime.
     * @return Base64url-encoded nonce + GCM ciphertext token.
     * @throws IllegalArgumentException if [id] exceeds 255 UTF-8 bytes or [expiresIn] is non-positive.
     */
    suspend fun encrypt(
        purposeTag: Byte,
        id: String,
        expiresIn: Duration,
    ): String {
        val idBytes = id.encodeToByteArray()
        require(idBytes.size <= MAX_ID_BYTES) { "Opaque token id exceeds $MAX_ID_BYTES bytes" }
        require(expiresIn > Duration.ZERO) { "Opaque token expiresIn must be positive" }
        val expiration = clock.now() + expiresIn
        require(expiration.epochSeconds >= 0L) { "Opaque token expiration must be non-negative" }
        val payload = ByteStringBuilder().apply {
            append(purposeTag)
            append(idBytes.size.toByte())
            append(idBytes)
            append(Cbor.encode(Uint(expiration.epochSeconds.toULong())).toByteArray())
        }.toByteString()
        val iv = ByteString(random.nextBytes(GCM_IV_BYTES))
        val aad = ByteString(byteArrayOf(purposeTag))
        val ciphertext = Crypto.encrypt(
            algorithm = Algorithm.A256GCM,
            key = secretKey,
            nonce = iv,
            messagePlaintext = payload,
            aad = aad,
        )
        return ByteStringBuilder(GCM_IV_BYTES + ciphertext.size).apply {
            append(iv.toByteArray())
            append(ciphertext.toByteArray())
        }.toByteString().toBase64Url()
    }

    /**
     * Decrypts and validates a token produced by [encrypt] for [expectedPurposeTag].
     *
     * @param expectedPurposeTag Expected single-byte domain-separation tag.
     * @param token Base64url-encoded opaque token string.
     * @return Decrypted identifier string.
     * @throws IllegalArgumentException if [token] is malformed, fails authentication, has the wrong
     *   purpose tag, or is expired.
     */
    suspend fun decrypt(
        expectedPurposeTag: Byte,
        token: String,
    ): String {
        require(token.isNotBlank() && token.length <= MAX_OPAQUE_CODE_LENGTH) {
            "Malformed opaque token"
        }
        val combined = try {
            token.fromBase64Url()
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Malformed opaque token encoding", e)
        }
        if (combined.size <= GCM_IV_BYTES + GCM_TAG_BYTES) {
            throw IllegalArgumentException("Opaque token too short")
        }
        val iv = combined.substring(0, GCM_IV_BYTES)
        val ciphertext = combined.substring(GCM_IV_BYTES, combined.size)
        val aad = ByteString(byteArrayOf(expectedPurposeTag))
        val plaintext = try {
            Crypto.decrypt(
                algorithm = Algorithm.A256GCM,
                key = secretKey,
                nonce = iv,
                messageCiphertext = ciphertext,
                aad = aad,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            throw IllegalArgumentException("Invalid opaque token", e)
        }
        val buf = plaintext.toByteArray()
        if (buf.size < 3) {
            throw IllegalArgumentException("Truncated opaque token payload")
        }
        if (buf[0] != expectedPurposeTag) {
            throw IllegalArgumentException("Unexpected opaque token type")
        }
        val idLen = buf[1].toInt() and 0xFF
        if (2 + idLen >= buf.size) {
            throw IllegalArgumentException("Corrupt opaque token length")
        }
        val (endOffset, expItem) = try {
            Cbor.decode(plaintext, 2 + idLen)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Corrupt opaque token expiration", e)
        }
        if (endOffset != buf.size || expItem !is Uint) {
            throw IllegalArgumentException("Corrupt opaque token trailer")
        }
        val nowEpoch = clock.now().epochSeconds
        val expULong = expItem.value
        if (expULong > Long.MAX_VALUE.toULong() || expULong.toLong() < nowEpoch) {
            throw IllegalArgumentException("Opaque token expired")
        }
        return buf.copyOfRange(2, 2 + idLen).decodeToString()
    }

    /**
     * Closes and wipes the underlying [secretKey].
     */
    override fun close() {
        try {
            secretKey.close()
        } catch (_: Exception) {
        }
    }

    companion object {
        /** Default [Storage] table name storing the persisted 256-bit opaque token key. */
        const val DEFAULT_TABLE_NAME = "issuer_keys"

        /** Default row key within [DEFAULT_TABLE_NAME] holding the persisted 256-bit secret. */
        const val DEFAULT_KEY_NAME = "opaque_secret_v1"

        private const val SECRET_KEY_BYTES = 32
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BYTES = 16
        private const val MAX_ID_BYTES = 255
        private const val MAX_OPAQUE_CODE_LENGTH = 1024

        private val tableSpecs = ConcurrentHashMap<String, StorageTableSpec>()

        private fun tableSpecFor(tableName: String): StorageTableSpec =
            tableSpecs.computeIfAbsent(tableName) {
                StorageTableSpec(
                    name = it,
                    supportPartitions = false,
                    supportExpiration = false,
                )
            }

        /**
         * Loads an existing 256-bit AES key from [storage] under [tableName]/[keyName], or
         * generates and persists a new random key if none is present.
         *
         * @param storage Multipaz [Storage] instance used to persist the symmetric key.
         * @param tableName Table name in [storage] (defaults to `"issuer_keys"`).
         * @param keyName Row key holding the raw 32-byte secret (defaults to `"opaque_secret_v1"`).
         * @param clock Clock source used for token expiration.
         * @param random Cryptographically secure random source for key and nonce generation.
         * @return Initialized [OpaqueTokenCipher] backed by the loaded or created key.
         * @throws IllegalArgumentException if an existing stored key is not exactly 32 bytes long.
         */
        suspend fun loadOrCreate(
            storage: Storage,
            tableName: String = DEFAULT_TABLE_NAME,
            keyName: String = DEFAULT_KEY_NAME,
            clock: Clock = Clock.System,
            random: Random = Crypto.secureRandom,
        ): OpaqueTokenCipher {
            val table = storage.getTable(tableSpecFor(tableName))
            val existing = table.get(keyName)
            val secretKey = if (existing != null) {
                val raw = existing.toByteArray()
                try {
                    require(raw.size == SECRET_KEY_BYTES) {
                        "Stored opaque secret key must be $SECRET_KEY_BYTES bytes"
                    }
                    SecretKey(raw)
                } finally {
                    raw.secureZero()
                }
            } else {
                val raw = random.nextBytes(SECRET_KEY_BYTES)
                try {
                    table.insert(key = keyName, data = ByteString(raw))
                    SecretKey(raw)
                } finally {
                    raw.secureZero()
                }
            }
            return OpaqueTokenCipher(
                secretKey = secretKey,
                clock = clock,
                random = random,
            )
        }
    }
}
