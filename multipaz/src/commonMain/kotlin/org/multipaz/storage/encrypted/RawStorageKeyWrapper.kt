package org.multipaz.storage.encrypted

import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.SecretKey
import org.multipaz.crypto.secureZero
import org.multipaz.storage.StorageDecryptionException
import org.multipaz.util.SynchronizedLock
import org.multipaz.util.withLock
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random

/**
 * A [StorageKeyWrapper] that wraps and unwraps DEKs using a caller-provided 256-bit [SecretKey]
 * and AES-256-GCM.
 *
 * Each wrapped blob has the binary layout:
 * `formatVersion (1 byte: 0x01) || nonce (12 bytes) || ciphertextWithTag (>= 16 bytes)`.
 * Both [context] and `keyId` are authenticated in CBOR-encoded AAD
 * (`[formatVersion, "RawStorageKeyWrapper", context, keyId]`). Callers reusing a single
 * [masterKey] across multiple databases should pass a distinct [context] per database so wrapped
 * DEKs cannot be swapped across databases.
 *
 * A defensive copy of [masterKey] is stored internally. Because [EncryptedStorage.close] does not
 * close its [StorageKeyWrapper], callers should invoke [close] (or use `kotlin.use`) when this
 * wrapper is no longer needed to zeroize the copied master key material.
 *
 * @param masterKey a non-destroyed 256-bit (32-byte) AES key.
 * @param context optional domain-separation string (for example, a database identifier) bound
 *   into GCM AAD; defaults to `""`.
 * @param random random source used to generate wrapping nonces; defaults to [Crypto.secureRandom].
 * @throws IllegalStateException if [masterKey] has already been destroyed.
 * @throws IllegalArgumentException if [masterKey] is not 32 bytes.
 */
class RawStorageKeyWrapper @Throws(
    IllegalStateException::class,
    IllegalArgumentException::class
) constructor(
    masterKey: SecretKey,
    private val context: String = "",
    private val random: Random = Crypto.secureRandom
) : StorageKeyWrapper, AutoCloseable {
    private val lock = SynchronizedLock()
    private val masterKeyCopy: SecretKey
    private var closed: Boolean = false

    init {
        masterKey.checkNotDestroyed()
        require(masterKey.size == MASTER_KEY_SIZE_BYTES) {
            "Master key must be $MASTER_KEY_SIZE_BYTES bytes (256 bits), got ${masterKey.size}"
        }
        masterKeyCopy = SecretKey(masterKey)
    }

    override suspend fun wrapKey(keyId: String, plaintextKey: SecretKey): ByteString {
        require(keyId.isNotBlank()) { "keyId must not be blank" }
        plaintextKey.checkNotDestroyed()
        return borrowMasterKey().use { key ->
            val nonce = random.nextBytes(NONCE_SIZE_BYTES)
            val rawPlaintext = plaintextKey.toByteArray()
            val ciphertextWithTag = try {
                Crypto.encryptBytes(
                    algorithm = Algorithm.A256GCM,
                    key = key,
                    nonce = nonce,
                    messagePlaintext = rawPlaintext,
                    aad = buildAad(keyId)
                )
            } finally {
                rawPlaintext.secureZero()
            }
            val result = ByteArray(1 + NONCE_SIZE_BYTES + ciphertextWithTag.size)
            result[0] = FORMAT_VERSION
            nonce.copyInto(result, destinationOffset = 1)
            ciphertextWithTag.copyInto(result, destinationOffset = 1 + NONCE_SIZE_BYTES)
            ByteString(result)
        }
    }

    override suspend fun unwrapKey(keyId: String, wrappedKey: ByteString): SecretKey {
        require(keyId.isNotBlank()) { "keyId must not be blank" }
        val bytes = wrappedKey.toByteArray()
        if (bytes.size < MIN_WRAPPED_SIZE_BYTES) {
            throw StorageDecryptionException(
                "Wrapped key blob for '$keyId' is too short (${bytes.size} bytes)"
            )
        }
        if (bytes[0] != FORMAT_VERSION) {
            throw StorageDecryptionException(
                "Unsupported wrapped key format version: ${bytes[0].toInt() and 0xFF}"
            )
        }
        val nonce = bytes.copyOfRange(1, 1 + NONCE_SIZE_BYTES)
        val ciphertextWithTag = bytes.copyOfRange(1 + NONCE_SIZE_BYTES, bytes.size)
        return borrowMasterKey().use { key ->
            val decrypted = try {
                Crypto.decryptBytes(
                    algorithm = Algorithm.A256GCM,
                    key = key,
                    nonce = nonce,
                    messageCiphertext = ciphertextWithTag,
                    aad = buildAad(keyId)
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                throw StorageDecryptionException("Failed to unwrap key '$keyId'", e)
            }
            try {
                SecretKey(decrypted)
            } finally {
                decrypted.secureZero()
            }
        }
    }

    /**
     * Zeroizes the internal copy of the master key. Subsequent [wrapKey] or [unwrapKey] calls
     * will throw [IllegalStateException]. Calling [close] multiple times is a no-op.
     */
    override fun close() {
        lock.withLock {
            if (!closed) {
                closed = true
                masterKeyCopy.close()
            }
        }
    }

    private fun borrowMasterKey(): SecretKey = lock.withLock {
        check(!closed) { "RawStorageKeyWrapper has been closed" }
        SecretKey(masterKeyCopy)
    }

    private fun buildAad(keyId: String): ByteArray = Cbor.encode(
        buildCborArray {
            add(FORMAT_VERSION.toInt() and 0xFF)
            add(AAD_DOMAIN)
            add(context)
            add(keyId)
        }
    ).toByteArray()

    companion object {
        private const val FORMAT_VERSION: Byte = 0x01
        private const val MASTER_KEY_SIZE_BYTES = 32
        private const val NONCE_SIZE_BYTES = 12
        private const val GCM_TAG_SIZE_BYTES = 16
        private const val MIN_WRAPPED_SIZE_BYTES = 1 + NONCE_SIZE_BYTES + GCM_TAG_SIZE_BYTES
        private const val AAD_DOMAIN = "RawStorageKeyWrapper"
    }
}
