package org.multipaz.storage.encrypted

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import org.multipaz.SwiftBridge
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.SecretKey
import org.multipaz.crypto.secureZero
import org.multipaz.storage.StorageDecryptionException
import org.multipaz.storage.StorageKeyLockedException
import org.multipaz.util.toByteArray
import org.multipaz.util.toNSData
import platform.Foundation.NSData
import platform.Foundation.NSError
import kotlin.coroutines.cancellation.CancellationException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine
import kotlin.random.Random

/**
 * A [StorageKeyWrapper] that stores a 256-bit AES Key Encryption Key (KEK) per `keyId` in the
 * iOS Keychain (`kSecClassGenericPassword`) and wraps/unwraps DEKs using AES-256-GCM.
 *
 * Each wrapped blob has the binary layout:
 * `formatVersion (1 byte: 0x01) || nonce (12 bytes) || ciphertextWithTag (>= 16 bytes)`.
 * The wrapped key identifier (`keyId`) is authenticated as CBOR-encoded AAD.
 *
 * **Important backup & storage notes:**
 * - Keys are stored using `*ThisDeviceOnly` accessibility classes (and `kSecAttrSynchronizable = false`)
 *   so they remain bound to the local device and are not included in device backups or iCloud
 *   Keychain sync. Therefore, this wrapper MUST only be paired with a non-backed-up
 *   [org.multipaz.storage.ios.IosStorage] (`excludeFromBackup = true`) or
 *   [org.multipaz.util.Platform.nonBackedUpStorage], otherwise restoring a backup to another device
 *   makes the database unreadable.
 * - [EncryptedStorage] caches unwrapped DEKs in memory until [EncryptedStorage.evictCachedKeys] or
 *   [EncryptedStorage.close] is called. When using lock-sensitive policies such as
 *   [Accessibility.WHEN_UNLOCKED_THIS_DEVICE_ONLY] or
 *   [Accessibility.WHEN_PASSCODE_SET_THIS_DEVICE_ONLY], call [EncryptedStorage.evictCachedKeys]
 *   when the app backgrounds or the device locks.
 * - When [accessGroup] is `null`, iOS Keychain queries (`SecItemCopyMatching` / `SecItemDelete`)
 *   search all Keychain access groups present in the app's entitlements while `SecItemAdd` writes
 *   to the default access group. Pass an explicit [accessGroup] if strict group isolation is needed.
 * - Unlike hardware-isolated Android Keystore keys, Keychain `kSecClassGenericPassword` KEK bytes
 *   are read into process memory during [wrapKey] and [unwrapKey].
 *
 * @param service the non-blank `kSecAttrService` identifier isolating Keychain items for this storage.
 * @param accessibility Keychain item accessibility policy controlling when the KEK can be read.
 * @param accessGroup optional Keychain `kSecAttrAccessGroup` for sharing with app extensions.
 * @param random random source used to generate wrapping nonces and new KEKs; defaults to [Crypto.secureRandom].
 * @param backend internal Keychain transport used for testing.
 */
class IosKeychainStorageKeyWrapper internal constructor(
    private val service: String = DEFAULT_SERVICE,
    private val accessibility: Accessibility = Accessibility.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY,
    private val accessGroup: String? = null,
    private val random: Random = Crypto.secureRandom,
    private val backend: KeychainBackend = SwiftBridgeKeychainBackend
) : StorageKeyWrapper {

    /**
     * Public constructor creating an iOS Keychain [StorageKeyWrapper].
     *
     * @param service the non-blank `kSecAttrService` identifier isolating Keychain items for this storage.
     * @param accessibility Keychain item accessibility policy controlling when the KEK can be read.
     * @param accessGroup optional Keychain `kSecAttrAccessGroup` for sharing with app extensions.
     * @param random random source used to generate wrapping nonces and new KEKs; defaults to [Crypto.secureRandom].
     * @throws IllegalArgumentException if [service] is blank.
     */
    @Throws(IllegalArgumentException::class)
    constructor(
        service: String = DEFAULT_SERVICE,
        accessibility: Accessibility = Accessibility.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY,
        accessGroup: String? = null,
        random: Random = Crypto.secureRandom
    ) : this(
        service = service,
        accessibility = accessibility,
        accessGroup = accessGroup,
        random = random,
        backend = SwiftBridgeKeychainBackend
    )

    init {
        require(service.isNotBlank()) { "service must not be blank" }
    }

    /**
     * Keychain item accessibility policies restricting key access to the local device.
     */
    enum class Accessibility(internal val bridgeValue: String) {
        /** Accessible after the first unlock following device boot (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`). */
        AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY("afterFirstUnlockThisDeviceOnly"),

        /** Accessible only while the device is unlocked (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`). */
        WHEN_UNLOCKED_THIS_DEVICE_ONLY("whenUnlockedThisDeviceOnly"),

        /** Accessible only while unlocked on a passcode-protected device (`kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`). */
        WHEN_PASSCODE_SET_THIS_DEVICE_ONLY("whenPasscodeSetThisDeviceOnly")
    }

    internal interface KeychainBackend {
        suspend fun getGenericPassword(
            service: String,
            account: String,
            accessGroup: String?
        ): ByteArray?

        suspend fun addGenericPassword(
            service: String,
            account: String,
            accessGroup: String?,
            accessibility: Accessibility,
            data: ByteArray
        ): Boolean

        suspend fun deleteGenericPassword(
            service: String,
            account: String,
            accessGroup: String?
        ): Boolean
    }

    @OptIn(ExperimentalForeignApi::class)
    private object SwiftBridgeKeychainBackend : KeychainBackend {
        override suspend fun getGenericPassword(
            service: String,
            account: String,
            accessGroup: String?
        ): ByteArray? = suspendCoroutine { continuation ->
            SwiftBridge.keychainGetGenericPassword(
                service,
                account,
                accessGroup
            ) { data: NSData?, error: NSError? ->
                if (error != null) {
                    continuation.resumeWithException(KeychainException(error))
                } else {
                    continuation.resume(data?.toByteArray())
                }
            }
        }

        override suspend fun addGenericPassword(
            service: String,
            account: String,
            accessGroup: String?,
            accessibility: Accessibility,
            data: ByteArray
        ): Boolean = suspendCoroutine { continuation ->
            SwiftBridge.keychainAddGenericPassword(
                service,
                account,
                accessGroup,
                accessibility.bridgeValue,
                data.toNSData()
            ) { added: Boolean, error: NSError? ->
                if (error != null) {
                    continuation.resumeWithException(KeychainException(error))
                } else {
                    continuation.resume(added)
                }
            }
        }

        override suspend fun deleteGenericPassword(
            service: String,
            account: String,
            accessGroup: String?
        ): Boolean = suspendCoroutine { continuation ->
            SwiftBridge.keychainDeleteGenericPassword(
                service,
                account,
                accessGroup
            ) { deleted: Boolean, error: NSError? ->
                if (error != null) {
                    continuation.resumeWithException(KeychainException(error))
                } else {
                    continuation.resume(deleted)
                }
            }
        }
    }

    internal class KeychainException(
        val osStatus: Long,
        message: String
    ) : IllegalStateException(message) {
        constructor(error: NSError) : this(
            osStatus = error.code,
            message = "Keychain error domain=${error.domain} code=${error.code}: ${error.localizedDescription}"
        )
    }

    private val mutex = Mutex()

    override suspend fun wrapKey(keyId: String, plaintextKey: SecretKey): ByteString {
        require(keyId.isNotBlank()) { "keyId must not be blank" }
        plaintextKey.checkNotDestroyed()
        return getOrCreateKek(keyId).use { kek ->
            val nonce = random.nextBytes(NONCE_SIZE_BYTES)
            val rawPlaintext = plaintextKey.toByteArray()
            val ciphertextWithTag = try {
                Crypto.encryptBytes(
                    algorithm = Algorithm.A256GCM,
                    key = kek,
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

        return try {
            getExistingKek(keyId).use { kek ->
                val decrypted = Crypto.decryptBytes(
                    algorithm = Algorithm.A256GCM,
                    key = kek,
                    nonce = nonce,
                    messageCiphertext = ciphertextWithTag,
                    aad = buildAad(keyId)
                )
                try {
                    SecretKey(decrypted)
                } finally {
                    decrypted.secureZero()
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: StorageDecryptionException) {
            throw e
        } catch (e: StorageKeyLockedException) {
            throw e
        } catch (e: Exception) {
            throw StorageDecryptionException(
                "Failed to unwrap key '$keyId' with iOS Keychain",
                e
            )
        }
    }

    /**
     * Deletes the Keychain KEK item associated with [keyId], if present.
     *
     * @param keyId the non-blank key identifier whose backing Keychain item should be removed.
     * @return `true` if a Keychain item existed and was deleted, `false` if not found.
     * @throws IllegalArgumentException if [keyId] is blank.
     * @throws IllegalStateException if the Keychain delete operation fails.
     * @throws StorageKeyLockedException if Keychain interaction is not allowed while locked.
     * @throws CancellationException if the operation is cancelled.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        StorageKeyLockedException::class,
        CancellationException::class
    )
    suspend fun deleteKey(keyId: String): Boolean {
        require(keyId.isNotBlank()) { "keyId must not be blank" }
        return mutex.withLock {
            try {
                backend.deleteGenericPassword(service, keyId, accessGroup)
            } catch (e: CancellationException) {
                throw e
            } catch (e: KeychainException) {
                throw mapKeychainException(e, "Failed to delete iOS Keychain KEK for '$keyId'")
            }
        }
    }

    private suspend fun getOrCreateKek(keyId: String): SecretKey = mutex.withLock {
        val existingBytes = try {
            backend.getGenericPassword(service, keyId, accessGroup)
        } catch (e: CancellationException) {
            throw e
        } catch (e: KeychainException) {
            throw mapKeychainException(e, "Failed to read iOS Keychain KEK for '$keyId'")
        }
        if (existingBytes != null) {
            return@withLock try {
                validateAndWrapKek(keyId, existingBytes, throwDecryptionException = false)
            } finally {
                existingBytes.secureZero()
            }
        }

        val candidateBytes = random.nextBytes(KEK_SIZE_BYTES)
        val candidateKey = try {
            SecretKey(candidateBytes)
        } finally {
            candidateBytes.secureZero()
        }
        var keepCandidateKey = false
        try {
            val payloadCopy = candidateKey.toByteArray()
            val added = try {
                backend.addGenericPassword(
                    service = service,
                    account = keyId,
                    accessGroup = accessGroup,
                    accessibility = accessibility,
                    data = payloadCopy
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: KeychainException) {
                throw mapKeychainException(e, "Failed to store iOS Keychain KEK for '$keyId'")
            } finally {
                payloadCopy.secureZero()
            }
            if (added) {
                keepCandidateKey = true
                candidateKey
            } else {
                // Concurrent process added the item between getGenericPassword and addGenericPassword.
                val winningBytes = try {
                    backend.getGenericPassword(service, keyId, accessGroup)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: KeychainException) {
                    throw mapKeychainException(e, "Failed to read winning iOS Keychain KEK for '$keyId'")
                } ?: throw IllegalStateException(
                    "Keychain item for '$keyId' missing after duplicate-item error"
                )
                try {
                    validateAndWrapKek(keyId, winningBytes, throwDecryptionException = false)
                } finally {
                    winningBytes.secureZero()
                }
            }
        } finally {
            if (!keepCandidateKey) {
                candidateKey.close()
            }
        }
    }

    private suspend fun getExistingKek(keyId: String): SecretKey = mutex.withLock {
        val existingBytes = try {
            backend.getGenericPassword(service, keyId, accessGroup)
        } catch (e: CancellationException) {
            throw e
        } catch (e: KeychainException) {
            if (e.osStatus == ERR_SEC_INTERACTION_NOT_ALLOWED) {
                throw StorageKeyLockedException(
                    "iOS Keychain KEK for '$keyId' is locked or interaction is not allowed " +
                        "(OSStatus ${e.osStatus})",
                    e
                )
            }
            throw StorageDecryptionException(
                "Failed to read iOS Keychain KEK for '$keyId' (OSStatus ${e.osStatus})",
                e
            )
        } ?: throw StorageDecryptionException(
            "iOS Keychain KEK not found for key '$keyId' (service='$service')"
        )
        try {
            validateAndWrapKek(keyId, existingBytes, throwDecryptionException = true)
        } finally {
            existingBytes.secureZero()
        }
    }

    private fun validateAndWrapKek(
        keyId: String,
        bytes: ByteArray,
        throwDecryptionException: Boolean
    ): SecretKey {
        if (bytes.size != KEK_SIZE_BYTES) {
            val message = "Invalid Keychain KEK size ${bytes.size} for key '$keyId' (expected $KEK_SIZE_BYTES)"
            if (throwDecryptionException) {
                throw StorageDecryptionException(message)
            }
            throw IllegalStateException(message)
        }
        return SecretKey(bytes)
    }

    private fun mapKeychainException(e: KeychainException, prefix: String): Exception =
        if (e.osStatus == ERR_SEC_INTERACTION_NOT_ALLOWED) {
            StorageKeyLockedException(
                "$prefix: Keychain item is locked or interaction is not allowed " +
                    "(OSStatus ${e.osStatus})",
                e
            )
        } else {
            IllegalStateException("$prefix (OSStatus ${e.osStatus}): ${e.message}", e)
        }

    private fun buildAad(keyId: String): ByteArray = Cbor.encode(
        buildCborArray {
            add(FORMAT_VERSION.toInt() and 0xFF)
            add(AAD_DOMAIN)
            add(keyId)
        }
    ).toByteArray()

    companion object {
        private const val DEFAULT_SERVICE = "org.multipaz.storage.encrypted"
        private const val AAD_DOMAIN = "IosKeychainStorageKeyWrapper"
        private const val FORMAT_VERSION: Byte = 0x01
        private const val KEK_SIZE_BYTES = 32
        private const val NONCE_SIZE_BYTES = 12
        private const val GCM_TAG_SIZE_BYTES = 16
        private const val MIN_WRAPPED_SIZE_BYTES = 1 + NONCE_SIZE_BYTES + GCM_TAG_SIZE_BYTES
        private const val ERR_SEC_INTERACTION_NOT_ALLOWED = -25308L
    }
}
