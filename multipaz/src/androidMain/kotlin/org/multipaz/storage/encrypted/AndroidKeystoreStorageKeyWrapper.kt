package org.multipaz.storage.encrypted

import android.os.Build
import android.security.KeyStoreException as AndroidKeyStoreException
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.SecretKey
import org.multipaz.crypto.secureZero
import org.multipaz.storage.StorageDecryptionException
import org.multipaz.storage.StorageKeyLockedException
import org.multipaz.util.toHex
import org.multipaz.util.wrapAsByteStringUnsafe
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey as JcaSecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * A [StorageKeyWrapper] backed by AES-256-GCM Key Encryption Keys (KEKs) stored in
 * `"AndroidKeyStore"`.
 *
 * Each wrapped blob allocates a fresh random 16-byte alias suffix (`32` lowercase hex characters)
 * under `"$keyAliasPrefix${keyId}_$suffix"` and encodes:
 * `formatVersion (1 byte: 0x01) || suffixLen (1 byte: 32) || suffix (32 bytes) || iv (12 bytes) || ciphertextWithTag (>= 16 bytes)`.
 * Both `keyId` and `suffix` are authenticated via AES-GCM Additional Authenticated Data (AAD),
 * and [EncryptedStorage] invokes [deleteWrappedKey] if a wrapped blob loses a concurrent
 * initialization race so unused KEK aliases are removed rather than clobbering a concurrent
 * writer's active key.
 *
 * **Important backup notice:** Android Keystore keys are never included in cloud backups or
 * device-to-device restores. Therefore, this wrapper MUST only be used with a non-backed-up
 * [org.multipaz.storage.android.AndroidStorage] (for example under `Context.getNoBackupFilesDir()`),
 * never under `Context.getDataDir()`, otherwise a restored database cannot be unwrapped.
 *
 * **Device lock & authentication caveat:** By default, [userAuthenticationRequired] and
 * [unlockedDeviceRequired] are both `false` so wallet startup, credential list UI, Digital
 * Credentials matcher registration, and background provisioning can access metadata cleanly. Note
 * that [EncryptedStorage] caches unwrapped DEKs in memory until [EncryptedStorage.evictCachedKeys]
 * or [EncryptedStorage.close] is called; enabling [unlockedDeviceRequired] (API 28+, enforcing
 * device unlock at KEK use time) or [userAuthenticationRequired] (which retains access for
 * [userAuthenticationTimeout] seconds after authentication and permanently invalidates keys if the
 * device screen lock is removed) should be paired with calling
 * [EncryptedStorage.evictCachedKeys] on background/screen-lock transitions.
 *
 * @param keyAliasPrefix non-blank prefix used when naming KEK aliases in `"AndroidKeyStore"`.
 * @param useStrongBox whether to store generated KEKs in StrongBox (requires Android 9 / API 28+).
 * @param userAuthenticationRequired whether KEK usage requires recent device user authentication.
 * @param userAuthenticationTimeout validity window after user authentication; must be at least
 *   1 second (and fit in a signed 32-bit integer) when [userAuthenticationRequired] is `true`.
 * @param unlockedDeviceRequired whether Android Keystore must reject KEK operations while the
 *   device is locked (requires Android 9 / API 28+).
 * @param random random source used to generate per-key alias suffixes; defaults to [Crypto.secureRandom].
 * @throws IllegalArgumentException if [keyAliasPrefix] is blank or authentication parameters are invalid.
 */
class AndroidKeystoreStorageKeyWrapper @Throws(IllegalArgumentException::class) constructor(
    private val keyAliasPrefix: String = DEFAULT_KEY_ALIAS_PREFIX,
    private val useStrongBox: Boolean = false,
    private val userAuthenticationRequired: Boolean = false,
    private val userAuthenticationTimeout: Duration = 0.seconds,
    private val unlockedDeviceRequired: Boolean = false,
    private val random: Random = Crypto.secureRandom
) : StorageKeyWrapper {

    init {
        require(keyAliasPrefix.isNotBlank()) { "keyAliasPrefix must not be blank" }
        if (userAuthenticationRequired) {
            require(userAuthenticationTimeout >= 1.seconds) {
                "userAuthenticationTimeout must be at least 1 second when userAuthenticationRequired is true"
            }
            require(userAuthenticationTimeout.inWholeSeconds <= Int.MAX_VALUE) {
                "userAuthenticationTimeout exceeds maximum supported seconds"
            }
        }
    }

    override suspend fun wrapKey(keyId: String, plaintextKey: SecretKey): ByteString {
        require(keyId.isNotBlank()) { "keyId must not be blank" }
        plaintextKey.checkNotDestroyed()
        val suffix = random.nextBytes(ALIAS_SUFFIX_BYTES).wrapAsByteStringUnsafe().toHex()
        val alias = aliasFor(keyId, suffix)

        return keystoreMutex.withLock {
            withContext(Dispatchers.IO) {
                val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER).apply { load(null) }
                if (keyStore.containsAlias(alias)) {
                    throw IllegalStateException("Android Keystore alias '$alias' already exists")
                }

                var createdAlias = false
                try {
                    val kek = createKek(alias)
                    createdAlias = true
                    val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                    cipher.init(Cipher.ENCRYPT_MODE, kek)
                    cipher.updateAAD(buildAad(keyId, suffix))
                    val rawPlaintext = plaintextKey.toByteArray()
                    val ciphertextWithTag = try {
                        cipher.doFinal(rawPlaintext)
                    } finally {
                        rawPlaintext.secureZero()
                    }
                    check(ciphertextWithTag.size == rawPlaintext.size + GCM_TAG_SIZE_BYTES) {
                        "Unexpected AES-GCM output length: ${ciphertextWithTag.size}"
                    }
                    val iv = cipher.iv
                    check(iv.size == NONCE_SIZE_BYTES) {
                        "Unexpected Android Keystore GCM IV length: ${iv.size}"
                    }
                    val suffixBytes = suffix.encodeToByteArray()
                    check(suffixBytes.size == ALIAS_SUFFIX_LENGTH)
                    val result = ByteArray(2 + ALIAS_SUFFIX_LENGTH + NONCE_SIZE_BYTES + ciphertextWithTag.size)
                    result[0] = FORMAT_VERSION
                    result[1] = ALIAS_SUFFIX_LENGTH.toByte()
                    suffixBytes.copyInto(result, destinationOffset = 2)
                    iv.copyInto(result, destinationOffset = 2 + ALIAS_SUFFIX_LENGTH)
                    ciphertextWithTag.copyInto(
                        result,
                        destinationOffset = 2 + ALIAS_SUFFIX_LENGTH + NONCE_SIZE_BYTES
                    )
                    ByteString(result)
                } catch (e: Exception) {
                    if (createdAlias) {
                        try {
                            keyStore.deleteEntry(alias)
                        } catch (_: Exception) {
                        }
                    }
                    if (e is CancellationException) {
                        throw e
                    }
                    mapLockExceptionOrNull(
                        e,
                        "Android Keystore KEK '$alias' is locked or requires user authentication"
                    )?.let { throw it }
                    throw e
                }
            }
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
        val suffixLen = bytes[1].toInt() and 0xFF
        if (suffixLen != ALIAS_SUFFIX_LENGTH) {
            throw StorageDecryptionException(
                "Invalid wrapped key alias suffix length: $suffixLen"
            )
        }
        val suffix = bytes.copyOfRange(2, 2 + ALIAS_SUFFIX_LENGTH).decodeToString()
        if (!HEX_SUFFIX_REGEX.matches(suffix)) {
            throw StorageDecryptionException("Malformed wrapped key alias suffix for '$keyId'")
        }
        val ivStart = 2 + ALIAS_SUFFIX_LENGTH
        val iv = bytes.copyOfRange(ivStart, ivStart + NONCE_SIZE_BYTES)
        val ciphertextWithTag = bytes.copyOfRange(ivStart + NONCE_SIZE_BYTES, bytes.size)
        val alias = aliasFor(keyId, suffix)

        return keystoreMutex.withLock {
            withContext(Dispatchers.IO) {
                try {
                    val kek = getExistingKek(alias)
                    verifyKekPolicy(alias, kek)
                    val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
                    cipher.init(Cipher.DECRYPT_MODE, kek, GCMParameterSpec(GCM_TAG_BITS, iv))
                    cipher.updateAAD(buildAad(keyId, suffix))
                    val decrypted = cipher.doFinal(ciphertextWithTag)
                    try {
                        SecretKey(decrypted)
                    } finally {
                        decrypted.secureZero()
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: StorageDecryptionException) {
                    throw e
                } catch (e: Exception) {
                    mapLockExceptionOrNull(
                        e,
                        "Android Keystore KEK '$alias' is locked or requires user authentication"
                    )?.let { throw it }
                    throw StorageDecryptionException(
                        "Failed to unwrap key '$keyId' with Android Keystore",
                        e
                    )
                }
            }
        }
    }

    override suspend fun deleteWrappedKey(keyId: String, wrappedKey: ByteString) {
        if (keyId.isBlank()) {
            return
        }
        val bytes = wrappedKey.toByteArray()
        if (bytes.size < MIN_WRAPPED_SIZE_BYTES || bytes[0] != FORMAT_VERSION) {
            return
        }
        if ((bytes[1].toInt() and 0xFF) != ALIAS_SUFFIX_LENGTH) {
            return
        }
        val suffix = bytes.copyOfRange(2, 2 + ALIAS_SUFFIX_LENGTH).decodeToString()
        if (!HEX_SUFFIX_REGEX.matches(suffix)) {
            return
        }
        val alias = aliasFor(keyId, suffix)
        keystoreMutex.withLock {
            withContext(Dispatchers.IO) {
                val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER).apply { load(null) }
                if (keyStore.containsAlias(alias)) {
                    keyStore.deleteEntry(alias)
                }
            }
        }
    }

    /**
     * Deletes any Android Keystore KEK entries associated with [keyId], if present.
     *
     * @param keyId non-blank key identifier whose backing KEK aliases should be removed.
     * @return `true` if at least one key entry existed and was deleted, `false` otherwise.
     * @throws IllegalArgumentException if [keyId] is blank.
     * @throws CancellationException if the operation is cancelled.
     */
    @Throws(IllegalArgumentException::class, CancellationException::class)
    suspend fun deleteKey(keyId: String): Boolean {
        require(keyId.isNotBlank()) { "keyId must not be blank" }
        val legacyAlias = "$keyAliasPrefix$keyId"
        val prefix = "${legacyAlias}_"
        return keystoreMutex.withLock {
            withContext(Dispatchers.IO) {
                val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER).apply { load(null) }
                val matchingAliases = keyStore.aliases().toList().filter { alias ->
                    alias == legacyAlias ||
                        (alias.startsWith(prefix) && HEX_SUFFIX_REGEX.matches(alias.removePrefix(prefix)))
                }
                for (alias in matchingAliases) {
                    keyStore.deleteEntry(alias)
                }
                matchingAliases.isNotEmpty()
            }
        }
    }

    private fun createKek(alias: String): JcaSecretKey {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEK_SIZE_BITS)
            .setRandomizedEncryptionRequired(true)

        if (useStrongBox) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            } else {
                throw UnsupportedOperationException(
                    "StrongBox requires Android 9 (API 28) or higher"
                )
            }
        }

        if (unlockedDeviceRequired) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setUnlockedDeviceRequired(true)
            } else {
                throw UnsupportedOperationException(
                    "unlockedDeviceRequired requires Android 9 (API 28) or higher"
                )
            }
        }

        if (userAuthenticationRequired) {
            builder.setUserAuthenticationRequired(true)
            val timeoutSeconds = userAuthenticationTimeout.inWholeSeconds.toInt()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(
                    timeoutSeconds,
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                )
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(timeoutSeconds)
            }
        }

        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            ANDROID_KEYSTORE_PROVIDER
        )
        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    private fun getExistingKek(alias: String): JcaSecretKey {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER).apply { load(null) }
        if (!keyStore.containsAlias(alias)) {
            throw StorageDecryptionException("Android Keystore KEK '$alias' not found")
        }
        return keyStore.getKey(alias, null) as? JcaSecretKey
            ?: throw StorageDecryptionException("Android Keystore entry '$alias' is not a secret key")
    }

    private fun verifyKekPolicy(alias: String, kek: JcaSecretKey) {
        val factory = SecretKeyFactory.getInstance(kek.algorithm, ANDROID_KEYSTORE_PROVIDER)
        val keyInfo = factory.getKeySpec(kek, KeyInfo::class.java) as KeyInfo
        if (userAuthenticationRequired) {
            if (!keyInfo.isUserAuthenticationRequired) {
                throw StorageDecryptionException(
                    "Android Keystore KEK '$alias' does not enforce user authentication"
                )
            }
            @Suppress("DEPRECATION")
            val actualTimeoutSeconds = keyInfo.userAuthenticationValidityDurationSeconds
            val expectedTimeoutSeconds = userAuthenticationTimeout.inWholeSeconds
            if (actualTimeoutSeconds > 0 && actualTimeoutSeconds.toLong() > expectedTimeoutSeconds) {
                throw StorageDecryptionException(
                    "Android Keystore KEK '$alias' authentication timeout (${actualTimeoutSeconds}s) " +
                        "exceeds configured ${expectedTimeoutSeconds}s"
                )
            }
        }
        // KeyInfo.isUnlockedDeviceRequired() was added in Android 16 minor API 36.1 (BAKLAVA_1),
        // whereas KeyGenParameterSpec.Builder.setUnlockedDeviceRequired() exists since API 28.
        if (unlockedDeviceRequired &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA &&
            Build.VERSION.SDK_INT_FULL >= Build.VERSION_CODES_FULL.BAKLAVA_1 &&
            !keyInfo.isUnlockedDeviceRequired
        ) {
            throw StorageDecryptionException(
                "Android Keystore KEK '$alias' does not enforce unlocked device requirement"
            )
        }
        if (useStrongBox &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            keyInfo.securityLevel != KeyProperties.SECURITY_LEVEL_STRONGBOX
        ) {
            throw StorageDecryptionException(
                "Android Keystore KEK '$alias' is not StrongBox-backed"
            )
        }
    }

    private fun mapLockExceptionOrNull(e: Throwable, message: String): StorageKeyLockedException? {
        var current: Throwable? = e
        while (current != null) {
            if (current is UserNotAuthenticatedException) {
                return StorageKeyLockedException(message, e)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                current is AndroidKeyStoreException &&
                (current.requiresUserAuthentication() ||
                    current.numericErrorCode == AndroidKeyStoreException.ERROR_USER_AUTHENTICATION_REQUIRED)
            ) {
                return StorageKeyLockedException(message, e)
            }
            val msg = current.message
            if (msg != null &&
                (msg.contains("Key user not authenticated", ignoreCase = true) ||
                    msg.contains("Device locked", ignoreCase = true))
            ) {
                return StorageKeyLockedException(message, e)
            }
            current = current.cause
        }
        return null
    }

    private fun aliasFor(keyId: String, suffix: String): String = "$keyAliasPrefix${keyId}_$suffix"

    private fun buildAad(keyId: String, suffix: String): ByteArray = Cbor.encode(
        buildCborArray {
            add(FORMAT_VERSION.toInt() and 0xFF)
            add(AAD_DOMAIN)
            add(keyId)
            add(suffix)
        }
    ).toByteArray()

    companion object {
        private const val DEFAULT_KEY_ALIAS_PREFIX = "multipaz_encrypted_storage_kek_"
        private const val ANDROID_KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val AAD_DOMAIN = "AndroidKeystoreStorageKeyWrapper"
        private const val FORMAT_VERSION: Byte = 0x01
        private const val KEK_SIZE_BITS = 256
        private const val ALIAS_SUFFIX_BYTES = 16
        private const val ALIAS_SUFFIX_LENGTH = ALIAS_SUFFIX_BYTES * 2
        private const val NONCE_SIZE_BYTES = 12
        private const val GCM_TAG_SIZE_BYTES = 16
        private const val GCM_TAG_BITS = 128
        private const val MIN_WRAPPED_SIZE_BYTES =
            2 + ALIAS_SUFFIX_LENGTH + NONCE_SIZE_BYTES + GCM_TAG_SIZE_BYTES

        private val HEX_SUFFIX_REGEX = Regex("^[0-9a-f]{32}$")
        private val keystoreMutex = Mutex()
    }
}
