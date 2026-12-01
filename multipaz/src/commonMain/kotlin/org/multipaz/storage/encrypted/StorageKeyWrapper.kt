package org.multipaz.storage.encrypted

import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.SecretKey
import org.multipaz.storage.StorageDecryptionException
import org.multipaz.storage.StorageKeyLockedException
import kotlin.coroutines.cancellation.CancellationException

/**
 * Strategy for wrapping and unwrapping [EncryptedStorage] data encryption keys (DEKs).
 *
 * Implementations protect a DEK using a Key Encryption Key (KEK), such as an Android Keystore key,
 * an iOS Keychain secret, or a caller-provided [SecretKey].
 *
 * Implementations MUST enforce these invariants:
 * - Wrapping and unwrapping MUST provide authenticated encryption (integrity + confidentiality)
 *   bound to `keyId`, either via Additional Authenticated Data (AAD) or distinct per-`keyId` KEKs.
 * - [unwrapKey] MUST NOT auto-create missing KEKs and MUST fail closed by throwing
 *   [StorageDecryptionException] if authentication fails, the wrapped blob is malformed, or the
 *   KEK does not exist.
 * - Retryable device-lock or user-authentication failures MUST throw [StorageKeyLockedException]
 *   rather than [StorageDecryptionException] so callers can distinguish temporary lock conditions
 *   from corruption or tampering.
 */
interface StorageKeyWrapper {
    /**
     * Wraps [plaintextKey] under a KEK bound to [keyId].
     *
     * @param keyId stable non-blank identifier for the wrapped DEK (for example, `"key_1"`).
     * @param plaintextKey the plaintext symmetric DEK material to wrap.
     * @return the authenticated wrapped key blob.
     * @throws IllegalArgumentException if [keyId] is blank.
     * @throws IllegalStateException if the wrapper or [plaintextKey] is closed or unusable.
     * @throws StorageKeyLockedException if the underlying KEK is locked or requires user authentication.
     * @throws CancellationException if the operation is cancelled.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        StorageKeyLockedException::class,
        CancellationException::class
    )
    suspend fun wrapKey(keyId: String, plaintextKey: SecretKey): ByteString

    /**
     * Unwraps [wrappedKey] using the KEK bound to [keyId].
     *
     * @param keyId the identifier originally passed to [wrapKey].
     * @param wrappedKey the wrapped key blob previously returned by [wrapKey].
     * @return the unwrapped [SecretKey] (which callers should close/zeroize when no longer needed).
     * @throws IllegalArgumentException if [keyId] is blank.
     * @throws IllegalStateException if the wrapper is closed or in an invalid state.
     * @throws StorageDecryptionException if unwrapping, authentication, or key lookup fails.
     * @throws StorageKeyLockedException if the underlying KEK is locked or requires user authentication.
     * @throws CancellationException if the operation is cancelled.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        StorageDecryptionException::class,
        StorageKeyLockedException::class,
        CancellationException::class
    )
    suspend fun unwrapKey(keyId: String, wrappedKey: ByteString): SecretKey

    /**
     * Best-effort cleanup hook invoked when a wrapped key blob produced by [wrapKey] is discarded
     * before use (for example, after losing a concurrent key-initialization race or failing to
     * persist the wrapped blob).
     *
     * Implementations that allocate per-[wrappedKey] KEK entries (such as
     * `AndroidKeystoreStorageKeyWrapper`) override this to delete the unused entry.
     *
     * @param keyId the identifier originally passed to [wrapKey].
     * @param wrappedKey the wrapped key blob previously returned by [wrapKey].
     * @throws CancellationException if the operation is cancelled.
     */
    @Throws(CancellationException::class)
    suspend fun deleteWrappedKey(keyId: String, wrappedKey: ByteString) {}
}
