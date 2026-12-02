package org.multipaz.storage.ios

import androidx.sqlite.SQLiteConnection
import androidx.sqlite.driver.NativeSQLiteDriver
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.newSingleThreadContext
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.sqlite.SqliteStorage
import org.multipaz.util.Logger
import platform.Foundation.NSURL
import platform.Foundation.NSURLIsExcludedFromBackupKey
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Implementation of [Storage] for the iOS platform backed by SQLite.
 *
 * ## Encryption at Rest and Threat Model
 *
 * App container files on iOS are already encrypted at rest by hardware-backed **iOS Data
 * Protection**, which encrypts each file individually using AES-256 keys derived from the device's
 * Secure Enclave UID key and—when a device passcode is configured—passcode class keys
 * (Data Protection was introduced in iOS 4, and `NSFileProtectionCompleteUntilFirstUserAuthentication`
 * has been the default protection class since iOS 7). Apps that do not require background database
 * access while locked can further restrict protection (for example, to `NSFileProtectionComplete`)
 * via `NSFileProtectionKey` attributes on the database file or parent directory.
 *
 * Adding extra unauthenticated or unlocked application-layer encryption offers limited defense
 * against a live compromised process running after first unlock, because code running inside the
 * app sandbox can also access unlocked Keychain items. Callers that require application-layer
 * confidentiality and per-record integrity—for example, for compliance audits, offline SQLite
 * extraction/tamper defense, or cross-platform parity—can wrap [IosStorage] in
 * [org.multipaz.storage.encrypted.EncryptedStorage] with
 * [org.multipaz.storage.encrypted.IosKeychainStorageKeyWrapper]. Note that
 * [org.multipaz.storage.encrypted.IosKeychainStorageKeyWrapper] uses device-bound `*ThisDeviceOnly`
 * Keychain items that are not included in backups; therefore it must only wrap a non-backed-up
 * [IosStorage] (`excludeFromBackup = true`, ideally placed inside a backup-excluded directory so
 * SQLite `-wal`, `-shm`, and `-journal` sidecar files also inherit backup exclusion) or
 * [org.multipaz.util.Platform.nonBackedUpStorage].
 *
 * @param storageFileUrl a URL with the path to the database file.
 * @param excludeFromBackup if true, the database file will be excluded from backup.
 * @param busyTimeout timeout to wait for SQLite database locks before failing. Defaults to 5 seconds.
 * @param clock clock to use for timestamps and expiration. Defaults to [Clock.System].
 */
@OptIn(ExperimentalForeignApi::class, DelicateCoroutinesApi::class, ExperimentalCoroutinesApi::class)
class IosStorage(
    private val storageFileUrl: NSURL,
    private val excludeFromBackup: Boolean = true,
    busyTimeout: Duration = 5.seconds,
    clock: Clock = Clock.System
): SqliteStorage(
    connection = getConnection(storageFileUrl, excludeFromBackup),
    clock = clock,
    // Native sqlite crashes when used with Dispatchers.IO.
    coroutineContext = newSingleThreadContext("DB"),
    busyTimeout = busyTimeout
) {
    /**
     * Constructor for backwards compatibility with Swift and Objective-C callers
     * who do not specify [busyTimeout] or [clock].
     */
    constructor(
        storageFileUrl: NSURL,
        excludeFromBackup: Boolean
    ) : this(
        storageFileUrl = storageFileUrl,
        excludeFromBackup = excludeFromBackup,
        busyTimeout = 5.seconds,
        clock = Clock.System
    )

    /**
     * Constructor allowing Swift and Objective-C callers to specify a busy timeout in milliseconds.
     */
    constructor(
        storageFileUrl: NSURL,
        excludeFromBackup: Boolean,
        busyTimeoutMs: Long
    ) : this(
        storageFileUrl = storageFileUrl,
        excludeFromBackup = excludeFromBackup,
        busyTimeout = busyTimeoutMs.milliseconds,
        clock = Clock.System
    )

    companion object {
        private const val TAG = "IosStorage"

        private fun getConnection(
            storageFileUrl: NSURL,
            excludeFromBackup: Boolean = true
        ): SQLiteConnection {
            val connection = NativeSQLiteDriver().open(storageFileUrl.path!!)
            if (excludeFromBackup) {
                val excluded = storageFileUrl.setResourceValue(
                    value = true,
                    forKey = NSURLIsExcludedFromBackupKey,
                    error = null,
                )
                if (!excluded) {
                    Logger.w(TAG, "Failed to exclude SQLite storage file from iOS backup")
                }
            }
            return connection
        }
    }
}
