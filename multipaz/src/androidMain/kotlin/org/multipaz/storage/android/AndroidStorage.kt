package org.multipaz.storage.android

import android.database.sqlite.SQLiteDatabase
import org.multipaz.storage.Storage
import org.multipaz.storage.base.BaseStorage
import org.multipaz.storage.base.BaseStorageTable
import org.multipaz.storage.StorageTableSpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlin.time.Clock
import kotlin.coroutines.CoroutineContext

/**
 * [Storage] implementation based on the Android [SQLiteDatabase] API.
 *
 * ## Encryption at Rest and Threat Model
 *
 * When placed in application-private storage (`Context.getDataDir()` or
 * `Context.getNoBackupFilesDir()`, as used by [org.multipaz.util.Platform.storage] and
 * [org.multipaz.util.Platform.nonBackedUpStorage`), database files on modern Android devices
 * are already encrypted at rest by the operating system:
 * - **Android 6.0 (API 23):** Mandated Full-Disk Encryption (FDE) on new devices supporting AES
 *   encryption.
 * - **Android 7.0 (API 24):** Introduced File-Based Encryption (FBE), separating Device Encrypted
 *   (DE) storage from Credential Encrypted (CE) storage; `dataDir` and `noBackupFilesDir` reside
 *   in CE storage, whose keys are protected by hardware-backed TEE/StrongBox and—when a lock screen
 *   is configured—bound to the user's Lock Screen Knowledge Factor (LSKF) after boot.
 * - **Android 10 (API 29):** Mandated FBE for all new Android devices.
 *
 * Combined with Android's per-app UID and SELinux sandbox (and `noBackupFilesDir` /
 * `android:allowBackup="false"`), unencrypted SQLite bytes are not exposed on raw flash storage
 * or to unprivileged apps.
 *
 * Note that adding unauthenticated or unprompted application-layer encryption on top of FBE/CE
 * provides limited additional protection against a live attacker executing code as the app UID or
 * with root privileges, since an attacker in that context can invoke non-user-authenticated
 * Keystore keys directly. However, callers that require application-layer confidentiality and
 * per-record integrity—for example, for eIDAS 2.0 / EUDIW compliance audits or defense against
 * offline SQLite extraction and row tampering—can wrap [AndroidStorage] in
 * [org.multipaz.storage.encrypted.EncryptedStorage] with
 * [org.multipaz.storage.encrypted.AndroidKeystoreStorageKeyWrapper] (using a database under
 * `Context.getNoBackupFilesDir()`, since Android Keystore keys are not backed up).
 */
class AndroidStorage: BaseStorage {
    private val coroutineContext: CoroutineContext
    private val databaseFactory: () -> SQLiteDatabase
    internal val keySize: Int
    private var database: SQLiteDatabase? = null

    constructor(
        database: SQLiteDatabase,
        clock: Clock = Clock.System,
        coroutineContext: CoroutineContext = Dispatchers.IO,
        keySize: Int = 9
    ): super(clock) {
        this.database = database
        databaseFactory = { throw IllegalStateException("unexpected call") }
        this.coroutineContext = coroutineContext
        this.keySize = keySize
    }

    constructor(
        databasePath: String?,
        clock: Clock = Clock.System,
        coroutineContext: CoroutineContext = Dispatchers.IO,
        keySize: Int = 9
    ): super(clock) {
        databaseFactory = {
            SQLiteDatabase.openOrCreateDatabase(databasePath ?: ":memory:", null)
        }
        this.coroutineContext = coroutineContext
        this.keySize = keySize
    }

    override suspend fun createTable(tableSpec: StorageTableSpec): BaseStorageTable {
        if (database == null) {
            database = databaseFactory()
        }
        val table = AndroidStorageTable(this, tableSpec)
        table.init()
        return table
    }

    internal suspend fun<T> withDatabase(
        block: suspend (database: SQLiteDatabase) -> T
    ): T {
        return withContext(coroutineContext) {
            block(database!!)
        }
    }

    override suspend fun scrubDeletedData() {
        if (database == null) {
            return
        }
        withDatabase { db ->
            db.rawQuery("PRAGMA secure_delete = ON", null).use { it.moveToFirst() }
            db.execSQL("VACUUM")
            db.rawQuery("PRAGMA wal_checkpoint(TRUNCATE)", null).use { it.moveToFirst() }
        }
    }
}