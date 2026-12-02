package org.multipaz.util

import androidx.sqlite.SQLiteConnection
import androidx.sqlite.driver.NativeSQLiteDriver
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.newSingleThreadContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.multipaz.SwiftBridge
import org.multipaz.prompt.IosPromptModel
import org.multipaz.prompt.PromptModel
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureEnclaveSecureArea
import org.multipaz.storage.Storage
import org.multipaz.storage.sqlite.SqliteStorage
import platform.Foundation.NSDocumentDirectory
import platform.Foundation.NSError
import platform.Foundation.NSFileManager
import platform.Foundation.NSUserDomainMask
import platform.UIKit.UIDevice

@OptIn(ExperimentalForeignApi::class)
internal fun prepareNonBackedUpDatabasePath(docsPath: String, filename: String): String {
    var resolvedPath: String? = null
    var prepError: NSError? = null
    SwiftBridge.prepareNonBackedUpDatabasePath(docsPath, filename) { path: String?, error: NSError? ->
        resolvedPath = path
        prepError = error
    }
    val err = prepError
    if (err != null) {
        throw IllegalStateException(
            "Failed to prepare backup-excluded database directory: ${err.localizedDescription}"
        )
    }
    return resolvedPath
        ?: throw IllegalStateException("Missing resolved path for backup-excluded database '$filename'")
}

@OptIn(ExperimentalForeignApi::class)
private fun openDatabase(filename: String, setExcludedFromBackupFlag: Boolean): SQLiteConnection {
    val fileManager = NSFileManager.defaultManager
    val rootPath = fileManager.URLForDirectory(
        NSDocumentDirectory,
        NSUserDomainMask,
        appropriateForURL = null,
        create = false,
        error = null
    ) ?: throw RuntimeException("could not get documents directory url")
    val docsPath = rootPath.path()
        ?: throw RuntimeException("could not resolve documents directory path")

    val dbPath = if (setExcludedFromBackupFlag) {
        prepareNonBackedUpDatabasePath(docsPath, filename)
    } else {
        "$docsPath/$filename"
    }
    return NativeSQLiteDriver().open(dbPath)
}

@OptIn(DelicateCoroutinesApi::class, ExperimentalCoroutinesApi::class)
actual object Platform {
    actual val name = "${UIDevice.currentDevice.systemName()} ${UIDevice.currentDevice.systemVersion}"

    actual val promptModel: PromptModel by lazy {
        IosPromptModel.Builder().apply { addCommonDialogs() }.build()
    }

    actual val version = BuildConfig.VERSION

    actual val storage by lazy {
        SqliteStorage(
            connection = openDatabase(
                filename = "storage.db",
                setExcludedFromBackupFlag = false
            ),
            // native sqlite crashes when used with Dispatchers.IO
            coroutineContext = newSingleThreadContext("DB")
        ) as Storage
    }

    actual val nonBackedUpStorage by lazy {
        SqliteStorage(
            connection = openDatabase(
                filename = "storageNoBackup.db",
                setExcludedFromBackupFlag = true
            ),
            // native sqlite crashes when used with Dispatchers.IO
            coroutineContext = newSingleThreadContext("DB")
        ) as Storage
    }

    private var secureArea: SecureArea? = null
    private val secureAreaLock = Mutex()

    actual suspend fun getSecureArea(storage: Storage): SecureArea {
        secureAreaLock.withLock {
            if (secureArea == null) {
                secureArea = SecureEnclaveSecureArea.create(storage)
            }
            return secureArea!!
        }
    }
}
