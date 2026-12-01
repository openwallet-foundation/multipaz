package org.multipaz.storage

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.test.runTest
import kotlinx.io.buffered
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.io.readByteArray
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.SecretKey
import org.multipaz.storage.encrypted.EncryptedStorage
import org.multipaz.storage.encrypted.IosKeychainStorageKeyWrapper
import org.multipaz.storage.ios.IosStorage
import org.multipaz.util.prepareNonBackedUpDatabasePath
import org.multipaz.util.toByteArray
import platform.Foundation.NSCachesDirectory
import platform.Foundation.NSData
import platform.Foundation.NSFileManager
import platform.Foundation.NSSearchPathForDirectoriesInDomains
import platform.Foundation.NSURL
import platform.Foundation.NSUserDomainMask
import platform.Foundation.NSUUID
import platform.Foundation.dataWithContentsOfFile
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

@OptIn(ExperimentalForeignApi::class)
class IosKeychainStorageKeyWrapperTest {

    private class FakeKeychainBackend : IosKeychainStorageKeyWrapper.KeychainBackend {
        val entries = mutableMapOf<Triple<String, String, String?>, Pair<IosKeychainStorageKeyWrapper.Accessibility, ByteArray>>()
        var forceDuplicateOnAddOnce = false
        var simulateLocked = false

        override suspend fun getGenericPassword(
            service: String,
            account: String,
            accessGroup: String?
        ): ByteArray? {
            if (simulateLocked) {
                throw IosKeychainStorageKeyWrapper.KeychainException(
                    osStatus = ERR_SEC_INTERACTION_NOT_ALLOWED,
                    message = "Device is locked"
                )
            }
            return entries[Triple(service, account, accessGroup)]?.second?.copyOf()
        }

        override suspend fun addGenericPassword(
            service: String,
            account: String,
            accessGroup: String?,
            accessibility: IosKeychainStorageKeyWrapper.Accessibility,
            data: ByteArray
        ): Boolean {
            if (simulateLocked) {
                throw IosKeychainStorageKeyWrapper.KeychainException(
                    osStatus = ERR_SEC_INTERACTION_NOT_ALLOWED,
                    message = "Device is locked"
                )
            }
            val key = Triple(service, account, accessGroup)
            if (forceDuplicateOnAddOnce) {
                forceDuplicateOnAddOnce = false
                entries[key] = accessibility to Crypto.secureRandom.nextBytes(32)
                return false
            }
            if (entries.containsKey(key)) {
                return false
            }
            entries[key] = accessibility to data.copyOf()
            return true
        }

        override suspend fun deleteGenericPassword(
            service: String,
            account: String,
            accessGroup: String?
        ): Boolean {
            if (simulateLocked) {
                throw IosKeychainStorageKeyWrapper.KeychainException(
                    osStatus = ERR_SEC_INTERACTION_NOT_ALLOWED,
                    message = "Device is locked"
                )
            }
            return entries.remove(Triple(service, account, accessGroup)) != null
        }
    }

    @Test
    fun testWrapUnwrapLockedAndNegativeCasesWithFakeBackend() = runTest {
        assertFailsWith<IllegalArgumentException> {
            IosKeychainStorageKeyWrapper(service = "   ")
        }

        val backend = FakeKeychainBackend()
        val wrapper = IosKeychainStorageKeyWrapper(
            service = "org.multipaz.test.service",
            accessibility = IosKeychainStorageKeyWrapper.Accessibility.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY,
            accessGroup = "group.org.multipaz.test",
            backend = backend
        )

        val dek = SecretKey(Crypto.secureRandom.nextBytes(32))
        val wrapped = wrapper.wrapKey("key_1", dek)
        wrapper.unwrapKey("key_1", wrapped).use { unwrapped ->
            assertContentEquals(dek.toByteArray(), unwrapped.toByteArray())
        }

        // Interaction not allowed (-25308) maps cleanly to retryable StorageKeyLockedException
        backend.simulateLocked = true
        assertFailsWith<StorageKeyLockedException> {
            wrapper.wrapKey("locked_new", dek)
        }
        assertFailsWith<StorageKeyLockedException> {
            wrapper.unwrapKey("key_1", wrapped)
        }
        backend.simulateLocked = false
        dek.close()

        // Cross-keyId AAD check fails closed without creating a KEK entry for key_2
        assertFailsWith<StorageDecryptionException> {
            wrapper.unwrapKey("key_2", wrapped)
        }
        assertFalse(backend.entries.containsKey(Triple("org.multipaz.test.service", "key_2", "group.org.multipaz.test")))

        // Tampered blob fails closed
        val tampered = wrapped.toByteArray().apply { this[size - 1] = (this[size - 1].toInt() xor 1).toByte() }
        assertFailsWith<StorageDecryptionException> {
            wrapper.unwrapKey("key_1", ByteString(tampered))
        }

        // Corrupted Keychain KEK size fails with IllegalStateException on wrapKey (@Throws-safe)
        // and StorageDecryptionException on unwrapKey.
        backend.entries[Triple("org.multipaz.test.service", "corrupt_key", "group.org.multipaz.test")] =
            IosKeychainStorageKeyWrapper.Accessibility.AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY to ByteArray(16)
        val dekForCorrupt = SecretKey(Crypto.secureRandom.nextBytes(32))
        assertFailsWith<IllegalStateException> {
            wrapper.wrapKey("corrupt_key", dekForCorrupt)
        }
        assertFailsWith<StorageDecryptionException> {
            wrapper.unwrapKey("corrupt_key", wrapped)
        }
        dekForCorrupt.close()

        // Truncated blob fails closed
        assertFailsWith<StorageDecryptionException> {
            wrapper.unwrapKey("key_1", ByteString(wrapped.toByteArray().copyOfRange(0, 12)))
        }

        // Duplicate-item race on concurrent first-write converges on existing winning KEK
        backend.forceDuplicateOnAddOnce = true
        val dekRace = SecretKey(Crypto.secureRandom.nextBytes(32))
        val wrappedRace = wrapper.wrapKey("key_race", dekRace)
        wrapper.unwrapKey("key_race", wrappedRace).use { unwrappedRace ->
            assertContentEquals(dekRace.toByteArray(), unwrappedRace.toByteArray())
        }
        dekRace.close()

        assertTrue(wrapper.deleteKey("key_1"))
        assertFailsWith<StorageDecryptionException> {
            wrapper.unwrapKey("key_1", wrapped)
        }
    }

    @Test
    fun testEncryptedStorageOverIosStorage() = runTest {
        val backend = FakeKeychainBackend()
        val wrapper = IosKeychainStorageKeyWrapper(
            service = "org.multipaz.test.iosstorage",
            backend = backend
        )
        val caches = NSSearchPathForDirectoriesInDomains(
            directory = NSCachesDirectory,
            domainMask = NSUserDomainMask,
            expandTilde = true
        )
        val dbPath = "${caches[0]}/encrypted_test_${NSUUID().UUIDString}.db"
        val dbUrl = NSURL.fileURLWithPath(dbPath)
        val tableSpec = StorageTableSpec("Credentials", supportPartitions = false, supportExpiration = false)
        val secretText = "ios-keychain-protected-record"

        try {
            val iosStorage1 = IosStorage(storageFileUrl = dbUrl, excludeFromBackup = true)
            EncryptedStorage(iosStorage1, wrapper).use { encrypted1 ->
                encrypted1.getTable(tableSpec).insert("k1", secretText.encodeToByteString())
            }

            val rawDbBytes = NSData.dataWithContentsOfFile(dbPath)!!.toByteArray()
            assertFalse(containsSubsequence(rawDbBytes, secretText.encodeToByteArray()))

            val iosStorage2 = IosStorage(storageFileUrl = dbUrl, excludeFromBackup = true)
            EncryptedStorage(iosStorage2, wrapper).use { encrypted2 ->
                assertEquals(secretText, encrypted2.getTable(tableSpec).get("k1")!!.decodeToString())
            }
        } finally {
            NSFileManager.defaultManager.removeItemAtPath(dbPath, null)
        }
    }

    @Test
    fun testLiveKeychainSmokeOrMissingEntitlement() = runTest {
        val wrapper = IosKeychainStorageKeyWrapper(
            service = "org.multipaz.test.live.${NSUUID().UUIDString}"
        )
        try {
            val dek = SecretKey(Crypto.secureRandom.nextBytes(32))
            val wrapped = wrapper.wrapKey("key_1", dek)
            wrapper.unwrapKey("key_1", wrapped).use { unwrapped ->
                assertContentEquals(dek.toByteArray(), unwrapped.toByteArray())
            }
            dek.close()
            assertTrue(wrapper.deleteKey("key_1"))
            assertFailsWith<StorageDecryptionException> {
                wrapper.unwrapKey("key_1", wrapped)
            }
        } catch (e: IllegalStateException) {
            // Standalone Kotlin/Native simulator test binaries lack Keychain entitlements (-34018).
            if (e.message?.contains("OSStatus $ERR_SEC_MISSING_ENTITLEMENT") != true) {
                throw e
            }
        }
    }

    @Test
    fun testPrepareNonBackedUpDatabasePathValidationAndCrashRecovery() {
        val caches = NSSearchPathForDirectoriesInDomains(
            directory = NSCachesDirectory,
            domainMask = NSUserDomainMask,
            expandTilde = true
        )
        val tempDir = "${caches[0]}/nobackup_path_test_${NSUUID().UUIDString}"
        val noBackupDir = "$tempDir/NoBackup"
        SystemFileSystem.createDirectories(Path(tempDir))

        try {
            for (badName in listOf("", ".", "..", "../evil.db", "sub/file.db", "sub\\file.db")) {
                assertFailsWith<IllegalStateException> {
                    prepareNonBackedUpDatabasePath(tempDir, badName)
                }
            }

            // Full legacy migration moves sidecar files and main DB into NoBackup/.
            val legacyFiles = mapOf(
                "legacy.db" to "main-db".encodeToByteArray(),
                "legacy.db-wal" to "wal-bytes".encodeToByteArray(),
                "legacy.db-shm" to "shm-bytes".encodeToByteArray(),
                "legacy.db-journal" to "journal-bytes".encodeToByteArray()
            )
            for ((name, bytes) in legacyFiles) {
                SystemFileSystem.sink(Path("$tempDir/$name")).buffered().use { it.write(bytes) }
            }
            val resolvedLegacyPath = prepareNonBackedUpDatabasePath(tempDir, "legacy.db")
            assertEquals("$noBackupDir/legacy.db", resolvedLegacyPath)
            for ((name, expectedBytes) in legacyFiles) {
                assertFalse(SystemFileSystem.exists(Path("$tempDir/$name")))
                val movedBytes = SystemFileSystem.source(Path("$noBackupDir/$name")).buffered().use {
                    it.readByteArray()
                }
                assertContentEquals(expectedBytes, movedBytes)
            }

            // Simulated crash recovery: -wal already moved to NoBackup/ while recover.db and
            // recover.db-journal remain in tempDir; retry must move the remaining files cleanly.
            val walBytes = "recover-wal".encodeToByteArray()
            val journalBytes = "recover-journal".encodeToByteArray()
            val dbBytes = "recover-main".encodeToByteArray()
            SystemFileSystem.sink(Path("$noBackupDir/recover.db-wal")).buffered().use { it.write(walBytes) }
            SystemFileSystem.sink(Path("$tempDir/recover.db-journal")).buffered().use { it.write(journalBytes) }
            SystemFileSystem.sink(Path("$tempDir/recover.db")).buffered().use { it.write(dbBytes) }

            val resolvedRecoverPath = prepareNonBackedUpDatabasePath(tempDir, "recover.db")
            assertEquals("$noBackupDir/recover.db", resolvedRecoverPath)
            for ((name, expectedBytes) in mapOf(
                "recover.db-wal" to walBytes,
                "recover.db-journal" to journalBytes,
                "recover.db" to dbBytes
            )) {
                assertFalse(SystemFileSystem.exists(Path("$tempDir/$name")))
                val actualBytes = SystemFileSystem.source(Path("$noBackupDir/$name")).buffered().use {
                    it.readByteArray()
                }
                assertContentEquals(expectedBytes, actualBytes)
            }
        } finally {
            NSFileManager.defaultManager.removeItemAtPath(tempDir, null)
        }
    }

    private fun containsSubsequence(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty()) return true
        if (needle.size > haystack.size) return false
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }

    companion object {
        private const val ERR_SEC_INTERACTION_NOT_ALLOWED = -25308L
        private const val ERR_SEC_MISSING_ENTITLEMENT = -34018L
    }
}
