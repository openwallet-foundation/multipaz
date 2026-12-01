package org.multipaz.storage

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import org.junit.Assume
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.SecretKey
import org.multipaz.storage.android.AndroidStorage
import org.multipaz.storage.encrypted.AndroidKeystoreStorageKeyWrapper
import org.multipaz.storage.encrypted.EncryptedStorage
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

class AndroidKeystoreStorageKeyWrapperTest {

    private class MutableClock(var nowInstant: Instant) : Clock {
        override fun now(): Instant = nowInstant
    }

    @Test
    fun testWrapUnwrapAndNegativeCases() = runBlocking {
        assertFailsWith<IllegalArgumentException> {
            AndroidKeystoreStorageKeyWrapper(keyAliasPrefix = "   ")
        }

        val prefix = "multipaz_test_kek_${System.nanoTime()}_"
        val wrapper = AndroidKeystoreStorageKeyWrapper(keyAliasPrefix = prefix)
        try {
            val dek = SecretKey(Crypto.secureRandom.nextBytes(32))
            val wrapped1 = wrapper.wrapKey("key_1", dek)
            wrapper.unwrapKey("key_1", wrapped1).use { unwrapped ->
                assertContentEquals(dek.toByteArray(), unwrapped.toByteArray())
            }

            // Missing keyId fails without auto-creating missing alias
            assertFailsWith<StorageDecryptionException> {
                wrapper.unwrapKey("missing_key", wrapped1)
            }
            assertFalse(wrapper.deleteKey("missing_key"))

            // Existing different KEK alias fails GCM AAD verification
            val wrappedExtra = wrapper.wrapKey("key_1_extra", dek)
            wrapper.wrapKey("key_2", dek)
            assertFailsWith<StorageDecryptionException> {
                wrapper.unwrapKey("key_2", wrapped1)
            }

            // Tampering with ciphertext/tag fails closed
            val tampered = wrapped1.toByteArray().apply { this[size - 1] = (this[size - 1].toInt() xor 1).toByte() }
            assertFailsWith<StorageDecryptionException> {
                wrapper.unwrapKey("key_1", ByteString(tampered))
            }

            // Truncated wrapped blob fails closed
            assertFailsWith<StorageDecryptionException> {
                wrapper.unwrapKey("key_1", ByteString(wrapped1.toByteArray().copyOfRange(0, 10)))
            }

            // deleteWrappedKey removes only the specific suffixed alias without disturbing key_1_extra
            wrapper.deleteWrappedKey("key_1", wrapped1)
            assertFailsWith<StorageDecryptionException> {
                wrapper.unwrapKey("key_1", wrapped1)
            }
            assertFalse(wrapper.deleteKey("key_1"))
            wrapper.unwrapKey("key_1_extra", wrappedExtra).close()

            // deleteKey("key_1") must not delete another key whose keyId starts with "key_1_"
            val wrapped1Again = wrapper.wrapKey("key_1", dek)
            dek.close()
            assertTrue(wrapper.deleteKey("key_1"))
            assertFailsWith<StorageDecryptionException> {
                wrapper.unwrapKey("key_1", wrapped1Again)
            }
            wrapper.unwrapKey("key_1_extra", wrappedExtra).close()
        } finally {
            wrapper.deleteKey("key_1")
            wrapper.deleteKey("key_1_extra")
            wrapper.deleteKey("key_2")
        }
    }

    @Test
    fun testUnlockedDeviceRequiredWhenDeviceSecure() = runBlocking {
        Assume.assumeTrue(Build.VERSION.SDK_INT >= Build.VERSION_CODES.P)
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val keyguardManager = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        Assume.assumeTrue(keyguardManager.isDeviceSecure)

        val prefix = "multipaz_test_unlocked_${System.nanoTime()}_"
        val wrapper = AndroidKeystoreStorageKeyWrapper(
            keyAliasPrefix = prefix,
            unlockedDeviceRequired = true
        )
        try {
            val dek = SecretKey(Crypto.secureRandom.nextBytes(32))
            val wrapped = wrapper.wrapKey("key_1", dek)
            wrapper.unwrapKey("key_1", wrapped).use { unwrapped ->
                assertContentEquals(dek.toByteArray(), unwrapped.toByteArray())
            }
            dek.close()
        } finally {
            wrapper.deleteKey("key_1")
        }
    }

    @Test
    fun testConcurrentSeparateWrapperInstancesDoNotClobberActiveKek() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dbFile = File(context.noBackupFilesDir, "encrypted_race_test_${System.nanoTime()}.db")
        val prefix = "multipaz_test_race_${System.nanoTime()}_"
        val wrappers = (0 until 4).map { AndroidKeystoreStorageKeyWrapper(keyAliasPrefix = prefix) }
        val tableSpec = StorageTableSpec("RaceTable", supportPartitions = false, supportExpiration = false)

        try {
            val sharedStorage = AndroidStorage(databasePath = dbFile.absolutePath)
            val storages = wrappers.map { EncryptedStorage(sharedStorage, it) }
            try {
                val results = storages.mapIndexed { idx, enc ->
                    async(Dispatchers.IO) {
                        val table = enc.getTable(tableSpec)
                        table.insert("k_$idx", "v_$idx".encodeToByteString())
                        "k_$idx" to "v_$idx"
                    }
                }.awaitAll()

                // Every wrapper / EncryptedStorage instance must decrypt all rows without Keystore clobber.
                for (enc in storages) {
                    val table = enc.getTable(tableSpec)
                    for ((k, expected) in results) {
                        assertEquals(expected, table.get(k)!!.decodeToString())
                    }
                }
            } finally {
                storages.forEach { it.close() }
            }
        } finally {
            wrappers.first().deleteKey("key_1")
            dbFile.delete()
        }
    }

    @Test
    fun testEncryptedStorageWithAndroidStoragePersistence() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dbFile = File(context.noBackupFilesDir, "encrypted_storage_test_${System.nanoTime()}.db")
        val prefix = "multipaz_test_db_kek_${System.nanoTime()}_"
        val wrapper = AndroidKeystoreStorageKeyWrapper(keyAliasPrefix = prefix)
        val tableSpec = StorageTableSpec("Credentials", supportPartitions = false, supportExpiration = false)
        val secretText = "android-keystore-protected-record"

        try {
            val storage1 = AndroidStorage(databasePath = dbFile.absolutePath)
            EncryptedStorage(storage1, wrapper).use { encrypted1 ->
                val table = encrypted1.getTable(tableSpec)
                table.insert("item1", secretText.encodeToByteString())
            }

            // Confirm database file on disk does not contain plaintext bytes.
            val dbBytes = dbFile.readBytes()
            val needle = secretText.encodeToByteArray()
            assertFalse(containsSubsequence(dbBytes, needle))

            // Reopen a fresh AndroidStorage and EncryptedStorage backed by the same Keystore KEK.
            val storage2 = AndroidStorage(databasePath = dbFile.absolutePath)
            EncryptedStorage(storage2, wrapper).use { encrypted2 ->
                val table = encrypted2.getTable(tableSpec)
                assertEquals(secretText, table.get("item1")!!.decodeToString())
            }
        } finally {
            wrapper.deleteKey("key_1")
            dbFile.delete()
        }
    }

    @Test
    fun testPlaintextMigrationAndScrubbingWithAndroidStorage() = runBlocking {
        val clock = MutableClock(Instant.parse("2025-02-01T00:00:00Z"))
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dbFile = File(context.noBackupFilesDir, "encrypted_migrate_test_${System.nanoTime()}.db")
        val prefix = "multipaz_test_migrate_kek_${System.nanoTime()}_"
        val wrapper = AndroidKeystoreStorageKeyWrapper(keyAliasPrefix = prefix)
        val tableSpec = StorageTableSpec("MigratePlain", supportPartitions = false, supportExpiration = true)
        val liveSecret = "android-migrated-live-secret"
        val expiredSecret = "android-expired-plaintext-leak"

        try {
            val plaintextStorage = AndroidStorage(databasePath = dbFile.absolutePath, clock = clock)
            val rawTable = plaintextStorage.getTable(tableSpec)
            rawTable.insert("live", liveSecret.encodeToByteString(), expiration = clock.now() + 10.minutes)
            rawTable.insert("expired", expiredSecret.encodeToByteString(), expiration = clock.now() + 1.minutes)
            clock.nowInstant = clock.now() + 2.minutes

            EncryptedStorage(plaintextStorage, wrapper).use { encrypted ->
                encrypted.migratePlaintextTables(listOf(tableSpec))
                val table = encrypted.getTable(tableSpec)
                assertEquals(liveSecret, table.get("live")!!.decodeToString())
                assertNull(table.get("expired"))
            }

            // Confirm database and sidecar files on disk do not retain either secret in plaintext.
            for (suffix in listOf("", "-wal", "-journal")) {
                val file = File("${dbFile.absolutePath}$suffix")
                if (file.exists()) {
                    val fileBytes = file.readBytes()
                    assertFalse(containsSubsequence(fileBytes, liveSecret.encodeToByteArray()))
                    assertFalse(containsSubsequence(fileBytes, expiredSecret.encodeToByteArray()))
                }
            }

            val reopenedStorage = AndroidStorage(databasePath = dbFile.absolutePath, clock = clock)
            EncryptedStorage(reopenedStorage, wrapper).use { encryptedReopened ->
                assertEquals(liveSecret, encryptedReopened.getTable(tableSpec).get("live")!!.decodeToString())
            }
        } finally {
            wrapper.deleteKey("key_1")
            for (suffix in listOf("", "-wal", "-shm", "-journal")) {
                File("${dbFile.absolutePath}$suffix").delete()
            }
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
}
