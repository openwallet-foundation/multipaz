package org.multipaz.storage

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.io.bytestring.encodeToByteString
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.SecretKey
import org.multipaz.document.DocumentStore
import org.multipaz.document.buildDocumentStore
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.base.BaseStorageTable
import org.multipaz.storage.encrypted.EncryptedStorage
import org.multipaz.storage.encrypted.RawStorageKeyWrapper
import org.multipaz.storage.encrypted.StorageKeyWrapper
import org.multipaz.storage.ephemeral.EphemeralStorage
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

class EncryptedStorageTest {

    private class MutableClock(var nowInstant: Instant) : Clock {
        override fun now(): Instant = nowInstant
    }

    private fun randomMasterKey(): SecretKey = SecretKey(Crypto.secureRandom.nextBytes(32))

    private fun ByteArray.containsSubsequence(needle: ByteArray): Boolean {
        if (needle.isEmpty()) return true
        if (needle.size > size) return false
        outer@ for (i in 0..(size - needle.size)) {
            for (j in needle.indices) {
                if (this[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }

    private fun ByteString.flipBit(offset: Int): ByteString {
        val copy = toByteArray()
        copy[offset] = (copy[offset].toInt() xor 0x01).toByte()
        return ByteString(copy)
    }

    @Test
    fun testCrudPartitionsExpirationAndPersistence() = runTest {
        val clock = MutableClock(Instant.parse("2025-01-01T00:00:00Z"))
        val masterKey = randomMasterKey()
        val delegate = EphemeralStorage(clock)

        val tableSpec = StorageTableSpec(
            name = "Credentials",
            supportPartitions = true,
            supportExpiration = true
        )

        var autoKey1: String
        var autoKey2: String
        RawStorageKeyWrapper(masterKey).use { wrapper ->
            EncryptedStorage(delegate, wrapper, keySize = 1).use { encrypted ->
                val table = encrypted.getTable(tableSpec)
                assertEquals(emptyList(), table.enumerate(partitionId = "p1"))
                assertNull(table.get("missing", partitionId = "p1"))

                table.insert(key = "empty", data = ByteString(), partitionId = "p1")
                assertEquals(ByteString(), table.get("empty", partitionId = "p1"))

                val secret = "super-sensitive-credential-payload".encodeToByteString()
                table.insert(key = "k1", data = secret, partitionId = "p1")
                table.insert(key = "k2", data = secret, partitionId = "p1")
                assertEquals(secret, table.get("k1", partitionId = "p1"))
                assertEquals(secret, table.get("k2", partitionId = "p1"))

                val rawTable = delegate.getTable(tableSpec)
                val raw1 = rawTable.get("k1", partitionId = "p1")!!.toByteArray()
                val raw2 = rawTable.get("k2", partitionId = "p1")!!.toByteArray()
                assertFalse(raw1.containsSubsequence(secret.toByteArray()))
                assertFalse(raw1.contentEquals(raw2))
                assertEquals("MPZE", raw1.copyOfRange(0, 4).decodeToString())

                autoKey1 = table.insert(
                    key = null,
                    data = "short-lived".encodeToByteString(),
                    partitionId = "p2",
                    expiration = clock.now() + 2.minutes
                )
                autoKey2 = table.insert(
                    key = null,
                    data = "longer-lived".encodeToByteString(),
                    partitionId = "p2",
                    expiration = clock.now() + 10.minutes
                )
                assertNotEquals(autoKey1, autoKey2)

                table.update(
                    key = autoKey1,
                    data = "short-lived-updated".encodeToByteString(),
                    partitionId = "p2",
                    expiration = null
                )
                assertEquals(
                    "short-lived-updated".encodeToByteString(),
                    table.get(autoKey1, partitionId = "p2")
                )

                clock.nowInstant = clock.now() + 5.minutes
                assertNull(table.get(autoKey1, partitionId = "p2"))
                assertEquals(listOf(autoKey2), table.enumerate(partitionId = "p2"))
                val enumerated = table.enumerateWithData(partitionId = "p2")
                assertEquals(listOf(autoKey2 to "longer-lived".encodeToByteString()), enumerated)
                encrypted.purgeExpired()
                assertNull(rawTable.get(autoKey1, partitionId = "p2"))

                assertTrue(table.delete("empty", partitionId = "p1"))
                assertFalse(table.delete("empty", partitionId = "p1"))
                table.deletePartition("p2")
                assertEquals(emptyList(), table.enumerate(partitionId = "p2"))
            }
        }

        val serialized = delegate.serialize()
        val reopenedDelegate = EphemeralStorage.deserialize(serialized, clock)
        RawStorageKeyWrapper(masterKey).use { wrapper ->
            EncryptedStorage(reopenedDelegate, wrapper).use { reopened ->
                val table = reopened.getTable(tableSpec)
                assertEquals(
                    "super-sensitive-credential-payload",
                    table.get("k1", partitionId = "p1")!!.decodeToString()
                )
                assertEquals(2, table.enumerate(partitionId = "p1").size)
                assertEquals(1, table.enumerate(partitionId = "p1", limit = 1).size)
                assertEquals(emptyList(), table.enumerate(partitionId = "p1", limit = 0))
                assertEquals(emptyList(), table.enumerateWithData(partitionId = "p1", limit = 0))
            }
        }

        RawStorageKeyWrapper(masterKey).use { wrapper ->
            EncryptedStorage(delegate, wrapper).use { second ->
                val table = second.getTable(tableSpec)
                assertEquals(
                    "super-sensitive-credential-payload",
                    table.get("k2", partitionId = "p1")!!.decodeToString()
                )
            }
        }

        masterKey.close()
    }

    @Test
    fun testTamperingTruncationSwapAndPlaintextDowngradeFailClosed() = runTest {
        randomMasterKey().use { masterKey ->
            val delegate = EphemeralStorage()
            val tableSpec1 = StorageTableSpec("TableOne", supportPartitions = true, supportExpiration = false)
            val tableSpec2 = StorageTableSpec("TableTwo", supportPartitions = true, supportExpiration = false)

            RawStorageKeyWrapper(masterKey).use { wrapper ->
                EncryptedStorage(delegate, wrapper).use { encrypted ->
                    val table1 = encrypted.getTable(tableSpec1)
                    val table2 = encrypted.getTable(tableSpec2)

                    table1.insert("k1", "alpha".encodeToByteString(), partitionId = "p1")
                    table1.insert("k2", "beta".encodeToByteString(), partitionId = "p1")
                    table1.insert("k1", "gamma".encodeToByteString(), partitionId = "p2")
                    table2.insert("k1", "delta".encodeToByteString(), partitionId = "p1")

                    val rawTable1 = delegate.getTable(tableSpec1)
                    val rawTable2 = delegate.getTable(tableSpec2)

                    val validBlob = rawTable1.get("k1", partitionId = "p1")!!

                    // 1. Bit flips across magic, version, keyVersion, salt, ciphertext, tag
                    for (offset in listOf(0, 4, 8, 9, 41, validBlob.size - 1)) {
                        rawTable1.update("k1", validBlob.flipBit(offset), partitionId = "p1")
                        assertFailsWith<StorageDecryptionException> {
                            table1.get("k1", partitionId = "p1")
                        }
                        assertFailsWith<StorageDecryptionException> {
                            table1.enumerateWithData(partitionId = "p1")
                        }
                    }
                    rawTable1.update("k1", validBlob, partitionId = "p1")

                    // 2. Truncated payloads (< 57 bytes minimum)
                    for (len in listOf(0, 40, 56)) {
                        val truncated = ByteString(validBlob.toByteArray().copyOfRange(0, len))
                        rawTable1.update("k1", truncated, partitionId = "p1")
                        assertFailsWith<StorageDecryptionException> {
                            table1.get("k1", partitionId = "p1")
                        }
                        assertFailsWith<StorageDecryptionException> {
                            table1.enumerateWithData(partitionId = "p1")
                        }
                    }
                    rawTable1.update("k1", validBlob, partitionId = "p1")

                    // 3. Unsupported formatVersion and keyVersion
                    val badVersion = validBlob.toByteArray().apply { this[4] = 0x02 }
                    rawTable1.update("k1", ByteString(badVersion), partitionId = "p1")
                    assertFailsWith<StorageDecryptionException> {
                        table1.get("k1", partitionId = "p1")
                    }

                    val unknownKeyVersion = validBlob.toByteArray().apply { this[8] = 99 }
                    rawTable1.update("k1", ByteString(unknownKeyVersion), partitionId = "p1")
                    assertFailsWith<StorageDecryptionException> {
                        table1.get("k1", partitionId = "p1")
                    }

                    val zeroKeyVersion = validBlob.toByteArray().apply { this[8] = 0 }
                    rawTable1.update("k1", ByteString(zeroKeyVersion), partitionId = "p1")
                    assertFailsWith<StorageDecryptionException> {
                        table1.get("k1", partitionId = "p1")
                    }
                    rawTable1.update("k1", validBlob, partitionId = "p1")

                    // 4. Cross-key swap (within same table & partition)
                    rawTable1.update("k2", validBlob, partitionId = "p1")
                    assertFailsWith<StorageDecryptionException> {
                        table1.get("k2", partitionId = "p1")
                    }
                    assertFailsWith<StorageDecryptionException> {
                        table1.enumerateWithData(partitionId = "p1")
                    }

                    // 5. Cross-partition swap
                    rawTable1.update("k1", validBlob, partitionId = "p2")
                    assertFailsWith<StorageDecryptionException> {
                        table1.get("k1", partitionId = "p2")
                    }
                    assertFailsWith<StorageDecryptionException> {
                        table1.enumerateWithData(partitionId = "p2")
                    }

                    // 6. Cross-table swap
                    rawTable2.update("k1", validBlob, partitionId = "p1")
                    assertFailsWith<StorageDecryptionException> {
                        table2.get("k1", partitionId = "p1")
                    }
                    assertFailsWith<StorageDecryptionException> {
                        table2.enumerateWithData(partitionId = "p1")
                    }

                    // 7. Plaintext downgrade injection (no MPZE magic header)
                    rawTable1.update("k1", "attacker-injected-plaintext".encodeToByteString(), partitionId = "p1")
                    assertFailsWith<StorageDecryptionException> {
                        table1.get("k1", partitionId = "p1")
                    }
                    assertFailsWith<StorageDecryptionException> {
                        table1.enumerateWithData(partitionId = "p1")
                    }
                }
            }
        }
    }

    @Test
    fun testWrongKeyMetadataTamperingWipeAndDowngradeFailClosed() = runTest {
        val rightKey = randomMasterKey()
        val wrongKey = randomMasterKey()
        val delegate = EphemeralStorage()
        val spec = StorageTableSpec("Secrets", supportPartitions = false, supportExpiration = false)

        try {
            RawStorageKeyWrapper(rightKey).use { rightWrapper ->
                EncryptedStorage(delegate, rightWrapper).use { encrypted ->
                    encrypted.getTable(spec).insert("secret", "top-secret".encodeToByteString())
                }

                // Reopen with wrong master key -> fails closed
                RawStorageKeyWrapper(wrongKey).use { wrongWrapper ->
                    EncryptedStorage(delegate, wrongWrapper).use { wrongEncrypted ->
                        assertFailsWith<StorageDecryptionException> {
                            wrongEncrypted.getTable(spec)
                        }
                    }
                }

                val keysTable = delegate.getTable(EncryptedStorage.KEYS_TABLE_SPEC)

                // Tamper authenticated active_key_version record -> fails closed
                val originalActiveVersion = keysTable.get("active_key_version")!!
                keysTable.update(
                    "active_key_version",
                    originalActiveVersion.flipBit(originalActiveVersion.size - 1)
                )
                EncryptedStorage(delegate, rightWrapper).use { tamperedActive ->
                    assertFailsWith<StorageDecryptionException> {
                        tamperedActive.getTable(spec)
                    }
                }
                keysTable.update("active_key_version", originalActiveVersion)

                // Presence of newer key_2 while active_key_version stays 1 -> downgrade rejected
                val otherWrapped = rightWrapper.wrapKey("key_2", rightKey)
                keysTable.insert("key_2", otherWrapped)
                EncryptedStorage(delegate, rightWrapper).use { downgraded ->
                    assertFailsWith<StorageDecryptionException> {
                        downgraded.getTable(spec)
                    }
                }
                // Deleting active_key_version when key_2 exists -> rejected
                keysTable.delete("active_key_version")
                EncryptedStorage(delegate, rightWrapper).use { missingActiveWithRotated ->
                    assertFailsWith<StorageDecryptionException> {
                        missingActiveWithRotated.getTable(spec)
                    }
                }
                keysTable.delete("key_2")
                keysTable.insert("active_key_version", originalActiveVersion)

                // Tamper wrapped key_1 -> fails closed
                val originalWrapped = keysTable.get("key_1")!!
                keysTable.update("key_1", originalWrapped.flipBit(originalWrapped.size - 1))
                EncryptedStorage(delegate, rightWrapper).use { tampered ->
                    assertFailsWith<StorageDecryptionException> {
                        tampered.getTable(spec)
                    }
                }

                // Deleting BOTH key_1 and active_key_version while user table exists must fail closed
                // rather than silently regenerating a new DEK.
                keysTable.delete("key_1")
                keysTable.delete("active_key_version")
                EncryptedStorage(delegate, rightWrapper).use { wipedMetadata ->
                    assertFailsWith<StorageDecryptionException> {
                        wipedMetadata.getTable(spec)
                    }
                }
            }
        } finally {
            rightKey.close()
            wrongKey.close()
        }
    }

    @Test
    fun testRawStorageKeyWrapperValidationContextAndDeterministicRandom() = runTest {
        assertFailsWith<IllegalArgumentException> {
            RawStorageKeyWrapper(SecretKey(ByteArray(16)))
        }
        val destroyed = randomMasterKey()
        destroyed.close()
        assertFailsWith<IllegalStateException> {
            RawStorageKeyWrapper(destroyed)
        }

        val masterKey = randomMasterKey()
        RawStorageKeyWrapper(masterKey, context = "db_one", random = Random(42)).use { wrapper1 ->
            masterKey.close() // Verify wrapper keeps an independent defensive copy

            val dek = randomMasterKey()
            val wrapped1 = wrapper1.wrapKey("key_1", dek)
            wrapper1.unwrapKey("key_1", wrapped1).use { unwrapped ->
                assertContentEquals(dek.toByteArray(), unwrapped.toByteArray())
            }

            assertFailsWith<StorageDecryptionException> {
                wrapper1.unwrapKey("key_2", wrapped1)
            }
            assertFailsWith<StorageDecryptionException> {
                wrapper1.unwrapKey("key_1", ByteString(wrapped1.toByteArray().copyOfRange(0, 10)))
            }
            assertFailsWith<StorageDecryptionException> {
                wrapper1.unwrapKey("key_1", wrapped1.flipBit(wrapped1.size - 1))
            }

            wrapper1.close()
            assertFailsWith<IllegalStateException> {
                wrapper1.unwrapKey("key_1", wrapped1)
            }
            dek.close()
        }

        // Cross-context isolation & deterministic Random reproducibility
        randomMasterKey().use { mk ->
            val dekBytes = Crypto.secureRandom.nextBytes(32)
            val dek = SecretKey(dekBytes)
            RawStorageKeyWrapper(mk, context = "db_a", random = Random(1234)).use { wa1 ->
                RawStorageKeyWrapper(mk, context = "db_a", random = Random(1234)).use { wa2 ->
                    RawStorageKeyWrapper(mk, context = "db_b", random = Random(1234)).use { wb ->
                        val w1 = wa1.wrapKey("key_1", dek)
                        val w2 = wa2.wrapKey("key_1", dek)
                        assertEquals(w1, w2)
                        assertFailsWith<StorageDecryptionException> {
                            wb.unwrapKey("key_1", w1)
                        }

                        // Reproducible record encryption across fresh instances with identical Random(seed)
                        val d1 = EphemeralStorage()
                        val d2 = EphemeralStorage()
                        val s = StorageTableSpec("Det", false, false)
                        EncryptedStorage(d1, wa1, random = Random(99)).use { e1 ->
                            e1.getTable(s).insert("k", "payload".encodeToByteString())
                        }
                        EncryptedStorage(d2, wa2, random = Random(99)).use { e2 ->
                            e2.getTable(s).insert("k", "payload".encodeToByteString())
                        }
                        assertEquals(d1.getTable(s).get("k"), d2.getTable(s).get("k"))
                    }
                }
            }
            dek.close()
        }
    }

    @Test
    fun testSchemaUpgradeAfterMigrationAndThroughEncryptedStorage() = runTest {
        randomMasterKey().use { masterKey ->
            val v0Spec = StorageTableSpec(
                name = "Docs",
                supportPartitions = false,
                supportExpiration = false,
                schemaVersion = 0
            )
            val v1Spec = object : StorageTableSpec(
                name = "Docs",
                supportPartitions = false,
                supportExpiration = false,
                schemaVersion = 1
            ) {
                override suspend fun schemaUpgrade(oldTable: BaseStorageTable) {
                    for (id in oldTable.enumerate()) {
                        val oldText = oldTable.get(id)!!.decodeToString()
                        oldTable.update(id, oldText.replace("v0:", "v1:").encodeToByteString())
                    }
                }
            }

            // Start from a plaintext v0 table, migrate in v0, then start v1 calling migratePlaintextTables(v1Spec)
            // before opening getTable(v1Spec) — must NOT corrupt ciphertext by running v1Spec.schemaUpgrade raw.
            val delegate = EphemeralStorage()
            val rawV0 = delegate.getTable(v0Spec)
            rawV0.insert("doc1", "v0:alpha".encodeToByteString())
            rawV0.insert("doc2", "v0:beta".encodeToByteString())

            RawStorageKeyWrapper(masterKey).use { wrapper ->
                EncryptedStorage(delegate, wrapper).use { encryptedV0 ->
                    encryptedV0.migratePlaintextTables(listOf(v0Spec))
                }

                val reopenedDelegate = EphemeralStorage.deserialize(delegate.serialize())
                EncryptedStorage(reopenedDelegate, wrapper).use { encryptedV1 ->
                    encryptedV1.migratePlaintextTables(listOf(v1Spec))
                    val table1 = encryptedV1.getTable(v1Spec)
                    assertEquals("v1:alpha", table1.get("doc1")!!.decodeToString())
                    assertEquals("v1:beta", table1.get("doc2")!!.decodeToString())

                    val raw = reopenedDelegate.getTable(v1Spec).get("doc1")!!.toByteArray()
                    assertFalse(raw.containsSubsequence("v1:alpha".encodeToByteArray()))
                }
            }
        }
    }

    @Test
    fun testPlaintextMigrationMultiPagePartitionsExpirationAndMarkerChecks() = runTest {
        val clock = MutableClock(Instant.parse("2025-02-01T00:00:00Z"))
        randomMasterKey().use { masterKey ->
            val plainSpec = StorageTableSpec(
                name = "PlainItems",
                supportPartitions = false,
                supportExpiration = true
            )
            val partitionedSpec = StorageTableSpec(
                name = "PartItems",
                supportPartitions = true,
                supportExpiration = false
            )

            val delegate = EphemeralStorage(clock)
            val rawPlain = delegate.getTable(plainSpec)
            val rawPart = delegate.getTable(partitionedSpec)

            // Insert one already-expired secret row that must be purged during migration.
            rawPlain.insert(
                key = "expired_secret",
                data = "EXPIRED-PLAINTEXT-LEAK".encodeToByteString(),
                expiration = clock.now() + 1.minutes
            )
            clock.nowInstant = clock.now() + 2.minutes

            for (i in 0 until 135) {
                val payload = if (i == 0) "MPZE-not-actually-encrypted" else "value-$i"
                rawPlain.insert(
                    key = "k_${i.toString().padStart(3, '0')}",
                    data = payload.encodeToByteString(),
                    expiration = clock.now() + 10.minutes
                )
            }
            rawPart.insert("pA_1", "secret-A".encodeToByteString(), partitionId = "partA")
            rawPart.insert("pB_1", "secret-B".encodeToByteString(), partitionId = "partB")

            RawStorageKeyWrapper(masterKey).use { wrapper ->
                EncryptedStorage(delegate, wrapper).use { encrypted ->
                    assertFailsWith<IllegalArgumentException> {
                        encrypted.migratePlaintextTables(listOf(partitionedSpec))
                    }
                    assertFailsWith<IllegalArgumentException> {
                        encrypted.migratePlaintextTable(plainSpec, partitionIds = listOf("extra"))
                    }
                    assertFailsWith<IllegalArgumentException> {
                        encrypted.migratePlaintextTable(partitionedSpec, partitionIds = emptyList())
                    }

                    // Opening an unmigrated non-empty database directly via getTable() fails closed.
                    assertFailsWith<StorageDecryptionException> {
                        encrypted.getTable(plainSpec)
                    }

                    // Simulate crash-recovery: migration initializes key_1 then pre-encrypts one row
                    // before completing all tables.
                    encrypted.migratePlaintextTables(emptyList())
                    val partialEncrypted = encrypted.getTable(plainSpec)
                    partialEncrypted.update(
                        key = "k_010",
                        data = "already-encrypted-value".encodeToByteString(),
                        expiration = clock.now() + 20.minutes
                    )

                    encrypted.migratePlaintextTables(listOf(plainSpec))
                    val keysTable = delegate.getTable(EncryptedStorage.KEYS_TABLE_SPEC)
                    val plainMarkerKey = keysTable.enumerate().single { it.startsWith("migrated_") }
                    encrypted.migratePlaintextTable(partitionedSpec, partitionIds = listOf("partA", "partB"))

                    // Confirm expired plaintext record was scrubbed from serialized delegate bytes.
                    assertFalse(
                        delegate.serialize().toByteArray()
                            .containsSubsequence("EXPIRED-PLAINTEXT-LEAK".encodeToByteArray())
                    )

                    assertEquals(
                        "MPZE-not-actually-encrypted",
                        partialEncrypted.get("k_000")!!.decodeToString()
                    )
                    assertEquals(
                        "already-encrypted-value",
                        partialEncrypted.get("k_010")!!.decodeToString()
                    )
                    assertEquals("value-134", partialEncrypted.get("k_134")!!.decodeToString())

                    val encPart = encrypted.getTable(partitionedSpec)
                    assertEquals("secret-A", encPart.get("pA_1", "partA")!!.decodeToString())
                    assertEquals("secret-B", encPart.get("pB_1", "partB")!!.decodeToString())

                    clock.nowInstant = clock.now() + 15.minutes
                    assertNull(partialEncrypted.get("k_000"))
                    assertEquals("already-encrypted-value", partialEncrypted.get("k_010")!!.decodeToString())

                    // Post-migration downgrade check (while marker remains intact).
                    rawPlain.update("k_010", "injected-after-migration".encodeToByteString())
                    encrypted.migratePlaintextTables(listOf(plainSpec))
                    assertFailsWith<StorageDecryptionException> {
                        partialEncrypted.get("k_010")
                    }

                    // Tampering with the migration completion marker must fail closed.
                    val markerBlob = keysTable.get(plainMarkerKey)!!
                    keysTable.update(plainMarkerKey, markerBlob.flipBit(markerBlob.size - 1))
                    assertFailsWith<StorageDecryptionException> {
                        encrypted.migratePlaintextTables(listOf(plainSpec))
                    }
                }
            }
        }
    }

    @Test
    fun testTamperedEnvelopeDuringCrashResumedMigrationFailsClosed() = runTest {
        randomMasterKey().use { masterKey ->
            val spec = StorageTableSpec("Partial", supportPartitions = false, supportExpiration = false)
            val delegate = EphemeralStorage()
            RawStorageKeyWrapper(masterKey).use { wrapper ->
                EncryptedStorage(delegate, wrapper).use { encrypted ->
                    val table = encrypted.getTable(spec)
                    table.insert("k1", "valid-data".encodeToByteString())
                    val rawTable = delegate.getTable(spec)
                    val validEnvelope = rawTable.get("k1")!!
                    // Tamper an already-enveloped MPZE v1 row before any migration marker exists.
                    rawTable.update("k1", validEnvelope.flipBit(validEnvelope.size - 1))
                    assertFailsWith<StorageDecryptionException> {
                        encrypted.migratePlaintextTables(listOf(spec))
                    }
                }
            }
        }
    }

    @Test
    fun testEvictCachedKeysAndStorageKeyLockedException() = runTest {
        randomMasterKey().use { masterKey ->
            RawStorageKeyWrapper(masterKey).use { inner ->
                var isLocked = false
                val lockableWrapper = object : StorageKeyWrapper {
                    override suspend fun wrapKey(keyId: String, plaintextKey: SecretKey): ByteString {
                        if (isLocked) {
                            throw StorageKeyLockedException("Device is locked")
                        }
                        return inner.wrapKey(keyId, plaintextKey)
                    }

                    override suspend fun unwrapKey(keyId: String, wrappedKey: ByteString): SecretKey {
                        if (isLocked) {
                            throw StorageKeyLockedException("Device is locked")
                        }
                        return inner.unwrapKey(keyId, wrappedKey)
                    }
                }

                val delegate = EphemeralStorage()
                val spec = StorageTableSpec("Lockable", supportPartitions = false, supportExpiration = false)
                EncryptedStorage(delegate, lockableWrapper).use { encrypted ->
                    val table = encrypted.getTable(spec)
                    table.insert("k1", "before-lock".encodeToByteString())

                    // Lock device without evicting yet vs after evictCachedKeys()
                    encrypted.evictCachedKeys()
                    isLocked = true
                    assertFailsWith<StorageKeyLockedException> {
                        table.get("k1")
                    }
                    assertFailsWith<StorageKeyLockedException> {
                        table.insert("k2", "while-locked".encodeToByteString())
                    }

                    // Unlocking allows existing table handle to resume cleanly.
                    isLocked = false
                    assertEquals("before-lock", table.get("k1")!!.decodeToString())
                    table.insert("k2", "after-unlock".encodeToByteString())
                    assertEquals("after-unlock", table.get("k2")!!.decodeToString())
                }
            }
        }
    }

    @Test
    fun testValidationAndCloseBehavior() = runTest {
        randomMasterKey().use { masterKey ->
            val delegate = EphemeralStorage()
            RawStorageKeyWrapper(masterKey).use { wrapper ->
                val encrypted = EncryptedStorage(delegate, wrapper)

                assertFailsWith<IllegalArgumentException> {
                    EncryptedStorage(delegate, wrapper, keySize = 0)
                }
                assertFailsWith<IllegalArgumentException> {
                    encrypted.getTable(StorageTableSpec(EncryptedStorage.KEYS_TABLE_NAME, false, false))
                }
                assertFailsWith<IllegalArgumentException> {
                    encrypted.getTable(
                        StorageTableSpec(EncryptedStorage.KEYS_TABLE_NAME.lowercase(), false, false)
                    )
                }

                val spec1 = StorageTableSpec("Users", false, false)
                val spec2 = StorageTableSpec("users", false, false)
                val table = encrypted.getTable(spec1)
                assertFailsWith<IllegalArgumentException> {
                    encrypted.getTable(spec2)
                }

                encrypted.close()
                encrypted.close()
                encrypted.evictCachedKeys() // No-op after close

                assertFailsWith<IllegalStateException> {
                    encrypted.getTable(spec1)
                }
                assertFailsWith<IllegalStateException> {
                    encrypted.purgeExpired()
                }
                assertFailsWith<IllegalStateException> {
                    encrypted.migratePlaintextTables(listOf(spec1))
                }
                assertFailsWith<IllegalStateException> {
                    table.get("k")
                }
                assertFailsWith<IllegalStateException> {
                    table.insert("k", ByteString(1))
                }
                assertFailsWith<IllegalStateException> {
                    table.update("k", ByteString(1))
                }
                assertFailsWith<IllegalStateException> {
                    table.delete("k")
                }
                assertFailsWith<IllegalStateException> {
                    table.deleteAll()
                }
                assertFailsWith<IllegalStateException> {
                    table.enumerate()
                }
                assertFailsWith<IllegalStateException> {
                    table.enumerateWithData()
                }
            }
        }
    }

    @Test
    fun testConcurrentInitializationConvergesOnSingleDek() = runTest {
        withContext(Dispatchers.Default) {
            randomMasterKey().use { masterKey ->
                val delegate = EphemeralStorage()
                val spec = StorageTableSpec("SharedTable", supportPartitions = false, supportExpiration = false)
                RawStorageKeyWrapper(masterKey).use { wrapper ->
                    val instances = (0 until 8).map { EncryptedStorage(delegate, wrapper) }
                    try {
                        val keys = instances.mapIndexed { idx, storage ->
                            async {
                                val table = storage.getTable(spec)
                                val key = "item_$idx"
                                table.insert(key, "payload_$idx".encodeToByteString())
                                key to "payload_$idx"
                            }
                        }.awaitAll()

                        val verifierTable = instances.first().getTable(spec)
                        for ((key, expected) in keys) {
                            assertEquals(expected, verifierTable.get(key)!!.decodeToString())
                        }
                    } finally {
                        instances.forEach { it.close() }
                    }
                }
            }
        }
    }

    @Test
    fun testSoftwareSecureAreaAndDocumentStoreIntegration() = runTest {
        val masterKey = randomMasterKey()
        val delegate = EphemeralStorage()
        val sensitiveName = "TOP-SECRET-PASSPORT-NAME-12345"

        val documentId = RawStorageKeyWrapper(masterKey).use { wrapper ->
            EncryptedStorage(delegate, wrapper).use { encrypted ->
                val secureArea = SoftwareSecureArea.create(encrypted)
                val keyInfo = secureArea.createKey(
                    alias = "authKey",
                    createKeySettings = SoftwareCreateKeySettings.Builder()
                        .setAlgorithm(Algorithm.ESP256)
                        .build()
                )
                assertEquals(EcCurve.P256, keyInfo.publicKey.curve)

                val repo = SecureAreaRepository.Builder().add(secureArea).build()
                val documentStore: DocumentStore = buildDocumentStore(
                    storage = encrypted,
                    secureAreaRepository = repo
                ) {}
                val doc = documentStore.createDocument(
                    displayName = sensitiveName,
                    typeDisplayName = "Passport"
                )
                doc.identifier
            }
        }

        val rawSerialized = delegate.serialize()
        assertFalse(rawSerialized.toByteArray().containsSubsequence(sensitiveName.encodeToByteArray()))

        val reopenedDelegate = EphemeralStorage.deserialize(rawSerialized)
        RawStorageKeyWrapper(masterKey).use { wrapper ->
            EncryptedStorage(reopenedDelegate, wrapper).use { reopened ->
                val secureArea = SoftwareSecureArea.create(reopened)
                val signature = secureArea.sign("authKey", "challenge".encodeToByteArray())
                val repo = SecureAreaRepository.Builder().add(secureArea).build()
                val documentStore = buildDocumentStore(
                    storage = reopened,
                    secureAreaRepository = repo
                ) {}
                val doc = documentStore.lookupDocument(documentId)!!
                assertEquals(sensitiveName, doc.displayName)
                assertTrue(signature.toCoseEncoded().isNotEmpty())
            }
        }

        masterKey.close()
    }

    @Test
    fun testSchemaUpgradeDuringPartiallyMigratedPartitionedTable() = runTest {
        randomMasterKey().use { masterKey ->
            val v0Spec = StorageTableSpec(
                name = "PartDocs",
                supportPartitions = true,
                supportExpiration = false,
                schemaVersion = 0
            )
            val v1Spec = object : StorageTableSpec(
                name = "PartDocs",
                supportPartitions = true,
                supportExpiration = false,
                schemaVersion = 1
            ) {
                override suspend fun schemaUpgrade(oldTable: BaseStorageTable) {
                    for (partitionId in listOf("partA", "partB")) {
                        for ((id, value) in oldTable.enumerateWithData(partitionId = partitionId)) {
                            val current = value.decodeToString()
                            assertEquals(current, oldTable.get(id, partitionId = partitionId)!!.decodeToString())
                            if (current.startsWith("v0:")) {
                                oldTable.update(
                                    key = id,
                                    data = current.replace("v0:", "v1:").encodeToByteString(),
                                    partitionId = partitionId
                                )
                            }
                        }
                    }
                }
            }

            val delegate = EphemeralStorage()
            val rawV0 = delegate.getTable(v0Spec)
            rawV0.insert("a1", "v0:alpha".encodeToByteString(), partitionId = "partA")
            rawV0.insert("b1", "v0:beta".encodeToByteString(), partitionId = "partB")
            rawV0.insert("b2", "untouched-plain".encodeToByteString(), partitionId = "partB")

            RawStorageKeyWrapper(masterKey).use { wrapper ->
                // Migrate only partA in v0 while partB remains plaintext.
                EncryptedStorage(delegate, wrapper).use { encryptedV0 ->
                    encryptedV0.migratePlaintextTable(v0Spec, listOf("partA"))
                }
                val partiallyMigratedSnapshot = delegate.serialize()

                val reopenedDelegate = EphemeralStorage.deserialize(partiallyMigratedSnapshot)
                EncryptedStorage(reopenedDelegate, wrapper).use { encryptedV1 ->
                    encryptedV1.migratePlaintextTable(v1Spec, listOf("partA", "partB"))
                    val table1 = encryptedV1.getTable(v1Spec)
                    assertEquals("v1:alpha", table1.get("a1", "partA")!!.decodeToString())
                    assertEquals("v1:beta", table1.get("b1", "partB")!!.decodeToString())
                    assertEquals("untouched-plain", table1.get("b2", "partB")!!.decodeToString())

                    val serializedAfter = reopenedDelegate.serialize().toByteArray()
                    assertFalse(serializedAfter.containsSubsequence("v0:alpha".encodeToByteArray()))
                    assertFalse(serializedAfter.containsSubsequence("v0:beta".encodeToByteArray()))
                    assertFalse(serializedAfter.containsSubsequence("v1:alpha".encodeToByteArray()))
                    assertFalse(serializedAfter.containsSubsequence("v1:beta".encodeToByteArray()))
                    assertFalse(serializedAfter.containsSubsequence("untouched-plain".encodeToByteArray()))
                }

                // Plaintext downgrade in already-migrated partA must fail closed during v1 upgrade.
                val tamperedDelegate = EphemeralStorage.deserialize(partiallyMigratedSnapshot)
                tamperedDelegate.getTable(v0Spec).update(
                    key = "a1",
                    data = "forged-plaintext".encodeToByteString(),
                    partitionId = "partA"
                )
                val reopenedTamperedDelegate = EphemeralStorage.deserialize(tamperedDelegate.serialize())
                EncryptedStorage(reopenedTamperedDelegate, wrapper).use { tamperedEncryptedV1 ->
                    assertFailsWith<StorageDecryptionException> {
                        tamperedEncryptedV1.migratePlaintextTable(v1Spec, listOf("partA", "partB"))
                    }
                }
            }
        }
    }
}
