package org.multipaz.storage.encrypted

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.buildCborArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.Hkdf
import org.multipaz.crypto.SecretKey
import org.multipaz.crypto.secureZero
import org.multipaz.storage.KeyExistsStorageException
import org.multipaz.storage.NoRecordStorageException
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageDecryptionException
import org.multipaz.storage.StorageKeyLockedException
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.base.BaseStorage
import org.multipaz.storage.base.BaseStorageTable
import org.multipaz.util.SynchronizedLock
import org.multipaz.util.toBase64Url
import org.multipaz.util.withLock
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random
import kotlin.time.Instant

/**
 * A [Storage] decorator that encrypts and authenticates record values stored in a [delegate]
 * [Storage] using envelope encryption.
 *
 * A 256-bit Data Encryption Key (DEK) is generated on first initialization, wrapped by
 * [keyWrapper], and stored in a reserved metadata table ([KEYS_TABLE_NAME]) inside [delegate].
 * Each record value is encrypted in-process with `Algorithm.A256GCM` using a unique per-record
 * 256-bit key derived via `HKDF-SHA256` from the DEK and a fresh 32-byte CSPRNG salt, paired
 * with a fixed 12-byte zero nonce and Additional Authenticated Data (AAD) binding the full 41-byte
 * envelope header (`magic || formatVersion || keyVersion || salt`) together with
 * `(tableName, partitionId, key)`.
 *
 * ## Security Boundaries and Lifecycle
 * - **Authenticated vs. visible metadata:** `tableName`, `partitionId`, `key`, and `expiration`
 *   timestamps remain visible in [delegate] so indexing, pagination, and expiration pruning run
 *   natively in the underlying storage engine. While `(tableName, partitionId, key)` are
 *   authenticated in GCM AAD, `expiration` is **not** authenticated: an attacker with offline
 *   write access to the underlying database could modify `expiration` timestamps (for example, to
 *   prevent expiry) without failing GCM verification.
 * - **Non-goals of per-record AEAD:** Per-record AEAD protects record value confidentiality and
 *   detects per-row ciphertext tampering or cross-key/cross-partition/cross-table swapping, but does
 *   not prevent row deletion, table truncation, full-database snapshot rollback, or replaying an
 *   older valid ciphertext for the exact same `(tableName, partitionId, key)`.
 * - **In-memory DEK caching:** Once unwrapped, DEKs remain cached in memory until
 *   [evictCachedKeys] or [close] is called. When pairing with a lock-sensitive or
 *   user-authenticated [StorageKeyWrapper], call [evictCachedKeys] when the app backgrounds or the
 *   device locks to drop cached plaintext DEKs without closing existing [StorageTable] references.
 * - **Wrapper ownership:** [close] zeroizes cached DEKs inside this [EncryptedStorage] instance
 *   but does not close [keyWrapper]; callers using an [AutoCloseable] wrapper (such as
 *   [RawStorageKeyWrapper]) must close it separately when done.
 *
 * @param delegate the underlying [Storage] instance that stores wrapped keys and encrypted values.
 * @param keyWrapper the [StorageKeyWrapper] used to wrap and unwrap the DEK.
 * @param keySize byte length of random bytes used when auto-generating record keys for `insert(key = null, ...)`.
 * @param random random source used to generate salts, DEKs, and auto-generated record keys;
 *   defaults to [Crypto.secureRandom].
 * @throws IllegalArgumentException if [keySize] is not positive.
 */
class EncryptedStorage @Throws(IllegalArgumentException::class) constructor(
    private val delegate: Storage,
    private val keyWrapper: StorageKeyWrapper,
    internal val keySize: Int = DEFAULT_KEY_SIZE,
    internal val random: Random = Crypto.secureRandom
) : Storage, AutoCloseable {

    init {
        require(keySize > 0) { "keySize must be positive, got $keySize" }
    }

    private val keyInitMutex = Mutex()
    private val tableMutex = Mutex()
    private val migrationMutex = Mutex()
    private val tableMap = mutableMapOf<String, EncryptedStorageTable>()

    private val keyStateLock = SynchronizedLock()
    private var closed: Boolean = false
    private var keysTable: StorageTable? = null
    private var activeKeyVersion: UInt? = null
    private val dekCache = mutableMapOf<UInt, SecretKey>()

    override suspend fun getTable(spec: StorageTableSpec): StorageTable {
        checkNotClosed()
        validateUserTableSpec(spec)
        // Initialize keys table and active DEK BEFORE acquiring BaseStorage's lock inside
        // delegate.getTable(spec) so any schemaUpgrade() callback can decrypt old records
        // without re-entering delegate.getTable(KEYS_TABLE_SPEC).
        ensureKeysTableAndActiveDek(allowInitializeOnExistingTables = false)
        return tableMutex.withLock {
            checkNotClosed()
            val normalizedName = spec.name.lowercase()
            val existing = tableMap[normalizedName]
            if (existing != null) {
                if (existing.spec !== spec) {
                    throw IllegalArgumentException("Multiple table specs for table '${spec.name}'")
                }
                return@withLock existing
            }
            val delegateTable = if (delegate is BaseStorage) {
                delegate.getTable(spec) { oldTable ->
                    EncryptedStorageTable(this, oldTable.spec, oldTable)
                }
            } else {
                delegate.getTable(ProxyStorageTableSpec(this, spec))
            }
            val wrapped = EncryptedStorageTable(this, spec, delegateTable)
            tableMap[normalizedName] = wrapped
            wrapped
        }
    }

    override suspend fun purgeExpired() {
        checkNotClosed()
        delegate.purgeExpired()
    }

    /**
     * One-shot migration helper that converts existing plaintext records in non-partitioned
     * tables matching [tableSpecs] to encrypted form.
     *
     * Migration is guarded by an in-database authenticated completion marker per table so
     * re-running it after a completed upgrade is a no-op (returning before opening or upgrading
     * `delegate` tables). Note, however, that if the threat model assumes an offline attacker with
     * write/delete access to the SQLite file before migration is gated off, the caller should either
     * gate migration outside the database or migrate into a fresh database file—because an offline
     * attacker could delete in-database markers. Callers must also ensure no concurrent writes to
     * the target tables occur while migration is running.
     *
     * Expired plaintext records in tables with `supportExpiration == true` are purged before
     * migration, and SQLite-backed [BaseStorage] implementations invoke `PRAGMA secure_delete = ON`
     * + `VACUUM` + `wal_checkpoint(TRUNCATE)` afterward to scrub residual plaintext pages.
     *
     * Callers with partitioned tables should use [migratePlaintextTable] instead and supply the
     * partition IDs to migrate.
     *
     * @param tableSpecs specifications of non-partitioned tables to migrate.
     * @throws IllegalArgumentException if any entry in [tableSpecs] has `supportPartitions == true`
     *   or specifies the reserved key metadata table name.
     * @throws StorageDecryptionException if key unwrapping, marker verification, or partial
     *   ciphertext verification fails.
     * @throws StorageKeyLockedException if [keyWrapper] is locked or requires user authentication.
     * @throws IllegalStateException if this [EncryptedStorage] has been closed.
     * @throws CancellationException if the operation is cancelled.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        StorageDecryptionException::class,
        StorageKeyLockedException::class,
        CancellationException::class
    )
    suspend fun migratePlaintextTables(tableSpecs: List<StorageTableSpec>) {
        checkNotClosed()
        for (spec in tableSpecs) {
            if (spec.supportPartitions) {
                throw IllegalArgumentException(
                    "Table '${spec.name}' uses partitions; call migratePlaintextTable(spec, partitionIds)"
                )
            }
            validateUserTableSpec(spec)
        }
        migrationMutex.withLock {
            checkNotClosed()
            val tableOfKeys = ensureKeysTableAndActiveDek(allowInitializeOnExistingTables = true)
            var migratedAny = false
            for (spec in tableSpecs) {
                if (migratePlaintextTableLocked(tableOfKeys, spec, emptyList())) {
                    migratedAny = true
                }
            }
            if (migratedAny && delegate is BaseStorage) {
                delegate.scrubDeletedData()
            }
        }
    }

    /**
     * One-shot migration helper that converts existing plaintext records in the table described
     * by [spec] to encrypted form.
     *
     * If [spec] has `supportPartitions == true`, every partition ID in [partitionIds] is migrated
     * (and [partitionIds] must be non-empty). If `supportPartitions == false`, [partitionIds] must
     * be empty. Preserves record expiration timestamps, purges expired records prior to migrating
     * expiring tables, skips rows that already hold valid encrypted records (for crash recovery),
     * and fails closed if any record already carrying an `"MPZE"` v1 envelope fails authentication.
     *
     * Completion markers are checked and authenticated before opening `delegate.getTable(spec)`
     * so already-migrated tables return immediately even if `spec.schemaVersion` has since
     * increased. Callers must ensure no concurrent writes to [spec] occur during migration. See
     * [migratePlaintextTables] for the offline-attacker caveat regarding in-database markers.
     *
     * @param spec specification of the table to migrate.
     * @param partitionIds partition IDs to migrate when `spec.supportPartitions == true`; empty otherwise.
     * @throws IllegalArgumentException if [spec] is invalid, uses the reserved key metadata table
     *   name, or [partitionIds] does not match `spec.supportPartitions`.
     * @throws StorageDecryptionException if key unwrapping, marker verification, or partial
     *   ciphertext verification fails.
     * @throws StorageKeyLockedException if [keyWrapper] is locked or requires user authentication.
     * @throws IllegalStateException if this [EncryptedStorage] has been closed.
     * @throws CancellationException if the operation is cancelled.
     */
    @Throws(
        IllegalArgumentException::class,
        IllegalStateException::class,
        StorageDecryptionException::class,
        StorageKeyLockedException::class,
        CancellationException::class
    )
    suspend fun migratePlaintextTable(
        spec: StorageTableSpec,
        partitionIds: List<String> = emptyList()
    ) {
        checkNotClosed()
        validateUserTableSpec(spec)
        if (spec.supportPartitions) {
            require(partitionIds.isNotEmpty()) {
                "partitionIds must be non-empty when migrating partitioned table '${spec.name}'"
            }
        } else {
            require(partitionIds.isEmpty()) {
                "partitionIds must be empty when migrating non-partitioned table '${spec.name}'"
            }
        }

        migrationMutex.withLock {
            checkNotClosed()
            val tableOfKeys = ensureKeysTableAndActiveDek(allowInitializeOnExistingTables = true)
            val migratedAny = migratePlaintextTableLocked(tableOfKeys, spec, partitionIds)
            if (migratedAny && delegate is BaseStorage) {
                delegate.scrubDeletedData()
            }
        }
    }

    /**
     * Zeroizes and drops all cached plaintext DEKs from memory without closing this
     * [EncryptedStorage] instance or invalidating previously opened [StorageTable] handles.
     *
     * Subsequent reads or writes will lazily re-unwrap the required DEK from [keyWrapper],
     * allowing lock-screen or authentication policies to take effect again. Calling this after
     * [close] is a no-op.
     */
    fun evictCachedKeys() {
        keyStateLock.withLock {
            if (!closed) {
                activeKeyVersion = null
                for (dek in dekCache.values) {
                    dek.close()
                }
                dekCache.clear()
            }
        }
    }

    /**
     * Zeroizes all cached plaintext DEKs in memory and marks this [EncryptedStorage] instance as
     * closed. Subsequent operations on this instance or any [StorageTable] obtained from it will
     * throw [IllegalStateException]. Note that this does not close [keyWrapper] or [delegate].
     */
    override fun close() {
        keyStateLock.withLock {
            if (!closed) {
                closed = true
                activeKeyVersion = null
                keysTable = null
                for (dek in dekCache.values) {
                    dek.close()
                }
                dekCache.clear()
            }
        }
    }

    internal fun checkNotClosed() {
        keyStateLock.withLock {
            check(!closed) { "EncryptedStorage has been closed" }
        }
    }

    internal suspend fun encryptRecord(
        tableName: String,
        partitionId: String?,
        key: String,
        plaintext: ByteString,
        hkdfInfo: ByteArray = HKDF_INFO_RECORD
    ): ByteString {
        checkNotClosed()
        val (keyVersion, dek) = borrowActiveDek()
        return dek.use { activeDek ->
            encryptWithDek(
                keyVersion = keyVersion,
                dek = activeDek,
                tableName = tableName,
                partitionId = partitionId,
                key = key,
                plaintext = plaintext,
                hkdfInfo = hkdfInfo
            )
        }
    }

    private suspend fun encryptWithDek(
        keyVersion: UInt,
        dek: SecretKey,
        tableName: String,
        partitionId: String?,
        key: String,
        plaintext: ByteString,
        hkdfInfo: ByteArray
    ): ByteString {
        val salt = random.nextBytes(SALT_SIZE_BYTES)
        val header = buildRecordHeader(
            formatVersion = FORMAT_VERSION,
            keyVersion = keyVersion,
            salt = salt
        )
        val aad = buildRecordAad(
            header = header,
            tableName = tableName,
            partitionId = partitionId,
            key = key
        )
        val plaintextBytes = plaintext.toByteArray()
        val ciphertextWithTag = try {
            val recordKey = Hkdf.deriveKey(
                algorithm = Algorithm.HMAC_SHA256,
                ikm = dek,
                salt = salt.wrapAsByteStringUnsafe(),
                info = hkdfInfo.wrapAsByteStringUnsafe(),
                length = DEK_SIZE_BYTES
            )
            recordKey.use { derived ->
                Crypto.encryptBytes(
                    algorithm = Algorithm.A256GCM,
                    key = derived,
                    nonce = ZERO_NONCE,
                    messagePlaintext = plaintextBytes,
                    aad = aad
                )
            }
        } finally {
            plaintextBytes.secureZero()
        }

        val out = ByteArray(HEADER_SIZE_BYTES + ciphertextWithTag.size)
        header.copyInto(out, destinationOffset = 0)
        ciphertextWithTag.copyInto(out, destinationOffset = HEADER_SIZE_BYTES)
        return ByteString(out)
    }

    internal suspend fun decryptRecord(
        tableName: String,
        partitionId: String?,
        key: String,
        encodedRecord: ByteString,
        hkdfInfo: ByteArray = HKDF_INFO_RECORD
    ): ByteString {
        checkNotClosed()
        val bytes = encodedRecord.toByteArray()
        val keyVersion = parseHeaderKeyVersion(tableName, key, bytes)
        val dek = borrowDek(keyVersion)
        return dek.use { keyMaterial ->
            decryptWithDek(
                keyVersion = keyVersion,
                dek = keyMaterial,
                tableName = tableName,
                partitionId = partitionId,
                key = key,
                bytes = bytes,
                hkdfInfo = hkdfInfo
            )
        }
    }

    private fun parseHeaderKeyVersion(tableName: String, key: String, bytes: ByteArray): UInt {
        if (bytes.size < MIN_RECORD_SIZE_BYTES) {
            throw StorageDecryptionException(
                "Encrypted record for key='$key' in table '$tableName' is truncated " +
                    "(${bytes.size} bytes, minimum $MIN_RECORD_SIZE_BYTES)"
            )
        }
        if (!hasMagicPrefix(bytes)) {
            throw StorageDecryptionException(
                "Record for key='$key' in table '$tableName' does not have encrypted header"
            )
        }
        val formatVersion = bytes[4]
        if (formatVersion != FORMAT_VERSION) {
            throw StorageDecryptionException(
                "Unsupported encrypted record format version ${formatVersion.toInt() and 0xFF} " +
                    "for key='$key' in table '$tableName'"
            )
        }
        val keyVersion = decodeUIntBigEndian(bytes, offset = 5)
        if (keyVersion == 0u) {
            throw StorageDecryptionException(
                "Invalid keyVersion 0 for key='$key' in table '$tableName'"
            )
        }
        return keyVersion
    }

    private suspend fun decryptWithDek(
        keyVersion: UInt,
        dek: SecretKey,
        tableName: String,
        partitionId: String?,
        key: String,
        bytes: ByteArray,
        hkdfInfo: ByteArray
    ): ByteString {
        val header = bytes.copyOfRange(0, HEADER_SIZE_BYTES)
        val salt = bytes.copyOfRange(9, HEADER_SIZE_BYTES)
        val ciphertextWithTag = bytes.copyOfRange(HEADER_SIZE_BYTES, bytes.size)
        val aad = buildRecordAad(
            header = header,
            tableName = tableName,
            partitionId = partitionId,
            key = key
        )
        val plaintextBytes = try {
            val recordKey = Hkdf.deriveKey(
                algorithm = Algorithm.HMAC_SHA256,
                ikm = dek,
                salt = salt.wrapAsByteStringUnsafe(),
                info = hkdfInfo.wrapAsByteStringUnsafe(),
                length = DEK_SIZE_BYTES
            )
            recordKey.use { derived ->
                Crypto.decryptBytes(
                    algorithm = Algorithm.A256GCM,
                    key = derived,
                    nonce = ZERO_NONCE,
                    messageCiphertext = ciphertextWithTag,
                    aad = aad
                )
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: StorageDecryptionException) {
            throw e
        } catch (e: StorageKeyLockedException) {
            throw e
        } catch (e: Exception) {
            throw StorageDecryptionException(
                "Failed to decrypt record for key='$key' in table '$tableName'",
                e
            )
        }
        return try {
            ByteString(plaintextBytes)
        } finally {
            plaintextBytes.secureZero()
        }
    }

    private suspend fun migratePlaintextTableLocked(
        tableOfKeys: StorageTable,
        spec: StorageTableSpec,
        partitionIds: List<String>
    ): Boolean {
        val partitions: List<String?> = if (spec.supportPartitions) partitionIds else listOf(null)
        val pendingPartitions = mutableListOf<Pair<String?, String>>()
        for (partitionId in partitions) {
            val markerKey = buildMigrationMarkerKey(spec.name, partitionId)
            val existingMarker = tableOfKeys.get(markerKey)
            if (existingMarker != null) {
                // Verify authenticated completion marker before touching delegate.getTable(spec) so
                // an already-migrated table with an incremented schemaVersion stays untouched here.
                val payload = decryptRecord(
                    tableName = KEYS_TABLE_NAME,
                    partitionId = null,
                    key = markerKey,
                    encodedRecord = existingMarker,
                    hkdfInfo = HKDF_INFO_METADATA
                )
                if (payload != MIGRATION_MARKER_PAYLOAD) {
                    throw StorageDecryptionException(
                        "Invalid migration completion marker payload for '$markerKey'"
                    )
                }
            } else {
                pendingPartitions.add(partitionId to markerKey)
            }
        }
        if (pendingPartitions.isEmpty()) {
            return false
        }

        val existingMigrationMarkers = tableOfKeys.enumerate()
            .filter { it.startsWith(MIGRATION_MARKER_PREFIX) }
            .toSet()

        val rawTable = tableMutex.withLock {
            checkNotClosed()
            val existing = tableMap[spec.name.lowercase()]
            if (existing != null) {
                if (existing.spec !== spec) {
                    throw IllegalArgumentException("Multiple table specs for table '${spec.name}'")
                }
                existing.delegateTable
            } else {
                val opened = if (delegate is BaseStorage) {
                    delegate.getTable(spec) { oldTable ->
                        MigrationUpgradeStorageTable(
                            encryptedStorage = this,
                            spec = oldTable.spec,
                            delegateTable = oldTable,
                            existingMigrationMarkers = existingMigrationMarkers
                        )
                    }
                } else {
                    delegate.getTable(
                        MigrationProxyStorageTableSpec(this, spec, existingMigrationMarkers)
                    )
                }
                tableMap[spec.name.lowercase()] = EncryptedStorageTable(this, spec, opened)
                opened
            }
        }

        if (spec.supportExpiration) {
            // Purge expired plaintext records before migrating so they do not linger unencrypted.
            if (rawTable is BaseStorageTable) {
                rawTable.purgeExpired()
            } else {
                delegate.purgeExpired()
            }
        }

        for ((partitionId, markerKey) in pendingPartitions) {
            migratePartition(
                tableOfKeys = tableOfKeys,
                rawTable = rawTable,
                tableName = spec.name,
                partitionId = partitionId,
                markerKey = markerKey
            )
        }
        return true
    }

    private suspend fun migratePartition(
        tableOfKeys: StorageTable,
        rawTable: StorageTable,
        tableName: String,
        partitionId: String?,
        markerKey: String
    ) {
        var afterKey: String? = null
        while (true) {
            val page = rawTable.enumerateWithData(
                partitionId = partitionId,
                afterKey = afterKey,
                limit = MIGRATION_PAGE_SIZE
            )
            if (page.isEmpty()) {
                break
            }
            for ((key, rawData) in page) {
                val rawBytes = rawData.toByteArray()
                if (looksLikeEncryptedEnvelope(rawBytes)) {
                    // Fail closed if an already-enveloped MPZE record fails authentication instead of
                    // re-encrypting tampered ciphertext as if it were plaintext.
                    decryptRecord(tableName, partitionId, key, rawData)
                    continue
                }
                val encrypted = encryptRecord(tableName, partitionId, key, rawData)
                try {
                    rawTable.update(
                        key = key,
                        data = encrypted,
                        partitionId = partitionId,
                        expiration = null
                    )
                } catch (_: NoRecordStorageException) {
                    // Record expired or was deleted concurrently between enumerateWithData and update.
                }
            }
            if (page.size < MIGRATION_PAGE_SIZE) {
                break
            }
            afterKey = page.last().first
        }

        val markerValue = encryptRecord(
            tableName = KEYS_TABLE_NAME,
            partitionId = null,
            key = markerKey,
            plaintext = MIGRATION_MARKER_PAYLOAD,
            hkdfInfo = HKDF_INFO_METADATA
        )
        try {
            tableOfKeys.insert(key = markerKey, data = markerValue)
        } catch (_: KeyExistsStorageException) {
            val winningMarker = tableOfKeys.get(markerKey)
                ?: throw StorageDecryptionException("Migration marker '$markerKey' disappeared")
            val payload = decryptRecord(
                tableName = KEYS_TABLE_NAME,
                partitionId = null,
                key = markerKey,
                encodedRecord = winningMarker,
                hkdfInfo = HKDF_INFO_METADATA
            )
            if (payload != MIGRATION_MARKER_PAYLOAD) {
                throw StorageDecryptionException(
                    "Invalid concurrent migration completion marker payload for '$markerKey'"
                )
            }
        }
    }

    private suspend fun ensureKeysTableAndActiveDek(
        allowInitializeOnExistingTables: Boolean
    ): StorageTable = ensureKeysTableAndActiveDekInternal(allowInitializeOnExistingTables).first

    private suspend fun ensureKeysTableAndActiveDekInternal(
        allowInitializeOnExistingTables: Boolean
    ): Pair<StorageTable, Pair<UInt, SecretKey>> {
        keyStateLock.withLock {
            check(!closed) { "EncryptedStorage has been closed" }
            val cachedTable = keysTable
            val cachedVersion = activeKeyVersion
            if (cachedTable != null && cachedVersion != null) {
                val cachedDek = dekCache[cachedVersion]
                if (cachedDek != null) {
                    return Pair(cachedTable, Pair(cachedVersion, SecretKey(cachedDek)))
                }
            }
        }

        return keyInitMutex.withLock {
            keyStateLock.withLock {
                check(!closed) { "EncryptedStorage has been closed" }
                val cachedTable = keysTable
                val cachedVersion = activeKeyVersion
                if (cachedTable != null && cachedVersion != null) {
                    val cachedDek = dekCache[cachedVersion]
                    if (cachedDek != null) {
                        return@withLock Pair(cachedTable, Pair(cachedVersion, SecretKey(cachedDek)))
                    }
                }
            }

            val table = keyStateLock.withLock {
                check(!closed) { "EncryptedStorage has been closed" }
                keysTable
            } ?: delegate.getTable(KEYS_TABLE_SPEC).also { loadedTable ->
                keyStateLock.withLock {
                    check(!closed) { "EncryptedStorage has been closed" }
                    keysTable = loadedTable
                }
            }

            val existingKeyIds = table.enumerate()
            var maxPresentVersion: UInt? = null
            var hasMigrationMarkers = false
            for (id in existingKeyIds) {
                if (id.startsWith(MIGRATION_MARKER_PREFIX)) {
                    hasMigrationMarkers = true
                    continue
                }
                if (id.startsWith(KEY_RECORD_PREFIX)) {
                    val parsedVersion = id.removePrefix(KEY_RECORD_PREFIX).toUIntOrNull()
                        ?: throw StorageDecryptionException("Malformed DEK record key '$id'")
                    if (parsedVersion == 0u) {
                        throw StorageDecryptionException("Invalid DEK version 0 in '$id'")
                    }
                    if (maxPresentVersion == null || parsedVersion > maxPresentVersion) {
                        maxPresentVersion = parsedVersion
                    }
                }
            }

            val activeRecord = table.get(ACTIVE_KEY_VERSION_RECORD_KEY)
            val resolvedVersion: UInt
            val borrowedPair: Pair<UInt, SecretKey>
            if (activeRecord != null) {
                val activeBytes = activeRecord.toByteArray()
                resolvedVersion = parseHeaderKeyVersion(
                    KEYS_TABLE_NAME,
                    ACTIVE_KEY_VERSION_RECORD_KEY,
                    activeBytes
                )
                if (maxPresentVersion != null && resolvedVersion < maxPresentVersion) {
                    throw StorageDecryptionException(
                        "Active key version $resolvedVersion is older than highest present key version $maxPresentVersion"
                    )
                }
                val candidateDek = loadAndUnwrapDek(table, resolvedVersion)
                var storedInCache = false
                borrowedPair = try {
                    val payload = decryptWithDek(
                        keyVersion = resolvedVersion,
                        dek = candidateDek,
                        tableName = KEYS_TABLE_NAME,
                        partitionId = null,
                        key = ACTIVE_KEY_VERSION_RECORD_KEY,
                        bytes = activeBytes,
                        hkdfInfo = HKDF_INFO_METADATA
                    )
                    val payloadBytes = payload.toByteArray()
                    if (payloadBytes.size != 4 || decodeUIntBigEndian(payloadBytes, 0) != resolvedVersion) {
                        throw StorageDecryptionException(
                            "Authenticated active key version payload mismatch"
                        )
                    }
                    cacheActiveDekAndBorrow(resolvedVersion, candidateDek).also {
                        storedInCache = true
                    }
                } finally {
                    if (!storedInCache) {
                        candidateDek.close()
                    }
                }
            } else {
                if (maxPresentVersion != null && maxPresentVersion > INITIAL_KEY_VERSION) {
                    throw StorageDecryptionException(
                        "Missing '$ACTIVE_KEY_VERSION_RECORD_KEY' while rotated key version $maxPresentVersion exists"
                    )
                }
                resolvedVersion = INITIAL_KEY_VERSION
                val initialKeyId = keyRecordId(INITIAL_KEY_VERSION)
                val existingInitialKey = table.get(initialKeyId)
                val resolvedDek: SecretKey = if (existingInitialKey != null) {
                    unwrapChecked(initialKeyId, existingInitialKey)
                } else {
                    if (hasMigrationMarkers) {
                        throw StorageDecryptionException(
                            "Missing wrapped DEK '$initialKeyId' while migration markers exist"
                        )
                    }
                    if (!allowInitializeOnExistingTables && delegate is BaseStorage) {
                        val existingUserTables = delegate.userTableNames()
                            .filter { !it.equals(KEYS_TABLE_NAME, ignoreCase = true) }
                        if (existingUserTables.isNotEmpty()) {
                            throw StorageDecryptionException(
                                "Missing key metadata for non-empty database; call migratePlaintextTables() " +
                                    "to migrate existing plaintext tables"
                            )
                        }
                    }
                    val rawDek = random.nextBytes(DEK_SIZE_BYTES)
                    val candidateDek = try {
                        SecretKey(rawDek)
                    } finally {
                        rawDek.secureZero()
                    }
                    val wrapped = try {
                        keyWrapper.wrapKey(initialKeyId, candidateDek)
                    } catch (e: Exception) {
                        candidateDek.close()
                        throw e
                    }
                    var keepCandidate = false
                    try {
                        try {
                            table.insert(key = initialKeyId, data = wrapped)
                            keepCandidate = true
                            candidateDek
                        } catch (e: KeyExistsStorageException) {
                            withContext(NonCancellable) {
                                deleteWrappedKeySafely(initialKeyId, wrapped)
                            }
                            val winningWrapped = table.get(initialKeyId)
                                ?: throw StorageDecryptionException(
                                    "Missing wrapped DEK for '$initialKeyId' after concurrent insert",
                                    e
                                )
                            unwrapChecked(initialKeyId, winningWrapped)
                        } catch (e: Exception) {
                            withContext(NonCancellable) {
                                deleteWrappedKeySafely(initialKeyId, wrapped)
                            }
                            throw e
                        }
                    } finally {
                        if (!keepCandidate) {
                            candidateDek.close()
                        }
                    }
                }
                borrowedPair = persistInitialActiveVersionAndCache(table, resolvedVersion, resolvedDek)
            }
            Pair(table, borrowedPair)
        }
    }

    private suspend fun persistInitialActiveVersionAndCache(
        table: StorageTable,
        version: UInt,
        dek: SecretKey
    ): Pair<UInt, SecretKey> {
        var storedInCache = false
        return try {
            val encodedActiveVersion = encryptWithDek(
                keyVersion = version,
                dek = dek,
                tableName = KEYS_TABLE_NAME,
                partitionId = null,
                key = ACTIVE_KEY_VERSION_RECORD_KEY,
                plaintext = ByteString(encodeUIntBigEndian(version)),
                hkdfInfo = HKDF_INFO_METADATA
            )
            try {
                table.insert(key = ACTIVE_KEY_VERSION_RECORD_KEY, data = encodedActiveVersion)
            } catch (e: KeyExistsStorageException) {
                val winningActiveRecord = table.get(ACTIVE_KEY_VERSION_RECORD_KEY)
                    ?: throw StorageDecryptionException(
                        "Missing '$ACTIVE_KEY_VERSION_RECORD_KEY' after concurrent insert",
                        e
                    )
                val winningBytes = winningActiveRecord.toByteArray()
                val winningHeaderVersion = parseHeaderKeyVersion(
                    KEYS_TABLE_NAME,
                    ACTIVE_KEY_VERSION_RECORD_KEY,
                    winningBytes
                )
                if (winningHeaderVersion != version) {
                    throw StorageDecryptionException(
                        "Concurrent active key version mismatch: expected $version, got $winningHeaderVersion"
                    )
                }
                val payload = decryptWithDek(
                    keyVersion = version,
                    dek = dek,
                    tableName = KEYS_TABLE_NAME,
                    partitionId = null,
                    key = ACTIVE_KEY_VERSION_RECORD_KEY,
                    bytes = winningBytes,
                    hkdfInfo = HKDF_INFO_METADATA
                )
                val payloadBytes = payload.toByteArray()
                if (payloadBytes.size != 4 || decodeUIntBigEndian(payloadBytes, 0) != version) {
                    throw StorageDecryptionException(
                        "Authenticated concurrent active key version payload mismatch"
                    )
                }
            }
            cacheActiveDekAndBorrow(version, dek).also {
                storedInCache = true
            }
        } finally {
            if (!storedInCache) {
                dek.close()
            }
        }
    }

    private fun cacheActiveDekAndBorrow(version: UInt, dek: SecretKey): Pair<UInt, SecretKey> {
        keyStateLock.withLock {
            if (closed) {
                throw IllegalStateException("EncryptedStorage has been closed")
            }
            val previous = dekCache.put(version, dek)
            if (previous != null && previous !== dek) {
                previous.close()
            }
            activeKeyVersion = version
            return Pair(version, SecretKey(dek))
        }
    }

    private suspend fun borrowActiveDek(): Pair<UInt, SecretKey> {
        keyStateLock.withLock {
            check(!closed) { "EncryptedStorage has been closed" }
            val version = activeKeyVersion
            if (version != null) {
                val cached = dekCache[version]
                if (cached != null) {
                    return Pair(version, SecretKey(cached))
                }
            }
        }
        return ensureKeysTableAndActiveDekInternal(allowInitializeOnExistingTables = false).second
    }

    private suspend fun borrowDek(version: UInt): SecretKey {
        keyStateLock.withLock {
            check(!closed) { "EncryptedStorage has been closed" }
            dekCache[version]?.let { return SecretKey(it) }
        }
        val (table, activePair) = ensureKeysTableAndActiveDekInternal(allowInitializeOnExistingTables = false)
        if (activePair.first == version) {
            return activePair.second
        }
        activePair.second.close()

        return keyInitMutex.withLock {
            keyStateLock.withLock {
                check(!closed) { "EncryptedStorage has been closed" }
                dekCache[version]?.let { return@withLock SecretKey(it) }
            }
            val dek = loadAndUnwrapDek(table, version)
            var storedInCache = false
            try {
                keyStateLock.withLock {
                    if (closed) {
                        throw IllegalStateException("EncryptedStorage has been closed")
                    }
                    val previous = dekCache.put(version, dek)
                    if (previous != null && previous !== dek) {
                        previous.close()
                    }
                    storedInCache = true
                    SecretKey(dek)
                }
            } finally {
                if (!storedInCache) {
                    dek.close()
                }
            }
        }
    }

    private suspend fun loadAndUnwrapDek(table: StorageTable, version: UInt): SecretKey {
        val keyId = keyRecordId(version)
        val wrapped = table.get(keyId)
            ?: throw StorageDecryptionException("Missing wrapped DEK for '$keyId'")
        return unwrapChecked(keyId, wrapped)
    }

    private suspend fun unwrapChecked(keyId: String, wrapped: ByteString): SecretKey {
        val unwrapped = try {
            keyWrapper.unwrapKey(keyId, wrapped)
        } catch (e: CancellationException) {
            throw e
        } catch (e: StorageDecryptionException) {
            throw e
        } catch (e: StorageKeyLockedException) {
            throw e
        } catch (e: Exception) {
            throw StorageDecryptionException("Failed to unwrap DEK '$keyId'", e)
        }
        if (unwrapped.size != DEK_SIZE_BYTES) {
            val actualSize = unwrapped.size
            unwrapped.close()
            throw StorageDecryptionException(
                "Unwrapped DEK '$keyId' has invalid size $actualSize (expected $DEK_SIZE_BYTES)"
            )
        }
        return unwrapped
    }

    private suspend fun deleteWrappedKeySafely(keyId: String, wrappedKey: ByteString) {
        try {
            keyWrapper.deleteWrappedKey(keyId, wrappedKey)
        } catch (e: Exception) {
            if (e is CancellationException) {
                throw e
            }
        }
    }

    private fun validateUserTableSpec(spec: StorageTableSpec) {
        if (spec.name.equals(KEYS_TABLE_NAME, ignoreCase = true)) {
            throw IllegalArgumentException("Table name '${spec.name}' is reserved")
        }
    }

    private class ProxyStorageTableSpec(
        private val encryptedStorage: EncryptedStorage,
        private val targetSpec: StorageTableSpec
    ) : StorageTableSpec(
        name = targetSpec.name,
        supportPartitions = targetSpec.supportPartitions,
        supportExpiration = targetSpec.supportExpiration,
        schemaVersion = targetSpec.schemaVersion
    ) {
        override suspend fun schemaUpgrade(oldTable: BaseStorageTable) {
            targetSpec.schemaUpgrade(
                EncryptedStorageTable(encryptedStorage, oldTable.spec, oldTable)
            )
        }
    }

    private class MigrationProxyStorageTableSpec(
        private val encryptedStorage: EncryptedStorage,
        private val targetSpec: StorageTableSpec,
        private val existingMigrationMarkers: Set<String>
    ) : StorageTableSpec(
        name = targetSpec.name,
        supportPartitions = targetSpec.supportPartitions,
        supportExpiration = targetSpec.supportExpiration,
        schemaVersion = targetSpec.schemaVersion
    ) {
        override suspend fun schemaUpgrade(oldTable: BaseStorageTable) {
            targetSpec.schemaUpgrade(
                MigrationUpgradeStorageTable(
                    encryptedStorage = encryptedStorage,
                    spec = oldTable.spec,
                    delegateTable = oldTable,
                    existingMigrationMarkers = existingMigrationMarkers
                )
            )
        }
    }

    private class MigrationUpgradeStorageTable(
        private val encryptedStorage: EncryptedStorage,
        spec: StorageTableSpec,
        private val delegateTable: StorageTable,
        private val existingMigrationMarkers: Set<String>
    ) : BaseStorageTable(spec) {

        private val encryptedTable = EncryptedStorageTable(encryptedStorage, spec, delegateTable)

        override val storage: EncryptedStorage
            get() = encryptedStorage

        override suspend fun get(key: String, partitionId: String?): ByteString? {
            encryptedStorage.checkNotClosed()
            checkPartition(partitionId)
            val rawValue = delegateTable.get(key = key, partitionId = partitionId) ?: return null
            return decryptOrAllowPendingPlaintext(key, partitionId, rawValue)
        }

        override suspend fun insert(
            key: String?,
            data: ByteString,
            partitionId: String?,
            expiration: Instant
        ): String = encryptedTable.insert(
            key = key,
            data = data,
            partitionId = partitionId,
            expiration = expiration
        )

        override suspend fun update(
            key: String,
            data: ByteString,
            partitionId: String?,
            expiration: Instant?
        ) = encryptedTable.update(
            key = key,
            data = data,
            partitionId = partitionId,
            expiration = expiration
        )

        override suspend fun delete(key: String, partitionId: String?): Boolean =
            encryptedTable.delete(key = key, partitionId = partitionId)

        override suspend fun deleteAll() = encryptedTable.deleteAll()

        override suspend fun deletePartition(partitionId: String) =
            encryptedTable.deletePartition(partitionId = partitionId)

        override suspend fun enumerate(
            partitionId: String?,
            afterKey: String?,
            limit: Int
        ): List<String> = encryptedTable.enumerate(
            partitionId = partitionId,
            afterKey = afterKey,
            limit = limit
        )

        override suspend fun enumerateWithData(
            partitionId: String?,
            afterKey: String?,
            limit: Int
        ): List<Pair<String, ByteString>> {
            encryptedStorage.checkNotClosed()
            checkPartition(partitionId)
            checkLimit(limit)
            if (limit == 0) {
                return emptyList()
            }
            val rawEntries = delegateTable.enumerateWithData(
                partitionId = partitionId,
                afterKey = afterKey,
                limit = limit
            )
            return rawEntries.map { (entryKey, rawValue) ->
                entryKey to decryptOrAllowPendingPlaintext(entryKey, partitionId, rawValue)
            }
        }

        override suspend fun purgeExpired() = encryptedTable.purgeExpired()

        private suspend fun decryptOrAllowPendingPlaintext(
            key: String,
            partitionId: String?,
            rawValue: ByteString
        ): ByteString {
            val rawBytes = rawValue.toByteArray()
            if (looksLikeEncryptedEnvelope(rawBytes)) {
                return encryptedStorage.decryptRecord(
                    tableName = spec.name,
                    partitionId = partitionId,
                    key = key,
                    encodedRecord = rawValue
                )
            }
            val markerKey = buildMigrationMarkerKey(spec.name, partitionId)
            if (markerKey in existingMigrationMarkers) {
                throw StorageDecryptionException(
                    "Found unencrypted record for key='$key' in already-migrated table '${spec.name}'"
                )
            }
            return rawValue
        }
    }

    companion object {
        /** Reserved name of the metadata table inside `delegate` holding wrapped DEKs. */
        const val KEYS_TABLE_NAME: String = "MultipazEncryptedStorageKeys"

        private const val DEFAULT_KEY_SIZE = 9
        private const val FORMAT_VERSION: Byte = 0x01
        private const val INITIAL_KEY_VERSION: UInt = 1u
        private const val DEK_SIZE_BYTES = 32
        private const val SALT_SIZE_BYTES = 32
        private const val NONCE_SIZE_BYTES = 12
        private const val GCM_TAG_SIZE_BYTES = 16
        private const val HEADER_SIZE_BYTES = 4 + 1 + 4 + SALT_SIZE_BYTES
        private const val MIN_RECORD_SIZE_BYTES = HEADER_SIZE_BYTES + GCM_TAG_SIZE_BYTES
        private const val ACTIVE_KEY_VERSION_RECORD_KEY = "active_key_version"
        private const val KEY_RECORD_PREFIX = "key_"
        private const val MIGRATION_MARKER_PREFIX = "migrated_"
        private const val MIGRATION_PAGE_SIZE = 100

        private val RECORD_MAGIC = byteArrayOf(0x4D, 0x50, 0x5A, 0x45) // "MPZE"
        private val HKDF_INFO_RECORD = "MultipazEncryptedStorageV1".encodeToByteArray()
        private val HKDF_INFO_METADATA = "MultipazEncryptedStorageMetadataV1".encodeToByteArray()
        private val ZERO_NONCE = ByteArray(NONCE_SIZE_BYTES)
        private val MIGRATION_MARKER_PAYLOAD = ByteString(byteArrayOf(1))

        internal val KEYS_TABLE_SPEC = StorageTableSpec(
            name = KEYS_TABLE_NAME,
            supportPartitions = false,
            supportExpiration = false
        )

        private fun keyRecordId(version: UInt): String = "$KEY_RECORD_PREFIX$version"

        private fun hasMagicPrefix(bytes: ByteArray): Boolean =
            bytes.size >= RECORD_MAGIC.size &&
                bytes[0] == RECORD_MAGIC[0] &&
                bytes[1] == RECORD_MAGIC[1] &&
                bytes[2] == RECORD_MAGIC[2] &&
                bytes[3] == RECORD_MAGIC[3]

        private fun looksLikeEncryptedEnvelope(bytes: ByteArray): Boolean =
            bytes.size >= MIN_RECORD_SIZE_BYTES &&
                hasMagicPrefix(bytes) &&
                bytes[4] == FORMAT_VERSION &&
                decodeUIntBigEndian(bytes, offset = 5) >= 1u

        private fun buildRecordHeader(
            formatVersion: Byte,
            keyVersion: UInt,
            salt: ByteArray
        ): ByteArray {
            val header = ByteArray(HEADER_SIZE_BYTES)
            RECORD_MAGIC.copyInto(header, destinationOffset = 0)
            header[4] = formatVersion
            encodeUIntBigEndian(keyVersion).copyInto(header, destinationOffset = 5)
            salt.copyInto(header, destinationOffset = 9)
            return header
        }

        private fun buildRecordAad(
            header: ByteArray,
            tableName: String,
            partitionId: String?,
            key: String
        ): ByteArray = Cbor.encode(
            buildCborArray {
                add(header.wrapAsByteStringUnsafe())
                add(tableName)
                if (partitionId != null) {
                    add(partitionId)
                } else {
                    add(Simple.NULL)
                }
                add(key)
            }
        ).toByteArray()

        private suspend fun buildMigrationMarkerKey(
            tableName: String,
            partitionId: String?
        ): String {
            val encodedTarget = Cbor.encode(
                buildCborArray {
                    add(tableName)
                    if (partitionId != null) {
                        add(partitionId)
                    } else {
                        add(Simple.NULL)
                    }
                }
            )
            val digest = Crypto.digest(Algorithm.SHA256, encodedTarget)
            return "$MIGRATION_MARKER_PREFIX${digest.toBase64Url()}"
        }

        private fun encodeUIntBigEndian(value: UInt): ByteArray {
            val raw = value.toInt()
            return byteArrayOf(
                ((raw ushr 24) and 0xFF).toByte(),
                ((raw ushr 16) and 0xFF).toByte(),
                ((raw ushr 8) and 0xFF).toByte(),
                (raw and 0xFF).toByte()
            )
        }

        private fun decodeUIntBigEndian(bytes: ByteArray, offset: Int): UInt {
            val b0 = (bytes[offset].toInt() and 0xFF) shl 24
            val b1 = (bytes[offset + 1].toInt() and 0xFF) shl 16
            val b2 = (bytes[offset + 2].toInt() and 0xFF) shl 8
            val b3 = bytes[offset + 3].toInt() and 0xFF
            return (b0 or b1 or b2 or b3).toUInt()
        }
    }
}
