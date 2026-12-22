package org.multipaz.issuer.identifierlist

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.multipaz.crypto.Crypto
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.util.concurrent.ConcurrentHashMap
import kotlin.random.Random
import kotlin.time.Clock

/**
 * Allocated ISO/IEC 18013-5 identifier-list entry bound to a single issued mdoc credential.
 *
 * @property listId Identifier of the identifier list chunk holding the credential.
 * @property identifier Unique random byte identifier embedded in `status.identifier_list.id`.
 */
data class IdentifierListEntry(
    val listId: String,
    val identifier: ByteString,
)

/**
 * Allocation request for one ISO/IEC 18013-5 identifier-list entry.
 *
 * @property groupKey Signing group / trust-root identifier (for example `"p384"` or `"default"`).
 * @property listKeySuffix Safe URL segment distinguishing list series within [groupKey].
 */
data class IdentifierAllocationRequest(
    val groupKey: String,
    val listKeySuffix: String = StorageIdentifierListStore.DEFAULT_LIST_KEY_SUFFIX,
)

/**
 * Immutable snapshot of one identifier list passed to [IdentifierListService] for signing.
 *
 * @property id Unique identifier list ID.
 * @property groupKey Signing group / trust-root identifier.
 * @property chunkIndex Zero-based chunk index within `(groupKey, listKeySuffix)`.
 * @property capacity Maximum number of allocations routed to this chunk before rollover.
 * @property revision Monotonic revision incremented whenever a new identifier is revoked.
 * @property updatedAtEpochSeconds Epoch second of the most recent allocation or revocation.
 * @property revokedIdentifiers Sorted unique list of permanently revoked credential identifiers.
 */
data class IdentifierListSnapshot(
    val id: String,
    val groupKey: String,
    val chunkIndex: Int,
    val capacity: Int,
    val revision: Long,
    val updatedAtEpochSeconds: Long,
    val revokedIdentifiers: List<ByteString>,
)

/**
 * Persistence abstraction backing [IdentifierListService] independently of OpenID4VCI.
 */
interface IdentifierListStore {
    /**
     * Allocates unique random identifiers for each entry in [requests].
     *
     * @param requests Desired group/suffix identifier allocations.
     * @return Allocated [IdentifierListEntry] values matching [requests] order.
     */
    suspend fun allocateIdentifiers(requests: List<IdentifierAllocationRequest>): List<IdentifierListEntry>

    /**
     * Permanently adds all [entries] to their identifier lists (idempotent one-way transition).
     *
     * @param entries Identifier-list entries to revoke.
     * @return Count of entries that transitioned from valid to revoked.
     * @throws IllegalStateException if any entry references an unknown identifier list ID.
     */
    suspend fun revokeIdentifiers(entries: List<IdentifierListEntry>): Int

    /**
     * Returns an immutable snapshot of [listId], or `null` if unknown.
     *
     * @param listId Identifier list ID.
     * @return [IdentifierListSnapshot], or `null`.
     */
    suspend fun getIdentifierListSnapshot(listId: String): IdentifierListSnapshot?

    /**
     * Returns all identifier list IDs belonging to [groupKey] in deterministic order.
     *
     * @param groupKey Signing group / trust-root identifier.
     * @return Ordered list of identifier list IDs.
     */
    suspend fun listIdentifierListIdsForGroup(groupKey: String): List<String>
}

@Serializable
private data class StoredIdentifierListRecord(
    val id: String,
    @SerialName("group_key") val groupKey: String,
    @SerialName("list_key_suffix") val listKeySuffix: String,
    @SerialName("chunk_index") val chunkIndex: Int,
    val capacity: Int = StorageIdentifierListStore.DEFAULT_LIST_CAPACITY,
    @SerialName("allocated_count") val allocatedCount: Int = 0,
    val revision: Long = 1L,
    @SerialName("created_at_epoch_seconds") val createdAtEpochSeconds: Long,
    @SerialName("updated_at_epoch_seconds") val updatedAtEpochSeconds: Long,
    @SerialName("revoked_identifiers") val revokedIdentifiers: List<String> = emptyList(),
)

/**
 * Multipaz [Storage]-backed [IdentifierListStore] providing random credential identifier
 * allocation, automatic chunk rollover when `allocatedCount >= capacity`, and permanent one-way
 * idempotent revocation.
 */
class StorageIdentifierListStore private constructor(
    private val table: StorageTable,
    private val clock: Clock,
    private val random: Random,
    private val listCapacity: Int,
    private val identifierBytes: Int,
    private val identifierLists: MutableMap<String, MutableListState>,
) : IdentifierListStore {
    private val mutex = Mutex()

    private class MutableListState(
        val id: String,
        val groupKey: String,
        val listKeySuffix: String,
        val chunkIndex: Int,
        val capacity: Int,
        var allocatedCount: Int,
        var revision: Long,
        val createdAtEpochSeconds: Long,
        var updatedAtEpochSeconds: Long,
        val revokedIdentifiers: MutableSet<ByteString>,
    ) {
        fun toRecord(): StoredIdentifierListRecord = StoredIdentifierListRecord(
            id = id,
            groupKey = groupKey,
            listKeySuffix = listKeySuffix,
            chunkIndex = chunkIndex,
            capacity = capacity,
            allocatedCount = allocatedCount,
            revision = revision,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            revokedIdentifiers = revokedIdentifiers.map { it.toBase64Url() }.sorted(),
        )

        fun toSnapshot(): IdentifierListSnapshot = IdentifierListSnapshot(
            id = id,
            groupKey = groupKey,
            chunkIndex = chunkIndex,
            capacity = capacity,
            revision = revision,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            revokedIdentifiers = revokedIdentifiers.sortedBy { it.toBase64Url() },
        )
    }

    override suspend fun allocateIdentifiers(
        requests: List<IdentifierAllocationRequest>,
    ): List<IdentifierListEntry> = mutex.withLock {
        if (requests.isEmpty()) return@withLock emptyList()
        // Validate every request upfront before mutating any in-memory or persisted state.
        for (req in requests) {
            require(SAFE_SEGMENT_REGEX.matches(req.groupKey)) {
                "Invalid identifier list groupKey '${req.groupKey}'"
            }
            require(SAFE_SEGMENT_REGEX.matches(req.listKeySuffix)) {
                "Invalid identifier list listKeySuffix '${req.listKeySuffix}'"
            }
        }
        val nowEpoch = clock.now().epochSeconds
        val dirtyListIds = linkedSetOf<String>()
        val createdListIds = mutableSetOf<String>()
        val issuedInBatch = mutableSetOf<Pair<String, ByteString>>()
        val allocated = ArrayList<IdentifierListEntry>(requests.size)

        for (req in requests) {
            val state = getOrCreateActiveListLocked(req, nowEpoch, createdListIds)
            val identifier = generateUniqueIdentifier(state, issuedInBatch)
            state.allocatedCount += 1
            state.updatedAtEpochSeconds = maxOf(state.updatedAtEpochSeconds, nowEpoch)
            dirtyListIds.add(state.id)
            issuedInBatch.add(state.id to identifier)
            allocated.add(IdentifierListEntry(listId = state.id, identifier = identifier))
        }
        for (listId in dirtyListIds) {
            persistLocked(identifierLists.getValue(listId), isNew = listId in createdListIds)
        }
        allocated
    }

    override suspend fun revokeIdentifiers(entries: List<IdentifierListEntry>): Int = mutex.withLock {
        if (entries.isEmpty()) return@withLock 0
        val nowEpoch = clock.now().epochSeconds
        // Validate every entry before mutating any chunk.
        for (entry in entries) {
            if (entry.listId !in identifierLists) {
                throw IllegalStateException("Identifier list '${entry.listId}' not found")
            }
            require(entry.identifier.size > 0) {
                "Identifier bytes must not be empty for '${entry.listId}'"
            }
        }
        val dirtyLists = linkedSetOf<String>()
        var newlyRevoked = 0
        for (entry in entries) {
            val state = identifierLists.getValue(entry.listId)
            if (state.revokedIdentifiers.add(entry.identifier)) {
                newlyRevoked += 1
                dirtyLists.add(state.id)
            }
        }
        for (listId in dirtyLists) {
            val state = identifierLists.getValue(listId)
            state.revision += 1L
            state.updatedAtEpochSeconds = maxOf(state.updatedAtEpochSeconds, nowEpoch)
            persistLocked(state, isNew = false)
        }
        newlyRevoked
    }

    override suspend fun getIdentifierListSnapshot(listId: String): IdentifierListSnapshot? = mutex.withLock {
        identifierLists[listId]?.toSnapshot()
    }

    override suspend fun listIdentifierListIdsForGroup(groupKey: String): List<String> = mutex.withLock {
        identifierLists.values
            .filter { it.groupKey == groupKey }
            .sortedWith(compareBy({ it.listKeySuffix }, { it.chunkIndex }))
            .map { it.id }
    }

    private fun getOrCreateActiveListLocked(
        req: IdentifierAllocationRequest,
        nowEpoch: Long,
        createdListIds: MutableSet<String>,
    ): MutableListState {
        val existing = identifierLists.values
            .filter { it.groupKey == req.groupKey && it.listKeySuffix == req.listKeySuffix }
            .sortedBy { it.chunkIndex }
        val active = existing.firstOrNull { it.allocatedCount < it.capacity }
        if (active != null) {
            return active
        }
        val nextChunk = (existing.maxOfOrNull { it.chunkIndex } ?: -1) + 1
        val listId = "${req.groupKey}-${req.listKeySuffix}-$nextChunk"
        check(listId !in identifierLists) {
            "Generated identifier list id '$listId' collides with an existing list"
        }
        val created = MutableListState(
            id = listId,
            groupKey = req.groupKey,
            listKeySuffix = req.listKeySuffix,
            chunkIndex = nextChunk,
            capacity = listCapacity,
            allocatedCount = 0,
            revision = 1L,
            createdAtEpochSeconds = nowEpoch,
            updatedAtEpochSeconds = nowEpoch,
            revokedIdentifiers = mutableSetOf(),
        )
        identifierLists[listId] = created
        createdListIds.add(listId)
        return created
    }

    private fun generateUniqueIdentifier(
        state: MutableListState,
        issuedInBatch: Set<Pair<String, ByteString>>,
    ): ByteString {
        repeat(UNIQUE_GENERATION_ATTEMPTS) {
            val candidate = ByteString(random.nextBytes(identifierBytes))
            if (candidate !in state.revokedIdentifiers && (state.id to candidate) !in issuedInBatch) {
                return candidate
            }
        }
        error("Failed to generate a unique identifier for '${state.id}'")
    }

    private suspend fun persistLocked(state: MutableListState, isNew: Boolean) {
        val bytes = ByteString(
            json.encodeToString(StoredIdentifierListRecord.serializer(), state.toRecord()).encodeToByteArray()
        )
        if (isNew) {
            table.insert(key = state.id, data = bytes)
        } else {
            table.update(key = state.id, data = bytes)
        }
    }

    companion object {
        /** Default [Storage] table name for identifier lists. */
        const val DEFAULT_TABLE_NAME = "identifier_lists"

        /** Default maximum number of credentials allocated to one identifier list chunk. */
        const val DEFAULT_LIST_CAPACITY = 65_536

        /** Default byte length of randomly generated credential identifiers (128 bits). */
        const val DEFAULT_IDENTIFIER_BYTES = 16

        /** Default list key suffix used within a signing group. */
        const val DEFAULT_LIST_KEY_SUFFIX = "mdoc"

        private const val UNIQUE_GENERATION_ATTEMPTS = 64
        private const val MIN_IDENTIFIER_BYTES = 8
        // Exclude '-' so "${groupKey}-${listKeySuffix}-${chunkIndex}" is unambiguously delimited.
        private val SAFE_SEGMENT_REGEX = Regex("^[a-zA-Z0-9_]{1,32}$")
        private val json = Json { ignoreUnknownKeys = true }
        private val tableSpecs = ConcurrentHashMap<String, StorageTableSpec>()

        private fun tableSpecFor(tableName: String): StorageTableSpec =
            tableSpecs.computeIfAbsent(tableName) {
                StorageTableSpec(
                    name = it,
                    supportPartitions = false,
                    supportExpiration = false,
                )
            }

        /**
         * Opens or initializes a [StorageIdentifierListStore] backed by [storage].
         *
         * @param storage Multipaz [Storage] instance.
         * @param tableName Table name within [storage] (defaults to `"identifier_lists"`).
         * @param listCapacity Maximum allocations per list chunk before rollover (must be at least `1`).
         * @param identifierBytes Byte length for generated random identifiers (must be at least `8`).
         * @param clock Clock source used for timestamps.
         * @param random Cryptographically secure random source for identifier generation.
         * @return Initialized [StorageIdentifierListStore].
         * @throws IllegalArgumentException if [listCapacity] is less than `1` or [identifierBytes] is less than `8`.
         * @throws IllegalStateException if a persisted identifier list record is corrupt.
         */
        suspend fun create(
            storage: Storage,
            tableName: String = DEFAULT_TABLE_NAME,
            listCapacity: Int = DEFAULT_LIST_CAPACITY,
            identifierBytes: Int = DEFAULT_IDENTIFIER_BYTES,
            clock: Clock = Clock.System,
            random: Random = Crypto.secureRandom,
        ): StorageIdentifierListStore {
            require(listCapacity >= 1) { "listCapacity must be at least 1" }
            require(identifierBytes >= MIN_IDENTIFIER_BYTES) {
                "identifierBytes must be at least $MIN_IDENTIFIER_BYTES"
            }
            val table = storage.getTable(tableSpecFor(tableName))
            val loaded = mutableMapOf<String, MutableListState>()
            for ((id, raw) in table.enumerateWithData()) {
                val rec = try {
                    json.decodeFromString(
                        StoredIdentifierListRecord.serializer(),
                        raw.toByteArray().decodeToString(),
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    throw IllegalStateException("Corrupt identifier list record '$id' in table '$tableName'", e)
                }
                val revoked = try {
                    rec.revokedIdentifiers.map { it.fromBase64Url() }.toMutableSet()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    throw IllegalStateException(
                        "Corrupt revoked identifier encoding in record '$id' of table '$tableName'",
                        e,
                    )
                }
                loaded[id] = MutableListState(
                    id = rec.id,
                    groupKey = rec.groupKey,
                    listKeySuffix = rec.listKeySuffix,
                    chunkIndex = rec.chunkIndex,
                    capacity = rec.capacity,
                    allocatedCount = rec.allocatedCount,
                    revision = rec.revision,
                    createdAtEpochSeconds = rec.createdAtEpochSeconds,
                    updatedAtEpochSeconds = rec.updatedAtEpochSeconds,
                    revokedIdentifiers = revoked,
                )
            }
            return StorageIdentifierListStore(
                table = table,
                clock = clock,
                random = random,
                listCapacity = listCapacity,
                identifierBytes = identifierBytes,
                identifierLists = loaded,
            )
        }
    }
}
