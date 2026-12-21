package org.multipaz.issuer.statuslist

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNames
import org.multipaz.crypto.Crypto
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import java.util.concurrent.ConcurrentHashMap
import kotlin.random.Random
import kotlin.time.Clock

/**
 * Wire formats supported by IETF Token Status List endpoints.
 *
 * @property mediaType HTTP `Content-Type` / `Accept` media type string.
 * @property tag Short lowercase tag used in default list identifiers and ETags.
 */
enum class StatusListTokenFormat(
    val mediaType: String,
    val tag: String,
) {
    /** CBOR Web Token encoding (`application/statuslist+cwt`). */
    CWT(mediaType = "application/statuslist+cwt", tag = "cwt"),

    /** JSON Web Token encoding (`application/statuslist+jwt`). */
    JWT(mediaType = "application/statuslist+jwt", tag = "jwt"),
}

/**
 * Allocated status-list index bound to a single issued credential.
 *
 * @property listId Identifier of the status list chunk holding the bit.
 * @property index Zero-based bit index within the status list.
 */
data class StatusListSlot(
    val listId: String,
    val index: Int,
)

/**
 * Allocation request for one status-list slot.
 *
 * @property groupKey Signing group / trust-root identifier (for example `"p384"` or `"default"`).
 * @property defaultFormat Default Token Status List wire format when the client omits `Accept`.
 * @property listKeySuffix Safe URL segment distinguishing list series within [groupKey] (for example `"mdoc"` or `"sdjwt"`).
 */
data class StatusSlotAllocationRequest(
    val groupKey: String,
    val defaultFormat: StatusListTokenFormat,
    val listKeySuffix: String = defaultFormat.tag,
)

/**
 * Immutable snapshot of one status list passed to [StatusListService] for signing.
 *
 * @property id Unique status list identifier.
 * @property groupKey Signing group / trust-root identifier.
 * @property defaultFormat Default response format when the client omits `Accept`.
 * @property chunkIndex Zero-based chunk index within `(groupKey, listKeySuffix)`.
 * @property bitsPerItem Number of bits per status entry (currently `1`).
 * @property capacity Total number of addressable status slots in this list.
 * @property revision Monotonic revision incremented whenever a new index is revoked.
 * @property updatedAtEpochSeconds Epoch second of the most recent allocation or revocation.
 * @property revokedIndices Sorted list of permanently revoked slot indices.
 */
data class StatusListSnapshot(
    val id: String,
    val groupKey: String,
    val defaultFormat: StatusListTokenFormat,
    val chunkIndex: Int,
    val bitsPerItem: Int,
    val capacity: Int,
    val revision: Long,
    val updatedAtEpochSeconds: Long,
    val revokedIndices: List<Int>,
)

/**
 * Persistence abstraction backing [StatusListService] completely independently of OpenID4VCI.
 */
interface StatusListStore {
    /**
     * Allocates unique, non-reused random slots for each entry in [requests].
     *
     * @param requests Desired group/format slot allocations.
     * @return Allocated [StatusListSlot] values matching [requests] order.
     */
    suspend fun allocateSlots(requests: List<StatusSlotAllocationRequest>): List<StatusListSlot>

    /**
     * Permanently marks all [slots] as revoked (idempotent one-way transition).
     *
     * @param slots Status-list slots to revoke.
     * @return Count of slots that transitioned from valid to revoked.
     * @throws IllegalStateException if any slot references an unknown status list ID.
     */
    suspend fun revokeSlots(slots: List<StatusListSlot>): Int

    /**
     * Returns an immutable snapshot of [listId], or `null` if unknown.
     *
     * @param listId Status list identifier.
     * @return [StatusListSnapshot], or `null`.
     */
    suspend fun getStatusListSnapshot(listId: String): StatusListSnapshot?

    /**
     * Returns all status list identifiers belonging to [groupKey] in deterministic order.
     *
     * @param groupKey Signing group / trust-root identifier.
     * @return Ordered list of status list IDs.
     */
    suspend fun listStatusListIdsForGroup(groupKey: String): List<String>
}

@OptIn(ExperimentalSerializationApi::class)
@Serializable
private data class StoredStatusListRecord(
    val id: String,
    @SerialName("group_key")
    @JsonNames("iaca_root")
    val groupKey: String,
    @SerialName("default_format")
    @JsonNames("credential_format")
    val defaultFormat: String,
    @SerialName("list_key_suffix")
    val listKeySuffix: String? = null,
    @SerialName("chunk_index") val chunkIndex: Int,
    @SerialName("bits_per_item") val bitsPerItem: Int = 1,
    val capacity: Int = StorageStatusListStore.DEFAULT_LIST_CAPACITY,
    val revision: Long = 1L,
    @SerialName("created_at_epoch_seconds") val createdAtEpochSeconds: Long,
    @SerialName("updated_at_epoch_seconds") val updatedAtEpochSeconds: Long,
    @SerialName("allocated_indices") val allocatedIndices: List<Int> = emptyList(),
    @SerialName("revoked_indices") val revokedIndices: List<Int> = emptyList(),
)

/**
 * Multipaz [Storage]-backed [StatusListStore] providing random non-reused index allocation,
 * automatic chunk rollover at 50% fill, and permanent one-way idempotent revocation.
 *
 * Existing `multipaz-tools/server` tables using `iaca_root` and `credential_format` JSON field
 * names (`"mdoc"`/`"sdjwt"`) are loaded seamlessly via `@JsonNames`.
 */
class StorageStatusListStore private constructor(
    private val table: StorageTable,
    private val clock: Clock,
    private val random: Random,
    private val listCapacity: Int,
    private val statusLists: MutableMap<String, MutableListState>,
) : StatusListStore {
    private val mutex = Mutex()

    private class MutableListState(
        val id: String,
        val groupKey: String,
        val listKeySuffix: String,
        val defaultFormat: StatusListTokenFormat,
        val chunkIndex: Int,
        val bitsPerItem: Int,
        val capacity: Int,
        var revision: Long,
        val createdAtEpochSeconds: Long,
        var updatedAtEpochSeconds: Long,
        val allocatedIndices: MutableSet<Int>,
        val revokedIndices: MutableSet<Int>,
    ) {
        fun toRecord(): StoredStatusListRecord = StoredStatusListRecord(
            id = id,
            groupKey = groupKey,
            defaultFormat = defaultFormat.tag,
            listKeySuffix = listKeySuffix,
            chunkIndex = chunkIndex,
            bitsPerItem = bitsPerItem,
            capacity = capacity,
            revision = revision,
            createdAtEpochSeconds = createdAtEpochSeconds,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            allocatedIndices = allocatedIndices.sorted(),
            revokedIndices = revokedIndices.sorted(),
        )

        fun toSnapshot(): StatusListSnapshot = StatusListSnapshot(
            id = id,
            groupKey = groupKey,
            defaultFormat = defaultFormat,
            chunkIndex = chunkIndex,
            bitsPerItem = bitsPerItem,
            capacity = capacity,
            revision = revision,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            revokedIndices = revokedIndices.sorted(),
        )
    }

    override suspend fun allocateSlots(requests: List<StatusSlotAllocationRequest>): List<StatusListSlot> =
        mutex.withLock {
            if (requests.isEmpty()) return@withLock emptyList()
            // Validate every request upfront before mutating any in-memory or persisted state.
            for (req in requests) {
                require(SAFE_SEGMENT_REGEX.matches(req.groupKey)) {
                    "Invalid status list groupKey '${req.groupKey}'"
                }
                require(SAFE_SEGMENT_REGEX.matches(req.listKeySuffix)) {
                    "Invalid status list listKeySuffix '${req.listKeySuffix}'"
                }
            }
            val nowEpoch = clock.now().epochSeconds
            val dirtyListIds = linkedSetOf<String>()
            val createdListIds = mutableSetOf<String>()
            val allocated = ArrayList<StatusListSlot>(requests.size)
            for (req in requests) {
                val state = getOrCreateActiveListLocked(req, nowEpoch, createdListIds)
                val idx = pickRandomUnusedIndex(state)
                state.allocatedIndices.add(idx)
                state.updatedAtEpochSeconds = maxOf(state.updatedAtEpochSeconds, nowEpoch)
                dirtyListIds.add(state.id)
                allocated.add(StatusListSlot(listId = state.id, index = idx))
            }
            for (listId in dirtyListIds) {
                persistLocked(statusLists.getValue(listId), isNew = listId in createdListIds)
            }
            allocated
        }

    override suspend fun revokeSlots(slots: List<StatusListSlot>): Int = mutex.withLock {
        if (slots.isEmpty()) return@withLock 0
        val nowEpoch = clock.now().epochSeconds
        // Validate every list ID exists before mutating any list.
        for (slot in slots) {
            val listState = statusLists[slot.listId]
                ?: throw IllegalStateException("Status list '${slot.listId}' not found")
            require(slot.index in 0 until listState.capacity) {
                "Status list index ${slot.index} out of bounds for '${slot.listId}'"
            }
        }
        val dirtyLists = linkedSetOf<String>()
        var newlyRevoked = 0
        for (slot in slots) {
            val listState = statusLists.getValue(slot.listId)
            val addedBit = listState.revokedIndices.add(slot.index)
            listState.allocatedIndices.add(slot.index)
            if (addedBit) {
                newlyRevoked += 1
                dirtyLists.add(listState.id)
            }
        }
        for (listId in dirtyLists) {
            val listState = statusLists.getValue(listId)
            listState.revision += 1L
            listState.updatedAtEpochSeconds = maxOf(listState.updatedAtEpochSeconds, nowEpoch)
            persistLocked(listState, isNew = false)
        }
        newlyRevoked
    }

    override suspend fun getStatusListSnapshot(listId: String): StatusListSnapshot? = mutex.withLock {
        statusLists[listId]?.toSnapshot()
    }

    override suspend fun listStatusListIdsForGroup(groupKey: String): List<String> = mutex.withLock {
        statusLists.values
            .filter { it.groupKey == groupKey }
            .sortedWith(compareBy({ it.listKeySuffix }, { it.chunkIndex }))
            .map { it.id }
    }

    private fun getOrCreateActiveListLocked(
        req: StatusSlotAllocationRequest,
        nowEpoch: Long,
        createdListIds: MutableSet<String>,
    ): MutableListState {
        val maxAllocated = maxOf(1, listCapacity / 2)
        val existing = statusLists.values
            .filter { it.groupKey == req.groupKey && it.listKeySuffix == req.listKeySuffix }
            .sortedBy { it.chunkIndex }
        val active = existing.firstOrNull {
            it.defaultFormat == req.defaultFormat && it.allocatedIndices.size < maxAllocated
        }
        if (active != null) {
            return active
        }
        val nextChunk = (existing.maxOfOrNull { it.chunkIndex } ?: -1) + 1
        val listId = "${req.groupKey}-${req.listKeySuffix}-$nextChunk"
        check(listId !in statusLists) {
            "Generated status list id '$listId' collides with an existing list"
        }
        val created = MutableListState(
            id = listId,
            groupKey = req.groupKey,
            listKeySuffix = req.listKeySuffix,
            defaultFormat = req.defaultFormat,
            chunkIndex = nextChunk,
            bitsPerItem = 1,
            capacity = listCapacity,
            revision = 1L,
            createdAtEpochSeconds = nowEpoch,
            updatedAtEpochSeconds = nowEpoch,
            allocatedIndices = mutableSetOf(),
            revokedIndices = mutableSetOf(),
        )
        statusLists[listId] = created
        createdListIds.add(listId)
        return created
    }

    private fun pickRandomUnusedIndex(state: MutableListState): Int {
        check(state.allocatedIndices.size < state.capacity) {
            "Status list '${state.id}' is completely full"
        }
        repeat(RANDOM_PICK_ATTEMPTS) {
            val candidate = random.nextInt(state.capacity)
            if (candidate !in state.allocatedIndices) {
                return candidate
            }
        }
        for (i in 0 until state.capacity) {
            if (i !in state.allocatedIndices) {
                return i
            }
        }
        error("Status list '${state.id}' has no free slot")
    }

    private suspend fun persistLocked(state: MutableListState, isNew: Boolean) {
        val bytes = ByteString(
            json.encodeToString(StoredStatusListRecord.serializer(), state.toRecord()).encodeToByteArray()
        )
        if (isNew) {
            table.insert(key = state.id, data = bytes)
        } else {
            table.update(key = state.id, data = bytes)
        }
    }

    companion object {
        /** Default [Storage] table name for status lists. */
        const val DEFAULT_TABLE_NAME = "status_lists"

        /** Default bit capacity per status list chunk (rolls over at 50% fill). */
        const val DEFAULT_LIST_CAPACITY = 65_536

        private const val RANDOM_PICK_ATTEMPTS = 64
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

        private fun parseTokenFormat(raw: String): StatusListTokenFormat = when (raw.lowercase()) {
            "cwt", "mdoc", "mso_mdoc" -> StatusListTokenFormat.CWT
            "jwt", "sdjwt", "dc+sd-jwt" -> StatusListTokenFormat.JWT
            else -> throw IllegalArgumentException("Unsupported status-list format '$raw'")
        }

        /**
         * Opens or initializes a [StorageStatusListStore] backed by [storage].
         *
         * @param storage Multipaz [Storage] instance.
         * @param tableName Table name within [storage] (defaults to `"status_lists"`).
         * @param listCapacity Bit capacity per list chunk (must be at least `2`).
         * @param clock Clock source used for `updatedAtEpochSeconds`.
         * @param random Cryptographically secure random source for index selection.
         * @return Initialized [StorageStatusListStore].
         * @throws IllegalArgumentException if [listCapacity] is less than `2` or a stored record has an unsupported format.
         * @throws IllegalStateException if a persisted status list record is corrupt.
         */
        suspend fun create(
            storage: Storage,
            tableName: String = DEFAULT_TABLE_NAME,
            listCapacity: Int = DEFAULT_LIST_CAPACITY,
            clock: Clock = Clock.System,
            random: Random = Crypto.secureRandom,
        ): StorageStatusListStore {
            require(listCapacity >= 2) { "listCapacity must be at least 2" }
            val table = storage.getTable(tableSpecFor(tableName))
            val loaded = mutableMapOf<String, MutableListState>()
            for ((id, raw) in table.enumerateWithData()) {
                val rec = try {
                    json.decodeFromString(StoredStatusListRecord.serializer(), raw.toByteArray().decodeToString())
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    throw IllegalStateException("Corrupt status list record '$id' in table '$tableName'", e)
                }
                val format = parseTokenFormat(rec.defaultFormat)
                val suffix = rec.listKeySuffix ?: rec.defaultFormat
                val allocated = rec.allocatedIndices.toMutableSet()
                val revoked = rec.revokedIndices.toMutableSet()
                allocated.addAll(revoked)
                loaded[id] = MutableListState(
                    id = rec.id,
                    groupKey = rec.groupKey,
                    listKeySuffix = suffix,
                    defaultFormat = format,
                    chunkIndex = rec.chunkIndex,
                    bitsPerItem = rec.bitsPerItem,
                    capacity = rec.capacity,
                    revision = rec.revision,
                    createdAtEpochSeconds = rec.createdAtEpochSeconds,
                    updatedAtEpochSeconds = rec.updatedAtEpochSeconds,
                    allocatedIndices = allocated,
                    revokedIndices = revoked,
                )
            }
            return StorageStatusListStore(
                table = table,
                clock = clock,
                random = random,
                listCapacity = listCapacity,
                statusLists = loaded,
            )
        }
    }
}
