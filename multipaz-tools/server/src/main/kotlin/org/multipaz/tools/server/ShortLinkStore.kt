@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.multipaz.crypto.Crypto
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.jdbc.JdbcStorage
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * Data record representing a stored short link.
 *
 * @property id unique 6-character short code identifier
 * @property path the target relative URL path starting with a single '/'
 * @property createdAt instant when the link was created
 * @property lastAccessedAt instant when the link was last accessed
 */
@Serializable
data class ShortLinkRecord(
    val id: String,
    val path: String,
    val createdAt: Instant,
    var lastAccessedAt: Instant
)

/**
 * Storage service for creating and resolving short links.
 */
class ShortLinkStore private constructor(
    private val table: StorageTable,
    private val clock: Clock,
    private val maxEntries: Int,
) {
    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
    }

    private val mutex = Mutex()
    private val recordsMap = mutableMapOf<String, ShortLinkRecord>()
    private val pathToIdMap = mutableMapOf<String, String>()
    private val lastCreationPerIp = mutableMapOf<String, Instant>()

    private suspend fun loadFromStorage() {
        val now = clock.now()
        val records = table.enumerateWithData()
        for ((id, data) in records) {
            val record = json.decodeFromString<ShortLinkRecord>(data.toByteArray().decodeToString())
            if ((now - record.lastAccessedAt) >= LINK_TTL || !isValidShortLinkPath(record.path)) {
                table.delete(key = id)
                continue
            }
            recordsMap[id] = record
            pathToIdMap[record.path] = record.id
        }
        while (recordsMap.size > maxEntries) {
            val oldest = recordsMap.values.minByOrNull { it.lastAccessedAt } ?: break
            recordsMap.remove(oldest.id)
            if (pathToIdMap[oldest.path] == oldest.id) {
                pathToIdMap.remove(oldest.path)
            }
            table.delete(key = oldest.id)
        }
    }

    private suspend fun pruneLocked(now: Instant) {
        val expiredIds = recordsMap.entries
            .filter { (_, record) -> (now - record.lastAccessedAt) >= LINK_TTL }
            .map { it.key }
        for (id in expiredIds) {
            val removed = recordsMap.remove(id)
            if (removed != null && pathToIdMap[removed.path] == id) {
                pathToIdMap.remove(removed.path)
            }
            table.delete(key = id)
        }

        val expiredIps = lastCreationPerIp.entries
            .filter { (_, createdAt) -> (now - createdAt) >= RATE_LIMIT_DURATION }
            .map { it.key }
        for (ip in expiredIps) {
            lastCreationPerIp.remove(ip)
        }
        while (lastCreationPerIp.size >= MAX_TRACKED_IPS) {
            val oldestIp = lastCreationPerIp.minByOrNull { it.value }?.key ?: break
            lastCreationPerIp.remove(oldestIp)
        }
    }

    /**
     * Creates a new short link for the given relative URL path.
     *
     * @param path the target relative URL path starting with a single '/'
     * @param clientIp the client IP address for rate limiting
     * @return the 6-character short code assigned to the link
     * @throws IllegalArgumentException if the path is invalid or exceeds 256 kB
     * @throws RateLimitExceededException if rate limit of 1 link per 10 seconds per IP is exceeded
     */
    suspend fun createShortLink(path: String, clientIp: String): String = mutex.withLock {
        requireValidShortLinkPath(path)

        val now = clock.now()
        pruneLocked(now)

        // Rate limiting check: 1 link per 10 seconds per IP
        val lastTime = lastCreationPerIp[clientIp]
        if (lastTime != null && (now - lastTime) < RATE_LIMIT_DURATION) {
            val remainingSec = (RATE_LIMIT_DURATION - (now - lastTime)).inWholeSeconds + 1
            throw RateLimitExceededException(
                "Rate limit exceeded. Please wait $remainingSec seconds before creating another link."
            )
        }

        // Deduplication check: if path already exists, update access time and return ID
        val existingId = pathToIdMap[path]
        if (existingId != null) {
            val record = recordsMap[existingId]
            if (record != null) {
                record.lastAccessedAt = now
                lastCreationPerIp[clientIp] = now
                val bytes = ByteString(json.encodeToString(record).toByteArray())
                table.update(key = record.id, data = bytes)
                return record.id
            }
        }

        // Enforce capacity cap before inserting a new entry.
        while (recordsMap.size >= maxEntries) {
            val oldest = recordsMap.values.minByOrNull { it.lastAccessedAt } ?: break
            recordsMap.remove(oldest.id)
            if (pathToIdMap[oldest.path] == oldest.id) {
                pathToIdMap.remove(oldest.path)
            }
            table.delete(key = oldest.id)
        }

        // Generate unique short ID (6 chars)
        var newId: String
        do {
            newId = generateShortCode(6)
        } while (recordsMap.containsKey(newId))

        val newRecord = ShortLinkRecord(
            id = newId,
            path = path,
            createdAt = now,
            lastAccessedAt = now
        )

        val bytes = ByteString(json.encodeToString(newRecord).toByteArray())
        table.insert(key = newId, data = bytes)

        recordsMap[newId] = newRecord
        pathToIdMap[path] = newId
        lastCreationPerIp[clientIp] = now

        return newId
    }

    /**
     * Retrieves the short link record for the given 6-character short code.
     *
     * @param id the short code identifier
     * @return the [ShortLinkRecord] if found and valid/unexpired, or null otherwise
     */
    suspend fun getShortLink(id: String): ShortLinkRecord? = mutex.withLock {
        val record = recordsMap[id] ?: return null
        val now = clock.now()
        if ((now - record.lastAccessedAt) >= LINK_TTL || !isValidShortLinkPath(record.path)) {
            recordsMap.remove(id)
            if (pathToIdMap[record.path] == id) {
                pathToIdMap.remove(record.path)
            }
            table.delete(key = id)
            return null
        }

        record.lastAccessedAt = now
        val bytes = ByteString(json.encodeToString(record).toByteArray())
        table.update(key = record.id, data = bytes)
        return record
    }

    companion object {
        private const val MAX_PATH_LENGTH = 256 * 1024 // 256 kB max
        private val RATE_LIMIT_DURATION = 10.seconds
        internal val LINK_TTL = 30.days
        internal const val MAX_ENTRIES = 10_000
        private const val MAX_TRACKED_IPS = 10_000

        private const val BASE62_CHARS = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        private val json = Json { prettyPrint = true; ignoreUnknownKeys = true }

        internal val tableSpec = StorageTableSpec(
            name = "ShortLinks",
            supportPartitions = false,
            supportExpiration = false
        )

        /**
         * Returns `true` iff [path] is a safe relative application path starting with a single `/`.
         */
        fun isValidShortLinkPath(path: String): Boolean {
            if (path.isEmpty() || !path.startsWith("/") || path.length > MAX_PATH_LENGTH) {
                return false
            }
            if (path.startsWith("//") || path.contains('\\')) {
                return false
            }
            if (path.any { it.code < 0x20 || it.code == 0x7F }) {
                return false
            }
            return true
        }

        private fun requireValidShortLinkPath(path: String) {
            require(path.isNotEmpty() && path.startsWith("/")) {
                "Invalid path: must start with '/'"
            }
            require(path.length <= MAX_PATH_LENGTH) {
                "Path exceeds maximum allowed size of 256 kB"
            }
            require(!path.startsWith("//") && !path.contains('\\')) {
                "Invalid path: protocol-relative or backslash paths are not allowed"
            }
            require(path.none { it.code < 0x20 || it.code == 0x7F }) {
                "Invalid path: control characters are not allowed"
            }
        }

        /**
         * Creates and initializes a [ShortLinkStore] instance using the provided [Storage].
         *
         * @param storage the [Storage] instance to manage persistent short link records
         * @param clock clock used for TTL expiration and rate-limit windows
         * @param maxEntries maximum number of stored short links before LRU eviction
         * @return an initialized [ShortLinkStore] instance
         */
        suspend fun create(
            storage: Storage,
            clock: Clock = Clock.System,
            maxEntries: Int = MAX_ENTRIES,
        ): ShortLinkStore {
            val table = storage.getTable(tableSpec)
            val store = ShortLinkStore(table = table, clock = clock, maxEntries = maxEntries)
            store.loadFromStorage()
            return store
        }

        /**
         * Creates and initializes a [ShortLinkStore] instance using a default SQLite database.
         *
         * @param dbPath path to the SQLite database file
         * @return an initialized [ShortLinkStore] instance
         */
        suspend fun createDefault(dbPath: String = "data/shortlinks.db"): ShortLinkStore {
            val path = Path(dbPath)
            path.parent?.let { SystemFileSystem.createDirectories(it) }
            val storage = JdbcStorage("jdbc:sqlite:${dbPath}")
            return create(storage)
        }

        private fun generateShortCode(length: Int, random: Random = Crypto.secureRandom): String {
            val sb = StringBuilder(length)
            for (i in 0 until length) {
                sb.append(BASE62_CHARS[random.nextInt(BASE62_CHARS.length)])
            }
            return sb.toString()
        }
    }
}

/**
 * Exception thrown when a client exceeds short link creation rate limits.
 */
class RateLimitExceededException(message: String) : Exception(message)
