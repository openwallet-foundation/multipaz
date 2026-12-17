package org.multipaz.storage.ephemeral

import org.multipaz.storage.base.BaseStorage
import org.multipaz.storage.base.BaseStorageTable
import org.multipaz.storage.StorageTableSpec
import kotlin.time.Clock
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.ByteStringBuilder

/**
 * In-memory [BaseStorage] implementation whose contents can be snapshot-serialized with
 * [serialize] and restored with [deserialize].
 *
 * @param clock [Clock] used to determine current time when checking record expiration.
 */
class EphemeralStorage(clock: Clock = Clock.System) : BaseStorage(clock) {
    override suspend fun createTable(tableSpec: StorageTableSpec): BaseStorageTable {
        val clockToUse = if (tableSpec.supportExpiration) clock else StoppedClock
        return EphemeralStorageTable(this, tableSpec, clockToUse)
    }

    internal val storage = mutableMapOf<String, MutableList<EphemeralStorageItem>>()

    /**
     * Serializes all tables and records currently stored in this [EphemeralStorage] into a
     * binary CBOR-encoded snapshot.
     *
     * @return a [ByteString] containing the serialized storage contents.
     */
    suspend fun serialize(): ByteString {
        val out = ByteStringBuilder()
        for (table in enumerateTables()) {
            (table as EphemeralStorageTable).serialize(out)
        }
        return out.toByteString()
    }

    companion object {
        /**
         * Deserializes an [EphemeralStorage] snapshot previously produced by [serialize].
         *
         * @param data serialized storage contents produced by [serialize].
         * @param clock [Clock] used to determine current time when checking record expiration.
         * @return a new [EphemeralStorage] populated with the deserialized tables and records.
         */
        fun deserialize(data: ByteString, clock: Clock = Clock.System): EphemeralStorage {
            val storage = EphemeralStorage(clock)
            var offset = 0
            val bytes = data.toByteArray()
            val tables = mutableListOf<EphemeralStorageTable>()
            while (offset < bytes.size) {
                val (newOffset, table) = EphemeralStorageTable.deserialize(storage, clock, bytes, offset)
                offset = newOffset
                tables.add(table)
            }
            storage.initTables(tables)
            return storage
        }
    }
}