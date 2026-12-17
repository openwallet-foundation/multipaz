package org.multipaz.storage.ephemeral

import org.multipaz.cbor.annotation.CborSerializable
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString

// TODO: make this class internal, needs a fix for the annotation processor
/**
 * An entry stored in an [EphemeralStorage] table.
 *
 * @property partitionId optional partition identifier when the table supports partitions, or `null`.
 * @property key unique record key within the table (or within [partitionId] when partitioned).
 * @property value binary record payload.
 * @property expiration timestamp after which the item is considered expired.
 */
@CborSerializable
class EphemeralStorageItem(
    val partitionId: String?,
    val key: String,
    var value: ByteString = EphemeralStorageTable.EMPTY,
    var expiration: Instant = Instant.DISTANT_FUTURE
): Comparable<EphemeralStorageItem> {
    override fun compareTo(other: EphemeralStorageItem): Int {
        val c = if (partitionId == null) {
            if (other.partitionId == null) 0 else -1
        } else if (other.partitionId == null) {
            1
        } else {
            partitionId.compareTo(other.partitionId)
        }
        return if (c != 0) c else key.compareTo(other.key)
    }

    /**
     * Checks whether this item has expired as of [now].
     *
     * @param now the timestamp to compare against [expiration].
     * @return `true` if [expiration] is strictly before [now], `false` otherwise.
     */
    fun expired(now: Instant): Boolean {
        return expiration < now
    }

    companion object
}