package org.multipaz.storage.encrypted

import kotlinx.io.bytestring.ByteString
import org.multipaz.storage.KeyExistsStorageException
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.storage.base.BaseStorageTable
import org.multipaz.util.toBase64Url
import org.multipaz.util.wrapAsByteStringUnsafe
import kotlin.time.Instant

/**
 * [BaseStorageTable] implementation backed by an underlying [delegateTable] that encrypts and
 * authenticates each record value through its owning [EncryptedStorage].
 */
internal class EncryptedStorageTable(
    override val storage: EncryptedStorage,
    spec: StorageTableSpec,
    internal val delegateTable: StorageTable
) : BaseStorageTable(spec) {

    override suspend fun get(key: String, partitionId: String?): ByteString? {
        storage.checkNotClosed()
        checkPartition(partitionId)
        val encrypted = delegateTable.get(key = key, partitionId = partitionId) ?: return null
        return storage.decryptRecord(
            tableName = spec.name,
            partitionId = partitionId,
            key = key,
            encodedRecord = encrypted
        )
    }

    override suspend fun insert(
        key: String?,
        data: ByteString,
        partitionId: String?,
        expiration: Instant
    ): String {
        storage.checkNotClosed()
        if (key != null) {
            checkKey(key)
        }
        checkPartition(partitionId)
        checkExpiration(expiration)

        if (key != null) {
            val encrypted = storage.encryptRecord(
                tableName = spec.name,
                partitionId = partitionId,
                key = key,
                plaintext = data
            )
            return delegateTable.insert(
                key = key,
                data = encrypted,
                partitionId = partitionId,
                expiration = expiration
            )
        }

        for (attempt in 0 until MAX_AUTO_KEY_RETRIES) {
            val generatedKey = storage.random.nextBytes(storage.keySize).wrapAsByteStringUnsafe().toBase64Url()
            val encrypted = storage.encryptRecord(
                tableName = spec.name,
                partitionId = partitionId,
                key = generatedKey,
                plaintext = data
            )
            try {
                return delegateTable.insert(
                    key = generatedKey,
                    data = encrypted,
                    partitionId = partitionId,
                    expiration = expiration
                )
            } catch (_: KeyExistsStorageException) {
                // Retry with a fresh random key because the key is bound in GCM AAD.
            }
        }
        throw IllegalStateException(
            "Failed to generate a unique key for table '${spec.name}' after $MAX_AUTO_KEY_RETRIES attempts"
        )
    }

    override suspend fun update(
        key: String,
        data: ByteString,
        partitionId: String?,
        expiration: Instant?
    ) {
        storage.checkNotClosed()
        checkPartition(partitionId)
        if (expiration != null) {
            checkExpiration(expiration)
        }
        val encrypted = storage.encryptRecord(
            tableName = spec.name,
            partitionId = partitionId,
            key = key,
            plaintext = data
        )
        delegateTable.update(
            key = key,
            data = encrypted,
            partitionId = partitionId,
            expiration = expiration
        )
    }

    override suspend fun delete(key: String, partitionId: String?): Boolean {
        storage.checkNotClosed()
        checkPartition(partitionId)
        return delegateTable.delete(key = key, partitionId = partitionId)
    }

    override suspend fun deleteAll() {
        storage.checkNotClosed()
        delegateTable.deleteAll()
    }

    override suspend fun deletePartition(partitionId: String) {
        storage.checkNotClosed()
        checkPartition(partitionId)
        delegateTable.deletePartition(partitionId = partitionId)
    }

    override suspend fun enumerate(
        partitionId: String?,
        afterKey: String?,
        limit: Int
    ): List<String> {
        storage.checkNotClosed()
        checkPartition(partitionId)
        checkLimit(limit)
        return delegateTable.enumerate(
            partitionId = partitionId,
            afterKey = afterKey,
            limit = limit
        )
    }

    override suspend fun enumerateWithData(
        partitionId: String?,
        afterKey: String?,
        limit: Int
    ): List<Pair<String, ByteString>> {
        storage.checkNotClosed()
        checkPartition(partitionId)
        checkLimit(limit)
        if (limit == 0) {
            return emptyList()
        }
        val encryptedEntries = delegateTable.enumerateWithData(
            partitionId = partitionId,
            afterKey = afterKey,
            limit = limit
        )
        return encryptedEntries.map { (entryKey, encodedValue) ->
            val decrypted = storage.decryptRecord(
                tableName = spec.name,
                partitionId = partitionId,
                key = entryKey,
                encodedRecord = encodedValue
            )
            entryKey to decrypted
        }
    }

    override suspend fun purgeExpired() {
        storage.checkNotClosed()
        if (delegateTable is BaseStorageTable) {
            delegateTable.purgeExpired()
        }
    }

    companion object {
        private const val MAX_AUTO_KEY_RETRIES = 1024
    }
}
