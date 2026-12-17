package org.multipaz.rpc.backend

import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec

/**
 * Obtains the [StorageTable] matching [tableSpec] from this [BackendEnvironment]'s [Storage] interface.
 *
 * Requires a [Storage] implementation to be registered in this [BackendEnvironment].
 *
 * @param tableSpec specification of the storage table to retrieve.
 * @return the [StorageTable] for [tableSpec].
 */
suspend fun BackendEnvironment.getTable(tableSpec: StorageTableSpec): StorageTable {
    return getInterface(Storage::class)!!.getTable(tableSpec)
}

/**
 * Obtains the [StorageTable] matching [tableSpec] from the current coroutine context's [BackendEnvironment].
 *
 * Requires a [Storage] implementation to be registered in the current [BackendEnvironment].
 *
 * @param tableSpec specification of the storage table to retrieve.
 * @return the [StorageTable] for [tableSpec].
 * @throws BackendNotAvailable if the current coroutine context does not contain a [BackendEnvironment].
 */
suspend fun BackendEnvironment.Companion.getTable(tableSpec: StorageTableSpec): StorageTable {
    return getInterface(Storage::class)!!.getTable(tableSpec)
}