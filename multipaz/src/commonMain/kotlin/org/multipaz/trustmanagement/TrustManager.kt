package org.multipaz.trustmanagement

import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.X509Cert
import org.multipaz.mdoc.rical.SignedRical
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.toHex
import kotlin.time.Clock
import kotlin.time.Instant

private data class LocalTrustEntry(
    val id: String,
    val ski: String,
    val timeAdded: Instant,
    val entry: TrustEntry
) {
    fun toDataItem(): DataItem {
        return buildCborMap {
            put("id", id)
            put("ski", ski)
            put("timeAddedSec", timeAdded.epochSeconds)
            put("timeAddedNSec", timeAdded.nanosecondsOfSecond)
            put("entry", entry.toDataItem())
        }
    }

    companion object {
        fun fromDataItem(dataItem: DataItem): LocalTrustEntry {
            val id = dataItem["id"].asTstr
            val ski = dataItem["ski"].asTstr
            val timeAddedSeconds = dataItem["timeAddedSec"].asNumber
            val timeAddedNanoSeconds = dataItem["timeAddedNSec"].asNumber
            val timeAdded = Instant.fromEpochSeconds(timeAddedSeconds, timeAddedNanoSeconds)
            val entry = TrustEntry.fromDataItem(dataItem["entry"])
            return LocalTrustEntry(id, ski, timeAdded, entry)
        }
    }
}

/**
 * A robust, thread-safe implementation of [TrustManagerInterface] that securely manages and
 * persists trust points (X.509 Certificates, VICALs, and RICALs).
 *
 * This manager is backed by a persistent [Storage] instance and uses an internal [Mutex]
 * to guarantee memory consistency across highly concurrent read and write operations.
 * It also exposes an [eventFlow] that external components can observe to reactively
 * update their state whenever trust entries are added, modified, or deleted.
 *
 * @param storage the [Storage] interface used for persistent storage.
 * @param identifier an identifier for the [TrustManagerInterface] instance.
 * @param partitionId an identifier used to namespace data if multiple [TrustManager] instances share the same [storage].
 */
class TrustManager(
    private val storage: Storage,
    override val identifier: String = "default",
    private val partitionId: String = "default_$identifier"
): TrustEntryBasedTrustManager {
    private lateinit var storageTable: StorageTable

    /**
     * An internal buffered flow used to broadcast changes to the trust store.
     * Drops the oldest events if the buffer overflows, preventing slow subscribers from
     * bottlenecking rapid, concurrent database writes. Emits [Unit] to signal a generic
     * state invalidation.
     */
    private val _eventFlow = MutableSharedFlow<Unit>(
        extraBufferCapacity = 1,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )

    override val eventFlow
        get() = _eventFlow.asSharedFlow()

    // Lock to protect in-memory collections from concurrent modifications
    private val stateLock = Mutex()
    private val skiToTrustPoint = mutableMapOf<String, TrustPoint>()
    private val vicalTrustManagers = mutableMapOf<String, VicalTrustManager>()
    private val ricalTrustManagers = mutableMapOf<String, RicalTrustManager>()
    private val localEntries = mutableListOf<LocalTrustEntry>()

    private val initializationLock = Mutex()
    private var initializationComplete = false

    /**
     * Lazily initializes the database table and loads all existing trust entries
     * into the memory cache. Uses [initializationLock] to ensure it only runs once.
     */
    private suspend fun ensureInitialized() {
        initializationLock.withLock {
            if (initializationComplete) {
                return
            }
            storageTable = storage.getTable(tableSpec)

            val loadedSkiToTrustPoint = mutableMapOf<String, TrustPoint>()
            val loadedVicalTrustManagers = mutableMapOf<String, VicalTrustManager>()
            val loadedRicalTrustManagers = mutableMapOf<String, RicalTrustManager>()
            val loadedEntries = mutableListOf<LocalTrustEntry>()

            for ((key, encodedData) in storageTable.enumerateWithData(partitionId = partitionId)) {
                val localEntry = LocalTrustEntry.fromDataItem(Cbor.decode(encodedData.toByteArray()))
                when (localEntry.entry) {
                    is TrustEntryX509Cert -> {
                        val effectiveMetadata = if (localEntry.entry.metadata.identifier == null) {
                            localEntry.entry.metadata.copy(identifier = localEntry.ski)
                        } else {
                            localEntry.entry.metadata
                        }
                        loadedSkiToTrustPoint[localEntry.ski] = TrustPoint(
                            certificate = localEntry.entry.certificate,
                            metadata = effectiveMetadata,
                            trustManager = this
                        )
                    }
                    is TrustEntryVical -> {
                        val signedVical = SignedVical.parse(
                            encodedSignedVical = localEntry.entry.encodedSignedVical.toByteArray()
                        )
                        loadedVicalTrustManagers[key] = VicalTrustManager(signedVical)
                    }
                    is TrustEntryRical -> {
                        val signedRical = SignedRical.parse(
                            encodedSignedRical = localEntry.entry.encodedSignedRical.toByteArray()
                        )
                        loadedRicalTrustManagers[key] = RicalTrustManager(signedRical)
                    }
                }
                loadedEntries.add(localEntry)
            }

            stateLock.withLock {
                skiToTrustPoint.putAll(loadedSkiToTrustPoint)
                vicalTrustManagers.putAll(loadedVicalTrustManagers)
                ricalTrustManagers.putAll(loadedRicalTrustManagers)
                localEntries.addAll(loadedEntries)
            }
            initializationComplete = true
        }
    }

    /**
     * Retrieves a flattened list of all [TrustPoint]s currently managed.
     * This includes standalone X.509 certificates as well as individual certificates
     * embedded within managed VICALs and RICALs.
     *
     * @return A list of actively trusted [TrustPoint]s.
     */
    override suspend fun getTrustPoints(): List<TrustPoint> {
        ensureInitialized()
        return stateLock.withLock {
            val ret = mutableListOf<TrustPoint>()
            ret.addAll(skiToTrustPoint.values)
            vicalTrustManagers.forEach { (key, trustManager) ->
                val entryTestOnly = localEntries.find { it.id == key }?.entry?.metadata?.testOnly == true
                ret.addAll(
                    trustManager.getTrustPoints().map { it.withEntryMetadata(entryTestOnly, this) }
                )
            }
            ricalTrustManagers.forEach { (key, trustManager) ->
                val entryTestOnly = localEntries.find { it.id == key }?.entry?.metadata?.testOnly == true
                ret.addAll(
                    trustManager.getTrustPoints().map { it.withEntryMetadata(entryTestOnly, this) }
                )
            }
            ret
        }
    }

    override suspend fun getEntries(): List<TrustEntry> {
        ensureInitialized()
        return stateLock.withLock {
            localEntries.sortedBy { it.timeAdded }.map { it.entry }
        }
    }

    /**
     * Adds a standalone X.509 certificate to the trust manager.
     *
     * @param certificate The [X509Cert] to be trusted. Must contain a Subject Key Identifier (SKI).
     * @param metadata Associated metadata (like a display name or icon) for the certificate.
     * @return The newly created and persisted [TrustEntryX509Cert].
     * @throws IllegalArgumentException if the certificate lacks an SKI.
     * @throws TrustEntryAlreadyExistsException if a certificate with the same SKI is already managed.
     */
    suspend fun addX509Cert(
        certificate: X509Cert,
        metadata: TrustMetadata,
    ): TrustEntryX509Cert {
        ensureInitialized()
        val ski = certificate.subjectKeyIdentifier?.toHex()
        require(ski != null) { "SubjectKeyIdentifier must be set in certificate for TrustPoint" }
        val effectiveMetadata = if (metadata.identifier == null) {
            metadata.copy(identifier = ski)
        } else {
            metadata
        }
        val trustPoint = TrustPoint(
            certificate = certificate,
            metadata = effectiveMetadata,
            trustManager = this
        )

        stateLock.withLock {
            if (skiToTrustPoint.containsKey(ski)) {
                throw TrustEntryAlreadyExistsException("TrustPoint with given SubjectKeyIdentifier already exists")
            }
        }

        val key = storageTable.insert(
            key = null,
            data = ByteString(),
            partitionId = partitionId,
        )
        val localEntry = LocalTrustEntry(
            id = key,
            ski = ski,
            timeAdded = Clock.System.now(),
            entry = TrustEntryX509Cert(
                identifier = key,
                certificate = certificate,
                metadata = effectiveMetadata
            )
        )
        storageTable.update(
            key = key,
            data = ByteString(Cbor.encode(localEntry.toDataItem())),
            partitionId = partitionId,
        )

        stateLock.withLock {
            skiToTrustPoint[ski] = trustPoint
            localEntries.add(localEntry)
        }
        _eventFlow.tryEmit(Unit)
        return localEntry.entry as TrustEntryX509Cert
    }

    /**
     * Adds a signed VICAL (Verified Issuer Certificate Authority List) to the trust manager.
     *
     * @param encodedSignedVical The raw CBOR/ASN.1 encoded bytes of the signed VICAL.
     * @param metadata Associated metadata for the VICAL.
     * @return The newly created and persisted [TrustEntryVical].
     */
    suspend fun addVical(
        encodedSignedVical: ByteString,
        metadata: TrustMetadata,
    ): TrustEntryVical {
        ensureInitialized()
        val signedVical = SignedVical.parse(
            encodedSignedVical = encodedSignedVical.toByteArray()
        )
        val key = storageTable.insert(
            key = null,
            data = ByteString(),
            partitionId = partitionId,
        )
        val localEntry = LocalTrustEntry(
            id = key,
            ski = "",
            timeAdded = Clock.System.now(),
            entry = TrustEntryVical(
                identifier = key,
                encodedSignedVical = encodedSignedVical,
                metadata = metadata
            )
        )
        storageTable.update(
            key = key,
            data = ByteString(Cbor.encode(localEntry.toDataItem())),
            partitionId = partitionId,
        )

        stateLock.withLock {
            vicalTrustManagers[key] = VicalTrustManager(signedVical)
            localEntries.add(localEntry)
        }
        _eventFlow.tryEmit(Unit)
        return localEntry.entry as TrustEntryVical
    }

    /**
     * Adds a signed RICAL (Reader Issuer Certificate Authority List) to the trust manager.
     *
     * @param encodedSignedRical The raw encoded bytes of the signed RICAL.
     * @param metadata Associated metadata for the RICAL.
     * @return The newly created and persisted [TrustEntryRical].
     */
    suspend fun addRical(
        encodedSignedRical: ByteString,
        metadata: TrustMetadata,
    ): TrustEntryRical {
        ensureInitialized()
        val signedRical = SignedRical.parse(
            encodedSignedRical = encodedSignedRical.toByteArray()
        )
        val key = storageTable.insert(
            key = null,
            data = ByteString(),
            partitionId = partitionId,
        )
        val localEntry = LocalTrustEntry(
            id = key,
            ski = "",
            timeAdded = Clock.System.now(),
            entry = TrustEntryRical(
                identifier = key,
                encodedSignedRical = encodedSignedRical,
                metadata = metadata
            )
        )
        storageTable.update(
            key = key,
            data = ByteString(Cbor.encode(localEntry.toDataItem())),
            partitionId = partitionId,
        )

        stateLock.withLock {
            ricalTrustManagers[key] = RicalTrustManager(signedRical)
            localEntries.add(localEntry)
        }
        _eventFlow.tryEmit(Unit)
        return localEntry.entry as TrustEntryRical
    }

    /**
     * Deletes a specific [TrustEntry] from both memory and persistent storage.
     *
     * @param entry The entry to remove.
     * @return `true` if the entry was found and successfully deleted, `false` otherwise.
     */
    suspend fun deleteEntry(entry: TrustEntry): Boolean {
        ensureInitialized()
        val localEntry = stateLock.withLock {
            localEntries.find { it.entry == entry }
        } ?: return false

        storageTable.delete(
            key = localEntry.id,
            partitionId = partitionId,
        )

        val removed = stateLock.withLock {
            localEntries.remove(localEntry)
            when (localEntry.entry) {
                is TrustEntryX509Cert -> skiToTrustPoint.remove(localEntry.ski) != null
                is TrustEntryVical -> vicalTrustManagers.remove(localEntry.id) != null
                is TrustEntryRical -> ricalTrustManagers.remove(localEntry.id) != null
            }
        }

        if (removed) {
            _eventFlow.tryEmit(Unit)
        }
        return removed
    }

    /**
     * Purges all managed trust entries from this partition and clears the memory cache.
     * Warning: This operation is irreversible.
     */
    suspend fun deleteAll() {
        ensureInitialized()
        storageTable.deletePartition(partitionId = partitionId)
        stateLock.withLock {
            localEntries.clear()
            skiToTrustPoint.clear()
            vicalTrustManagers.clear()
            ricalTrustManagers.clear()
        }
        _eventFlow.tryEmit(Unit)
    }

    /**
     * Updates the mutable [TrustMetadata] associated with an existing [TrustEntry].
     *
     * @param entry The existing entry whose metadata should be updated.
     * @param metadata The new metadata object to apply.
     * @return A new instance of the [TrustEntry] containing the updated metadata.
     * @throws IllegalStateException if the specified entry is not found in the manager.
     */
    suspend fun updateMetadata(
        entry: TrustEntry,
        metadata: TrustMetadata
    ): TrustEntry {
        ensureInitialized()
        val localEntry = stateLock.withLock {
            localEntries.find { it.entry == entry }
        } ?: throw IllegalStateException("Trust Manager does not contain entry")

        val newEntry = when (localEntry.entry) {
            is TrustEntryX509Cert -> {
                val effectiveMetadata = if (metadata.identifier == null) {
                    metadata.copy(identifier = localEntry.ski)
                } else {
                    metadata
                }
                TrustEntryX509Cert(
                    identifier = localEntry.id,
                    metadata = effectiveMetadata,
                    certificate = localEntry.entry.certificate
                )
            }
            is TrustEntryVical -> {
                TrustEntryVical(
                    identifier = localEntry.id,
                    metadata = metadata,
                    encodedSignedVical = localEntry.entry.encodedSignedVical
                )
            }
            is TrustEntryRical -> {
                TrustEntryRical(
                    identifier = localEntry.id,
                    metadata = metadata,
                    encodedSignedRical = localEntry.entry.encodedSignedRical
                )
            }
        }

        val newLocalEntry = LocalTrustEntry(
            id = localEntry.id,
            timeAdded = localEntry.timeAdded,
            ski = localEntry.ski,
            entry = newEntry
        )

        storageTable.update(
            key = localEntry.id,
            data = ByteString(Cbor.encode(newLocalEntry.toDataItem())),
            partitionId = partitionId,
        )

        stateLock.withLock {
            localEntries.remove(localEntry)
            localEntries.add(newLocalEntry)
            if (newEntry is TrustEntryX509Cert) {
                skiToTrustPoint[localEntry.ski] = TrustPoint(
                    certificate = newEntry.certificate,
                    metadata = newEntry.metadata,
                    trustManager = this@TrustManager
                )
            }
        }

        _eventFlow.tryEmit(Unit)
        return newLocalEntry.entry
    }

    /**
     * Updates the underlying byte data of an existing VICAL entry while preserving its metadata.
     *
     * @param entry The existing [TrustEntryVical] to update.
     * @param encodedSignedVical The new CBOR/ASN.1 encoded bytes of the signed VICAL.
     * @return A new instance of [TrustEntryVical] containing the updated bytes.
     * @throws IllegalStateException if the specified entry is not found in the manager.
     */
    suspend fun updateVical(
        entry: TrustEntryVical,
        encodedSignedVical: ByteString
    ): TrustEntryVical {
        ensureInitialized()
        val signedVical = SignedVical.parse(
            encodedSignedVical = encodedSignedVical.toByteArray()
        )

        val localEntry = stateLock.withLock {
            localEntries.find { it.entry == entry }
        } ?: throw IllegalStateException("Trust Manager does not contain entry")

        val newEntry = TrustEntryVical(
            identifier = localEntry.id,
            metadata = localEntry.entry.metadata,
            encodedSignedVical = encodedSignedVical
        )

        val newLocalEntry = LocalTrustEntry(
            id = localEntry.id,
            timeAdded = localEntry.timeAdded,
            ski = localEntry.ski,
            entry = newEntry
        )

        storageTable.update(
            key = localEntry.id,
            data = ByteString(Cbor.encode(newLocalEntry.toDataItem())),
            partitionId = partitionId,
        )

        stateLock.withLock {
            localEntries.remove(localEntry)
            localEntries.add(newLocalEntry)
            vicalTrustManagers[localEntry.id] = VicalTrustManager(signedVical)
        }

        _eventFlow.tryEmit(Unit)
        return newEntry
    }

    /**
     * Updates the underlying byte data of an existing RICAL entry while preserving its metadata.
     *
     * @param entry The existing [TrustEntryRical] to update.
     * @param encodedSignedRical The new encoded bytes of the signed RICAL.
     * @return A new instance of [TrustEntryRical] containing the updated bytes.
     * @throws IllegalStateException if the specified entry is not found in the manager.
     */
    suspend fun updateRical(
        entry: TrustEntryRical,
        encodedSignedRical: ByteString
    ): TrustEntryRical {
        ensureInitialized()
        val signedRical = SignedRical.parse(
            encodedSignedRical = encodedSignedRical.toByteArray()
        )

        val localEntry = stateLock.withLock {
            localEntries.find { it.entry == entry }
        } ?: throw IllegalStateException("Trust Manager does not contain entry")

        val newEntry = TrustEntryRical(
            identifier = localEntry.id,
            metadata = localEntry.entry.metadata,
            encodedSignedRical = encodedSignedRical
        )

        val newLocalEntry = LocalTrustEntry(
            id = localEntry.id,
            timeAdded = localEntry.timeAdded,
            ski = localEntry.ski,
            entry = newEntry
        )

        storageTable.update(
            key = localEntry.id,
            data = ByteString(Cbor.encode(newLocalEntry.toDataItem())),
            partitionId = partitionId,
        )

        stateLock.withLock {
            localEntries.remove(localEntry)
            localEntries.add(newLocalEntry)
            ricalTrustManagers[localEntry.id] = RicalTrustManager(signedRical)
        }

        _eventFlow.tryEmit(Unit)
        return newEntry
    }

    /**
     * Evaluates a given X.509 certificate chain against all managed trust points to
     * determine if it is trusted.
     *
     * Trust points are evaluated in the following order:
     * 1. Certificates provided by managed VICALs.
     * 2. Certificates provided by managed RICALs.
     * 3. Individually managed standalone X.509 certificates.
     *
     * The following checks are performed:
     * - A matching trust point is located by comparing its Subject Key Identifier (extension 2.5.29.14)
     *   with the Authority Key Identifier (extension 2.5.29.35) of the certificate issued under it
     *   (or by matching the certificate itself if a single certificate is supplied).
     * - The certification path from the leaf certificate to the root certificate is validated according
     *   to RFC 5280:
     *   - The digital signature on each certificate in the chain is verified using the public key of the issuer.
     *   - The root certificate signature is verified to be self-signed.
     *   - The leaf certificate validity period is verified against [atTime]. If [validateCaValidity] is
     *     true, intermediate and root CA validity periods are also checked.
     *   - The leaf certificate's Key Usage extension is verified to contain `digitalSignature`.
     * - In accordance with ISO/IEC 18013-5 Second Edition clause 12.8.3, if verifying an issuer
     *   certificate chain (such as when [docType] is specified or trust is established via a VICAL):
     *   - If the root (IACA) certificate specifies a `countryName` (C), the leaf certificate must have the
     *     same `countryName`.
     *   - If both the root (IACA) and leaf certificate specify a `stateOrProvinceName` (ST), they must match.
     * - If trust is established via a VICAL or RICAL that specifies a `notAfter` timestamp, [atTime]
     *   must not exceed `notAfter`.
     * - In accordance with ISO/IEC 18013-5 Second Edition clause 12.8.1:
     *   - If [docType] is provided and trust is established via a VICAL, [docType] must be in the list of
     *     authorized document types for that certificate.
     *
     * @param chain The certificate chain to verify.
     * @param atTime The exact time to use for validity and expiration checks.
     * @param validateCaValidity whether to validate validity intervals for CA certificates in the chain.
     * @param docType the ISO mdoc document type (e.g. `org.iso.18013.5.1.mDL`), if validating authorization against a VICAL.
     * @return A [TrustResult] containing the verification status, the resolved chain,
     * and any associated error if verification failed.
     */
    override suspend fun verify(
        chain: List<X509Cert>,
        atTime: Instant,
        validateCaValidity: Boolean,
        docType: String?
    ): TrustResult {
        ensureInitialized()
        return stateLock.withLock {
            // VICAL trust managers get first dibs...
            vicalTrustManagers.forEach { (key, trustManager) ->
                val ret = trustManager.verify(chain, atTime, validateCaValidity, docType)
                if (ret.isTrusted) {
                    val entryTestOnly = localEntries.find { it.id == key }?.entry?.metadata?.testOnly == true
                    // Make sure we return the right TrustManager instance and propagated metadata
                    return@withLock ret.copy(
                        trustPoints = ret.trustPoints.map { it.withEntryMetadata(entryTestOnly, this) }
                    )
                }
            }
            // Then RICAL..
            ricalTrustManagers.forEach { (key, trustManager) ->
                val ret = trustManager.verify(chain, atTime, validateCaValidity, docType)
                if (ret.isTrusted) {
                    val entryTestOnly = localEntries.find { it.id == key }?.entry?.metadata?.testOnly == true
                    // Make sure we return the right TrustManager instance and propagated metadata
                    return@withLock ret.copy(
                        trustPoints = ret.trustPoints.map { it.withEntryMetadata(entryTestOnly, this) }
                    )
                }
            }
            // Finally certificates...
            TrustManagerUtil.verifyX509TrustChain(chain, atTime, skiToTrustPoint, validateCaValidity, docType)
        }
    }

    companion object {
        private const val TAG = "TrustManager"

        private val tableSpec = StorageTableSpec(
            name = "TrustManager",
            supportPartitions = true,
            supportExpiration = false,
            schemaVersion = 0L
        )
    }
}

internal fun TrustPoint.withEntryMetadata(
    entryTestOnly: Boolean,
    manager: TrustManagerInterface,
): TrustPoint = copy(
    metadata = if (entryTestOnly && !metadata.testOnly) metadata.copy(testOnly = true) else metadata,
    trustManager = manager,
)