package org.multipaz.trustmanagement

import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.multipaz.crypto.X509Cert
import org.multipaz.mdoc.rical.SignedRical
import org.multipaz.mdoc.vical.SignedVical
import org.multipaz.util.Logger
import org.multipaz.util.toHex
import kotlin.time.Instant

/**
 * A [TrustManagerInterface] implementation backed by a configurable list of [TrustEntry] items.
 *
 * The entries may be updated later using [setEntries].
 *
 * This is typically used when receiving a lists of [TrustEntry] items from e.g. a backend server.
 *
 * @param identifier an identifier for the [TrustManagerInterface] instance.
 * @param entries A list of [TrustEntry] objects (e.g., [TrustEntryX509Cert], [TrustEntryVical]).
 */
class ConfigurableTrustManager(
    override val identifier: String,
    entries: List<TrustEntry>
): TrustEntryBasedTrustManager {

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

    private var currentEntries = entries.toList()

    // Lock to protect in-memory collections from concurrent modifications
    private val stateLock = Mutex()
    private val skiToTrustPoint = mutableMapOf<String, TrustPoint>()
    private val vicalTrustManagers = mutableListOf<Pair<VicalTrustManager, Boolean>>()
    private val ricalTrustManagers = mutableListOf<Pair<RicalTrustManager, Boolean>>()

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

            val loadedSkiToTrustPoint = mutableMapOf<String, TrustPoint>()
            val loadedVicalTrustManagers = mutableListOf<Pair<VicalTrustManager, Boolean>>()
            val loadedRicalTrustManagers = mutableListOf<Pair<RicalTrustManager, Boolean>>()

            currentEntries.forEach { entry ->
                when (entry) {
                    is TrustEntryX509Cert -> {
                        val ski = entry.certificate.subjectKeyIdentifier?.toHex()
                        if (ski == null) {
                            Logger.w(TAG, "Skipping certificate without SKI")
                        } else if (loadedSkiToTrustPoint.containsKey(ski)) {
                            Logger.w(TAG, "Ignoring duplicate certificate with SKI $ski")
                        } else {
                            val effectiveMetadata = if (entry.metadata.identifier == null) {
                                entry.metadata.copy(identifier = ski)
                            } else {
                                entry.metadata
                            }
                            loadedSkiToTrustPoint[ski] = TrustPoint(
                                certificate = entry.certificate,
                                metadata = effectiveMetadata,
                                trustManager = this
                            )
                        }
                    }
                    is TrustEntryVical -> {
                        val signedVical = SignedVical.parse(
                            encodedSignedVical = entry.encodedSignedVical.toByteArray()
                        )
                        loadedVicalTrustManagers.add(VicalTrustManager(signedVical) to entry.metadata.testOnly)
                    }
                    is TrustEntryRical -> {
                        val signedRical = SignedRical.parse(
                            encodedSignedRical = entry.encodedSignedRical.toByteArray()
                        )
                        loadedRicalTrustManagers.add(RicalTrustManager(signedRical) to entry.metadata.testOnly)
                    }
                }
            }

            stateLock.withLock {
                skiToTrustPoint.clear()
                vicalTrustManagers.clear()
                ricalTrustManagers.clear()
                skiToTrustPoint.putAll(loadedSkiToTrustPoint)
                vicalTrustManagers.addAll(loadedVicalTrustManagers)
                ricalTrustManagers.addAll(loadedRicalTrustManagers)
            }
            initializationComplete = true
        }
    }

    override suspend fun getTrustPoints(): List<TrustPoint> {
        ensureInitialized()
        return stateLock.withLock {
            val ret = mutableListOf<TrustPoint>()
            ret.addAll(skiToTrustPoint.values)
            vicalTrustManagers.forEach { (trustManager, entryTestOnly) ->
                ret.addAll(trustManager.getTrustPoints().map { it.withEntryMetadata(entryTestOnly, this) })
            }
            ricalTrustManagers.forEach { (trustManager, entryTestOnly) ->
                ret.addAll(trustManager.getTrustPoints().map { it.withEntryMetadata(entryTestOnly, this) })
            }
            ret
        }
    }

    override suspend fun verify(
        chain: List<X509Cert>,
        atTime: Instant,
        validateCaValidity: Boolean,
        docType: String?
    ): TrustResult {
        ensureInitialized()
        return stateLock.withLock {
            // VICAL trust managers get first dibs...
            vicalTrustManagers.forEach { (trustManager, entryTestOnly) ->
                val ret = trustManager.verify(chain, atTime, validateCaValidity, docType)
                if (ret.isTrusted) {
                    return@withLock ret.copy(
                        trustPoints = ret.trustPoints.map { it.withEntryMetadata(entryTestOnly, this) }
                    )
                }
            }
            // Then RICAL..
            ricalTrustManagers.forEach { (trustManager, entryTestOnly) ->
                val ret = trustManager.verify(chain, atTime, validateCaValidity, docType)
                if (ret.isTrusted) {
                    return@withLock ret.copy(
                        trustPoints = ret.trustPoints.map { it.withEntryMetadata(entryTestOnly, this) }
                    )
                }
            }
            // Finally certificates...
            TrustManagerUtil.verifyX509TrustChain(chain, atTime, skiToTrustPoint, validateCaValidity, docType)
        }
    }

    override suspend fun getEntries(): List<TrustEntry> =
        stateLock.withLock {
            currentEntries.toList()
        }

    /**
     * Sets which [TrustEntry] items to use.
     *
     * @param entries A list of [TrustEntry] objects (e.g., [TrustEntryX509Cert], [TrustEntryVical]).
     */
    suspend fun setEntries(
        entries: List<TrustEntry>
    ) {
        initializationLock.withLock {
            stateLock.withLock {
                currentEntries = entries.toList()
                initializationComplete = false
            }
        }
        _eventFlow.tryEmit(Unit)
    }

    companion object {
        private const val TAG = "ConfigurableTrustManager"
    }
}