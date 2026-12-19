@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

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
import org.multipaz.util.toBase64Url
import kotlin.random.Random
import kotlin.time.Clock

/**
 * Thrown when referencing an issued credential ID that does not exist in [IssuedCredentialStore].
 */
class IssuedCredentialNotFoundException(message: String) : NoSuchElementException(message)

/**
 * Thrown when referencing a wallet instance ID that does not exist in [IssuedCredentialStore].
 */
class WalletInstanceNotFoundException(message: String) : NoSuchElementException(message)

/**
 * Thrown when attempting to record newly minted credentials for a wallet instance or session
 * that was revoked while issuance was in flight.
 */
class WalletInstanceRevokedException(message: String) : IllegalStateException(message)

/**
 * Allocated status-list slot assigned to a single minted credential.
 */
data class AllocatedStatusSlot(
    val listId: String,
    val index: Int,
)

/**
 * Immutable snapshot of one status list used by [StatusListService] to build signed tokens.
 */
data class StatusListSnapshot(
    val id: String,
    val iacaRoot: String,
    val credentialFormat: String,
    val chunkIndex: Int,
    val bitsPerItem: Int,
    val capacity: Int,
    val revision: Long,
    val updatedAtEpochSeconds: Long,
    val revokedIndices: List<Int>,
)

/**
 * Input describing one newly minted credential to persist via [IssuedCredentialStore.recordIssuedBatch].
 */
data class NewIssuedCredentialEntry(
    val iacaRoot: IacaRootProfile,
    val issuerSigningAlg: String,
    val useLegacyCoseAlg: Boolean,
    val digestAlg: String,
    val clientIp: String,
    val issuedAtEpochSeconds: Long,
    val expiresAtEpochSeconds: Long,
    val isRefresh: Boolean,
    val statusListId: String,
    val statusListIndex: Int,
)

/**
 * Result returned by [IssuedCredentialStore.revokeCredential].
 */
data class RevokeCredentialResult(
    val credential: AdminIssuedCredentialDto,
    val newlyRevoked: Boolean,
)

/**
 * Result returned by [IssuedCredentialStore.revokeAllForInstance].
 */
data class RevokeInstanceResult(
    val detail: AdminWalletInstanceDetailDto,
    val newlyRevokedCount: Int,
)

@Serializable
data class StatusListRecord(
    val id: String,
    @SerialName("iaca_root") val iacaRoot: String,
    @SerialName("credential_format") val credentialFormat: String,
    @SerialName("chunk_index") val chunkIndex: Int,
    @SerialName("bits_per_item") val bitsPerItem: Int = 1,
    val capacity: Int = IssuedCredentialStore.DEFAULT_LIST_CAPACITY,
    val revision: Long = 1L,
    @SerialName("created_at_epoch_seconds") val createdAtEpochSeconds: Long,
    @SerialName("updated_at_epoch_seconds") val updatedAtEpochSeconds: Long,
    @SerialName("allocated_indices") val allocatedIndices: List<Int> = emptyList(),
    @SerialName("revoked_indices") val revokedIndices: List<Int> = emptyList(),
)

@Serializable
data class IssuedWalletInstanceRecord(
    @SerialName("instance_id") val instanceId: String,
    @SerialName("configuration_id") val configurationId: String,
    val format: String,
    @SerialName("wallet_name") val walletName: String,
    @SerialName("client_id") val clientId: String,
    @SerialName("client_key_thumbprint") val clientKeyThumbprint: String,
    @SerialName("flow_type") val flowType: String,
    @SerialName("identity_id") val identityId: String,
    @SerialName("holder_name") val holderName: String,
    @SerialName("card_title") val cardTitle: String,
    @SerialName("created_at_epoch_seconds") val createdAtEpochSeconds: Long,
    @SerialName("last_issued_at_epoch_seconds") val lastIssuedAtEpochSeconds: Long,
    @SerialName("last_client_ip") val lastClientIp: String,
    @SerialName("revoked_all_at_epoch_seconds") val revokedAllAtEpochSeconds: Long? = null,
)

@Serializable
data class IssuedCredentialRecord(
    val id: String,
    @SerialName("instance_id") val instanceId: String,
    @SerialName("configuration_id") val configurationId: String,
    val format: String,
    @SerialName("iaca_root") val iacaRoot: String,
    @SerialName("issuer_signing_alg") val issuerSigningAlg: String,
    @SerialName("use_legacy_cose_alg") val useLegacyCoseAlg: Boolean,
    @SerialName("digest_alg") val digestAlg: String,
    @SerialName("client_ip") val clientIp: String,
    @SerialName("issued_at_epoch_seconds") val issuedAtEpochSeconds: Long,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long,
    @SerialName("is_refresh") val isRefresh: Boolean,
    @SerialName("status_list_id") val statusListId: String,
    @SerialName("status_list_index") val statusListIndex: Int,
    @SerialName("revoked_at_epoch_seconds") val revokedAtEpochSeconds: Long? = null,
)

/**
 * Admin DTO summarizing issued credentials for one credential configuration.
 */
@Serializable
data class AdminIssuedCredentialTypeSummaryDto(
    @SerialName("configuration_id") val configurationId: String,
    val name: String,
    val format: String,
    @SerialName("doc_type_or_vct") val docTypeOrVct: String,
    @SerialName("logo_url") val logoUrl: String,
    @SerialName("instance_count") val instanceCount: Int,
    @SerialName("total_credentials") val totalCredentials: Int,
    @SerialName("active_credentials") val activeCredentials: Int,
    @SerialName("revoked_credentials") val revokedCredentials: Int,
    @SerialName("expired_credentials") val expiredCredentials: Int,
    @SerialName("last_issued_at_epoch_seconds") val lastIssuedAtEpochSeconds: Long? = null,
)

/**
 * Admin DTO summarizing one issued wallet instance (one provisioned card / issuance session).
 */
@Serializable
data class AdminWalletInstanceDto(
    @SerialName("instance_id") val instanceId: String,
    @SerialName("configuration_id") val configurationId: String,
    val format: String,
    @SerialName("wallet_name") val walletName: String,
    @SerialName("client_id") val clientId: String,
    @SerialName("client_key_thumbprint") val clientKeyThumbprint: String,
    @SerialName("flow_type") val flowType: String,
    @SerialName("identity_id") val identityId: String,
    @SerialName("holder_name") val holderName: String,
    @SerialName("card_title") val cardTitle: String,
    @SerialName("created_at_epoch_seconds") val createdAtEpochSeconds: Long,
    @SerialName("last_issued_at_epoch_seconds") val lastIssuedAtEpochSeconds: Long,
    @SerialName("last_client_ip") val lastClientIp: String,
    @SerialName("client_ips") val clientIps: List<String>,
    @SerialName("total_credentials") val totalCredentials: Int,
    @SerialName("active_credentials") val activeCredentials: Int,
    @SerialName("revoked_credentials") val revokedCredentials: Int,
    @SerialName("expired_credentials") val expiredCredentials: Int,
    @SerialName("revoked_all_at_epoch_seconds") val revokedAllAtEpochSeconds: Long? = null,
)

/**
 * Admin DTO describing a single issued credential (initial or refresh batch item).
 */
@Serializable
data class AdminIssuedCredentialDto(
    val id: String,
    @SerialName("instance_id") val instanceId: String,
    @SerialName("configuration_id") val configurationId: String,
    val format: String,
    @SerialName("iaca_root") val iacaRoot: String,
    @SerialName("issuer_signing_alg") val issuerSigningAlg: String,
    @SerialName("use_legacy_cose_alg") val useLegacyCoseAlg: Boolean,
    @SerialName("digest_alg") val digestAlg: String,
    @SerialName("client_ip") val clientIp: String,
    @SerialName("issued_at_epoch_seconds") val issuedAtEpochSeconds: Long,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long,
    @SerialName("is_refresh") val isRefresh: Boolean,
    @SerialName("status_list_id") val statusListId: String,
    @SerialName("status_list_uri") val statusListUri: String,
    @SerialName("status_list_index") val statusListIndex: Int,
    val status: String,
    @SerialName("revoked_at_epoch_seconds") val revokedAtEpochSeconds: Long? = null,
)

/**
 * Admin DTO combining one wallet instance summary with its full credential history.
 */
@Serializable
data class AdminWalletInstanceDetailDto(
    val instance: AdminWalletInstanceDto,
    val credentials: List<AdminIssuedCredentialDto>,
)

/**
 * SQLite-backed store tracking Token Status Lists, issued wallet instances (one per
 * `IssuanceSession`), individual issued credentials with per-credential wallet IP addresses,
 * and permanent one-way revocation state.
 */
class IssuedCredentialStore private constructor(
    private val statusListsTable: StorageTable,
    private val instancesTable: StorageTable,
    private val credentialsTable: StorageTable,
    private val clock: Clock,
    private val random: Random,
    private val maxInstances: Int,
    private val maxCredentials: Int,
    private val listCapacity: Int,
    private val statusLists: MutableMap<String, MutableStatusListState>,
    private val instances: MutableMap<String, IssuedWalletInstanceRecord>,
    private val credentials: MutableMap<String, IssuedCredentialRecord>,
    private val credentialsByInstance: MutableMap<String, MutableSet<String>>,
) {
    private val mutex = Mutex()

    private class MutableStatusListState(
        var id: String,
        val iacaRoot: String,
        val credentialFormat: String,
        val chunkIndex: Int,
        val bitsPerItem: Int,
        val capacity: Int,
        var revision: Long,
        val createdAtEpochSeconds: Long,
        var updatedAtEpochSeconds: Long,
        val allocatedIndices: MutableSet<Int>,
        val revokedIndices: MutableSet<Int>,
    ) {
        fun toRecord(): StatusListRecord = StatusListRecord(
            id = id,
            iacaRoot = iacaRoot,
            credentialFormat = credentialFormat,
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
            iacaRoot = iacaRoot,
            credentialFormat = credentialFormat,
            chunkIndex = chunkIndex,
            bitsPerItem = bitsPerItem,
            capacity = capacity,
            revision = revision,
            updatedAtEpochSeconds = updatedAtEpochSeconds,
            revokedIndices = revokedIndices.sorted(),
        )
    }

    /**
     * Allocates unique, non-reused random indices in the active status-list chunk(s) for each
     * `(iacaRoot, credentialFormat)` pair in [requests].
     */
    suspend fun allocateSlots(
        requests: List<Pair<IacaRootProfile, String>>,
    ): List<AllocatedStatusSlot> = mutex.withLock {
        if (requests.isEmpty()) return@withLock emptyList()
        val nowEpoch = clock.now().epochSeconds
        val dirtyListIds = linkedSetOf<String>()
        val createdListIds = mutableSetOf<String>()
        val allocated = ArrayList<AllocatedStatusSlot>(requests.size)
        for ((profile, rawFormat) in requests) {
            val format = normalizeFormatKind(rawFormat)
            val listState = getOrCreateActiveListLocked(profile, format, nowEpoch, createdListIds)
            val idx = pickRandomUnusedIndex(listState)
            listState.allocatedIndices.add(idx)
            listState.updatedAtEpochSeconds = maxOf(listState.updatedAtEpochSeconds, nowEpoch)
            dirtyListIds.add(listState.id)
            allocated.add(AllocatedStatusSlot(listId = listState.id, index = idx))
        }
        for (listId in dirtyListIds) {
            val state = statusLists.getValue(listId)
            persistStatusListLocked(state, isNew = listId in createdListIds)
        }
        allocated
    }

    /**
     * Upserts the wallet instance record and inserts all newly minted credential records,
     * applying bounded retention without ever clearing allocated or revoked status-list bits.
     */
    suspend fun recordIssuedBatch(
        instanceId: String,
        configurationId: String,
        format: String,
        walletName: String,
        clientId: String,
        clientKeyThumbprint: String,
        flowType: String,
        identityId: String,
        holderName: String,
        cardTitle: String,
        clientIp: String,
        issuedCredentials: List<NewIssuedCredentialEntry>,
        isSessionRevoked: suspend () -> Boolean = { false },
    ) = mutex.withLock {
        if (issuedCredentials.isEmpty()) return@withLock
        val nowEpoch = clock.now().epochSeconds
        val latestIssuedAt = issuedCredentials.maxOf { it.issuedAtEpochSeconds }
        val sanitizedIp = sanitizeClientIp(clientIp)
        val existingInstance = instances[instanceId]
        // Close the TOCTOU window between revoke-all and an in-flight /issuer/credential request:
        // lock ordering is strictly IssuedCredentialStore.mutex -> IssuanceSessionStore.mutex.
        if (existingInstance?.revokedAllAtEpochSeconds != null || isSessionRevoked()) {
            val dirtyLists = linkedSetOf<String>()
            for (entry in issuedCredentials) {
                val listState = statusLists[entry.statusListId] ?: continue
                val addedBit = listState.revokedIndices.add(entry.statusListIndex)
                listState.allocatedIndices.add(entry.statusListIndex)
                if (addedBit) {
                    dirtyLists.add(listState.id)
                }
            }
            for (listId in dirtyLists) {
                val listState = statusLists.getValue(listId)
                listState.revision += 1L
                listState.updatedAtEpochSeconds = maxOf(listState.updatedAtEpochSeconds, nowEpoch)
                persistStatusListLocked(listState, isNew = false)
            }
            throw WalletInstanceRevokedException("Issuance session '$instanceId' has been revoked")
        }
        val updatedInstance = if (existingInstance != null) {
            existingInstance.copy(
                walletName = walletName,
                clientId = clientId,
                clientKeyThumbprint = clientKeyThumbprint.ifEmpty { existingInstance.clientKeyThumbprint },
                identityId = identityId,
                holderName = holderName,
                cardTitle = cardTitle,
                lastIssuedAtEpochSeconds = maxOf(existingInstance.lastIssuedAtEpochSeconds, latestIssuedAt),
                lastClientIp = sanitizedIp,
            )
        } else {
            IssuedWalletInstanceRecord(
                instanceId = instanceId,
                configurationId = configurationId,
                format = format,
                walletName = walletName,
                clientId = clientId,
                clientKeyThumbprint = clientKeyThumbprint,
                flowType = flowType,
                identityId = identityId,
                holderName = holderName,
                cardTitle = cardTitle,
                createdAtEpochSeconds = issuedCredentials.minOf { it.issuedAtEpochSeconds },
                lastIssuedAtEpochSeconds = latestIssuedAt,
                lastClientIp = sanitizedIp,
            )
        }
        persistInstanceLocked(updatedInstance, isNew = existingInstance == null)
        instances[instanceId] = updatedInstance

        val credSet = credentialsByInstance.getOrPut(instanceId) { linkedSetOf() }
        for (entry in issuedCredentials) {
            val id = generateUniqueCredentialIdLocked()
            val record = IssuedCredentialRecord(
                id = id,
                instanceId = instanceId,
                configurationId = configurationId,
                format = format,
                iacaRoot = entry.iacaRoot.id,
                issuerSigningAlg = entry.issuerSigningAlg,
                useLegacyCoseAlg = entry.useLegacyCoseAlg,
                digestAlg = entry.digestAlg,
                clientIp = sanitizeClientIp(entry.clientIp),
                issuedAtEpochSeconds = entry.issuedAtEpochSeconds,
                expiresAtEpochSeconds = entry.expiresAtEpochSeconds,
                isRefresh = entry.isRefresh,
                statusListId = entry.statusListId,
                statusListIndex = entry.statusListIndex,
                revokedAtEpochSeconds = null,
            )
            persistCredentialLocked(record, isNew = true)
            credentials[id] = record
            credSet.add(id)
        }
        enforceRetentionLocked(nowEpoch, protectedInstanceId = instanceId)
    }

    /**
     * Permanently revokes a single issued credential (idempotent if already revoked).
     */
    suspend fun revokeCredential(
        credentialId: String,
        issuerBaseUrl: String,
    ): RevokeCredentialResult = mutex.withLock {
        val current = credentials[credentialId]
            ?: throw IssuedCredentialNotFoundException("Issued credential '$credentialId' not found")
        val nowEpoch = clock.now().epochSeconds
        val normalizedBase = issuerBaseUrl.trimEnd('/')
        if (current.revokedAtEpochSeconds != null) {
            return@withLock RevokeCredentialResult(
                credential = current.toAdminDto(normalizedBase, nowEpoch),
                newlyRevoked = false,
            )
        }
        val listState = statusLists[current.statusListId]
            ?: throw IllegalStateException("Status list '${current.statusListId}' missing for credential '$credentialId'")
        val updatedCred = current.copy(revokedAtEpochSeconds = nowEpoch)
        val addedBit = listState.revokedIndices.add(current.statusListIndex)
        listState.allocatedIndices.add(current.statusListIndex)
        if (addedBit) {
            listState.revision += 1L
        }
        listState.updatedAtEpochSeconds = maxOf(listState.updatedAtEpochSeconds, nowEpoch)
        persistStatusListLocked(listState, isNew = false)
        persistCredentialLocked(updatedCred, isNew = false)
        credentials[credentialId] = updatedCred
        RevokeCredentialResult(
            credential = updatedCred.toAdminDto(normalizedBase, nowEpoch),
            newlyRevoked = true,
        )
    }

    /**
     * Permanently revokes all issued credentials belonging to [instanceId] across every affected
     * status list and marks the instance as revoked-all.
     */
    suspend fun revokeAllForInstance(
        instanceId: String,
        issuerBaseUrl: String,
    ): RevokeInstanceResult = mutex.withLock {
        val currentInstance = instances[instanceId]
            ?: throw WalletInstanceNotFoundException("Wallet instance '$instanceId' not found")
        val nowEpoch = clock.now().epochSeconds
        val normalizedBase = issuerBaseUrl.trimEnd('/')
        val credIds = credentialsByInstance[instanceId]?.toList().orEmpty()
        val dirtyLists = linkedSetOf<String>()
        val updatedCreds = mutableListOf<IssuedCredentialRecord>()
        var newlyRevokedCount = 0

        for (credId in credIds) {
            val cred = credentials[credId] ?: continue
            if (cred.revokedAtEpochSeconds != null) continue
            val listState = statusLists[cred.statusListId]
                ?: throw IllegalStateException("Status list '${cred.statusListId}' missing for credential '$credId'")
            val updated = cred.copy(revokedAtEpochSeconds = nowEpoch)
            val addedBit = listState.revokedIndices.add(cred.statusListIndex)
            listState.allocatedIndices.add(cred.statusListIndex)
            if (addedBit) {
                dirtyLists.add(listState.id)
            }
            updatedCreds.add(updated)
            newlyRevokedCount += 1
        }

        for (listId in dirtyLists) {
            val listState = statusLists.getValue(listId)
            listState.revision += 1L
            listState.updatedAtEpochSeconds = maxOf(listState.updatedAtEpochSeconds, nowEpoch)
            persistStatusListLocked(listState, isNew = false)
        }
        for (updated in updatedCreds) {
            persistCredentialLocked(updated, isNew = false)
            credentials[updated.id] = updated
        }

        val updatedInstance = if (currentInstance.revokedAllAtEpochSeconds == null) {
            currentInstance.copy(revokedAllAtEpochSeconds = nowEpoch).also {
                persistInstanceLocked(it, isNew = false)
                instances[instanceId] = it
            }
        } else {
            currentInstance
        }

        RevokeInstanceResult(
            detail = buildInstanceDetailLocked(updatedInstance, normalizedBase, nowEpoch),
            newlyRevokedCount = newlyRevokedCount,
        )
    }

    /**
     * Permanently revokes every non-revoked credential belonging to [instanceId] in the
     * underlying status lists (preserving all allocated and revoked bits forever), then deletes
     * the wallet instance and its credential history records from storage.
     *
     * @throws WalletInstanceNotFoundException if [instanceId] does not exist.
     */
    suspend fun revokeAndDeleteInstance(instanceId: String) = mutex.withLock {
        instances[instanceId]
            ?: throw WalletInstanceNotFoundException("Wallet instance '$instanceId' not found")
        val nowEpoch = clock.now().epochSeconds
        val credIds = credentialsByInstance[instanceId]?.toList().orEmpty()
        val dirtyLists = linkedSetOf<String>()

        for (credId in credIds) {
            val cred = credentials[credId] ?: continue
            if (cred.revokedAtEpochSeconds == null) {
                val listState = statusLists[cred.statusListId]
                    ?: throw IllegalStateException("Status list '${cred.statusListId}' missing for credential '$credId'")
                val addedBit = listState.revokedIndices.add(cred.statusListIndex)
                listState.allocatedIndices.add(cred.statusListIndex)
                if (addedBit) {
                    dirtyLists.add(listState.id)
                }
            }
        }

        for (listId in dirtyLists) {
            val listState = statusLists.getValue(listId)
            listState.revision += 1L
            listState.updatedAtEpochSeconds = maxOf(listState.updatedAtEpochSeconds, nowEpoch)
            persistStatusListLocked(listState, isNew = false)
        }

        for (credId in credIds) {
            credentials.remove(credId)
            credentialsTable.delete(credId)
        }
        credentialsByInstance.remove(instanceId)
        instances.remove(instanceId)
        instancesTable.delete(instanceId)
    }

    /**
     * Returns an immutable snapshot of [listId] for signing, or `null` if unknown.
     */
    suspend fun getStatusListSnapshot(listId: String): StatusListSnapshot? = mutex.withLock {
        statusLists[listId]?.toSnapshot()
    }

    /**
     * Lists all status list IDs belonging to [iacaRoot] in deterministic chunk order.
     */
    suspend fun listStatusListIdsForRoot(iacaRoot: String): List<String> = mutex.withLock {
        statusLists.values
            .filter { it.iacaRoot == iacaRoot }
            .sortedWith(compareBy({ it.credentialFormat }, { it.chunkIndex }))
            .map { it.id }
    }

    /**
     * Lists summary statistics for every credential type registered in [registry].
     */
    suspend fun listTypeSummaries(
        registry: ToolsCredentialFactoryRegistry,
        issuerBaseUrl: String,
    ): List<AdminIssuedCredentialTypeSummaryDto> = mutex.withLock {
        val nowEpoch = clock.now().epochSeconds
        val normalizedBase = issuerBaseUrl.trimEnd('/')
        val instancesByConfig = instances.values.groupBy { it.configurationId }
        val credsByConfig = credentials.values.groupBy { it.configurationId }
        registry.factories.map { factory ->
            val configInstances = instancesByConfig[factory.configurationId].orEmpty()
            val configCreds = credsByConfig[factory.configurationId].orEmpty()
            var active = 0
            var revoked = 0
            var expired = 0
            var lastIssued: Long? = null
            for (c in configCreds) {
                when (classifyCredentialStatus(c, nowEpoch)) {
                    STATUS_REVOKED -> revoked += 1
                    STATUS_EXPIRED -> expired += 1
                    else -> active += 1
                }
                if (lastIssued == null || c.issuedAtEpochSeconds > lastIssued) {
                    lastIssued = c.issuedAtEpochSeconds
                }
            }
            for (inst in configInstances) {
                if (lastIssued == null || inst.lastIssuedAtEpochSeconds > lastIssued) {
                    lastIssued = inst.lastIssuedAtEpochSeconds
                }
            }
            AdminIssuedCredentialTypeSummaryDto(
                configurationId = factory.configurationId,
                name = factory.name,
                format = factory.format.formatId,
                docTypeOrVct = factory.docTypeOrVct,
                logoUrl = "$normalizedBase/assets/${factory.logoAsset}",
                instanceCount = configInstances.size,
                totalCredentials = configCreds.size,
                activeCredentials = active,
                revokedCredentials = revoked,
                expiredCredentials = expired,
                lastIssuedAtEpochSeconds = lastIssued,
            )
        }
    }

    /**
     * Lists all wallet instances for [configurationId], newest activity first.
     */
    suspend fun listInstancesForType(configurationId: String): List<AdminWalletInstanceDto> = mutex.withLock {
        val nowEpoch = clock.now().epochSeconds
        instances.values
            .filter { it.configurationId == configurationId }
            .sortedWith(compareByDescending<IssuedWalletInstanceRecord> { it.lastIssuedAtEpochSeconds }.thenBy { it.instanceId })
            .map { buildInstanceDtoLocked(it, nowEpoch) }
    }

    /**
     * Returns full details (instance summary + credential history newest first) for [instanceId].
     */
    suspend fun getInstanceDetail(
        instanceId: String,
        issuerBaseUrl: String,
    ): AdminWalletInstanceDetailDto = mutex.withLock {
        val instance = instances[instanceId]
            ?: throw WalletInstanceNotFoundException("Wallet instance '$instanceId' not found")
        buildInstanceDetailLocked(instance, issuerBaseUrl.trimEnd('/'), clock.now().epochSeconds)
    }

    private fun buildInstanceDtoLocked(
        instance: IssuedWalletInstanceRecord,
        nowEpoch: Long,
    ): AdminWalletInstanceDto {
        val creds = credentialsByInstance[instance.instanceId]
            ?.mapNotNull { credentials[it] }
            .orEmpty()
        var active = 0
        var revoked = 0
        var expired = 0
        val distinctIps = linkedSetOf<String>()
        if (instance.lastClientIp.isNotBlank()) {
            distinctIps.add(instance.lastClientIp)
        }
        for (c in creds.sortedByDescending { it.issuedAtEpochSeconds }) {
            when (classifyCredentialStatus(c, nowEpoch)) {
                STATUS_REVOKED -> revoked += 1
                STATUS_EXPIRED -> expired += 1
                else -> active += 1
            }
            if (c.clientIp.isNotBlank()) {
                distinctIps.add(c.clientIp)
            }
        }
        return AdminWalletInstanceDto(
            instanceId = instance.instanceId,
            configurationId = instance.configurationId,
            format = instance.format,
            walletName = instance.walletName,
            clientId = instance.clientId,
            clientKeyThumbprint = instance.clientKeyThumbprint,
            flowType = instance.flowType,
            identityId = instance.identityId,
            holderName = instance.holderName,
            cardTitle = instance.cardTitle,
            createdAtEpochSeconds = instance.createdAtEpochSeconds,
            lastIssuedAtEpochSeconds = instance.lastIssuedAtEpochSeconds,
            lastClientIp = instance.lastClientIp,
            clientIps = distinctIps.toList(),
            totalCredentials = creds.size,
            activeCredentials = active,
            revokedCredentials = revoked,
            expiredCredentials = expired,
            revokedAllAtEpochSeconds = instance.revokedAllAtEpochSeconds,
        )
    }

    private fun buildInstanceDetailLocked(
        instance: IssuedWalletInstanceRecord,
        normalizedBaseUrl: String,
        nowEpoch: Long,
    ): AdminWalletInstanceDetailDto {
        val creds = credentialsByInstance[instance.instanceId]
            ?.mapNotNull { credentials[it] }
            .orEmpty()
            .sortedWith(
                compareByDescending<IssuedCredentialRecord> { it.issuedAtEpochSeconds }
                    .thenByDescending { it.isRefresh }
                    .thenBy { it.id }
            )
            .map { it.toAdminDto(normalizedBaseUrl, nowEpoch) }
        return AdminWalletInstanceDetailDto(
            instance = buildInstanceDtoLocked(instance, nowEpoch),
            credentials = creds,
        )
    }

    private fun getOrCreateActiveListLocked(
        profile: IacaRootProfile,
        format: String,
        nowEpoch: Long,
        createdListIds: MutableSet<String>,
    ): MutableStatusListState {
        val maxAllocated = maxOf(1, listCapacity / 2)
        val existing = statusLists.values
            .filter { it.iacaRoot == profile.id && it.credentialFormat == format }
            .sortedBy { it.chunkIndex }
        val active = existing.firstOrNull { it.allocatedIndices.size < maxAllocated }
        if (active != null) {
            return active
        }
        val nextChunk = (existing.maxOfOrNull { it.chunkIndex } ?: -1) + 1
        val listId = "${profile.id}-$format-$nextChunk"
        val created = MutableStatusListState(
            id = listId,
            iacaRoot = profile.id,
            credentialFormat = format,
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

    private fun pickRandomUnusedIndex(state: MutableStatusListState): Int {
        check(state.allocatedIndices.size < state.capacity) {
            "Status list '${state.id}' is completely full"
        }
        repeat(64) {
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

    private fun generateUniqueCredentialIdLocked(): String {
        while (true) {
            val candidate = ByteString(random.nextBytes(12)).toBase64Url()
            if (candidate !in credentials) return candidate
        }
    }

    private suspend fun enforceRetentionLocked(
        nowEpoch: Long,
        protectedInstanceId: String,
    ) {
        if (credentials.size > maxCredentials) {
            val toEvict = credentials.size - maxCredentials
            val ordered = credentials.values
                .filter { it.instanceId != protectedInstanceId }
                .sortedWith(
                    compareBy<IssuedCredentialRecord>(
                        { it.expiresAtEpochSeconds > nowEpoch },
                        { it.issuedAtEpochSeconds },
                        { it.id },
                    )
                )
            var removed = 0
            for (victim in ordered) {
                if (removed >= toEvict) break
                credentials.remove(victim.id)
                credentialsByInstance[victim.instanceId]?.remove(victim.id)
                if (credentialsByInstance[victim.instanceId]?.isEmpty() == true) {
                    credentialsByInstance.remove(victim.instanceId)
                }
                credentialsTable.delete(victim.id)
                removed += 1
            }
        }
        if (instances.size > maxInstances) {
            val toEvict = instances.size - maxInstances
            val ordered = instances.values
                .filter { it.instanceId != protectedInstanceId }
                .sortedWith(
                    compareBy<IssuedWalletInstanceRecord>(
                        { (credentialsByInstance[it.instanceId]?.size ?: 0) > 0 },
                        { it.lastIssuedAtEpochSeconds },
                        { it.instanceId },
                    )
                )
            var removed = 0
            for (victim in ordered) {
                if (removed >= toEvict) break
                val credIds = credentialsByInstance.remove(victim.instanceId).orEmpty()
                for (cid in credIds) {
                    credentials.remove(cid)
                    credentialsTable.delete(cid)
                }
                instances.remove(victim.instanceId)
                instancesTable.delete(victim.instanceId)
                removed += 1
            }
        }
    }

    private suspend fun persistStatusListLocked(state: MutableStatusListState, isNew: Boolean) {
        val bytes = ByteString(json.encodeToString(StatusListRecord.serializer(), state.toRecord()).encodeToByteArray())
        if (isNew) {
            statusListsTable.insert(key = state.id, data = bytes)
        } else {
            statusListsTable.update(key = state.id, data = bytes)
        }
    }

    private suspend fun persistInstanceLocked(record: IssuedWalletInstanceRecord, isNew: Boolean) {
        val bytes = ByteString(json.encodeToString(IssuedWalletInstanceRecord.serializer(), record).encodeToByteArray())
        if (isNew) {
            instancesTable.insert(key = record.instanceId, data = bytes)
        } else {
            instancesTable.update(key = record.instanceId, data = bytes)
        }
    }

    private suspend fun persistCredentialLocked(record: IssuedCredentialRecord, isNew: Boolean) {
        val bytes = ByteString(json.encodeToString(IssuedCredentialRecord.serializer(), record).encodeToByteArray())
        if (isNew) {
            credentialsTable.insert(key = record.id, data = bytes)
        } else {
            credentialsTable.update(key = record.id, data = bytes)
        }
    }

    private fun IssuedCredentialRecord.toAdminDto(
        normalizedBaseUrl: String,
        nowEpoch: Long,
    ): AdminIssuedCredentialDto = AdminIssuedCredentialDto(
        id = id,
        instanceId = instanceId,
        configurationId = configurationId,
        format = format,
        iacaRoot = iacaRoot,
        issuerSigningAlg = issuerSigningAlg,
        useLegacyCoseAlg = useLegacyCoseAlg,
        digestAlg = digestAlg,
        clientIp = clientIp,
        issuedAtEpochSeconds = issuedAtEpochSeconds,
        expiresAtEpochSeconds = expiresAtEpochSeconds,
        isRefresh = isRefresh,
        statusListId = statusListId,
        statusListUri = "$normalizedBaseUrl/status-list/$statusListId",
        statusListIndex = statusListIndex,
        status = classifyCredentialStatus(this, nowEpoch),
        revokedAtEpochSeconds = revokedAtEpochSeconds,
    )

    companion object {
        const val DEFAULT_LIST_CAPACITY = 65_536
        const val DEFAULT_MAX_INSTANCES = 5_000
        const val DEFAULT_MAX_CREDENTIALS = 50_000
        const val FORMAT_MDOC = "mdoc"
        const val FORMAT_SDJWT = "sdjwt"
        const val STATUS_VALID = "valid"
        const val STATUS_REVOKED = "revoked"
        const val STATUS_EXPIRED = "expired"

        private val json = Json { ignoreUnknownKeys = true }

        private val statusListsTableSpec = StorageTableSpec(
            name = "issuer_status_lists",
            supportPartitions = false,
            supportExpiration = false,
        )
        private val instancesTableSpec = StorageTableSpec(
            name = "issuer_wallet_instances",
            supportPartitions = false,
            supportExpiration = false,
        )
        private val credentialsTableSpec = StorageTableSpec(
            name = "issuer_issued_credentials",
            supportPartitions = false,
            supportExpiration = false,
        )

        internal fun classifyCredentialStatus(record: IssuedCredentialRecord, nowEpoch: Long): String = when {
            record.revokedAtEpochSeconds != null -> STATUS_REVOKED
            record.expiresAtEpochSeconds <= nowEpoch -> STATUS_EXPIRED
            else -> STATUS_VALID
        }

        internal fun normalizeFormatKind(rawFormat: String): String = when (rawFormat.lowercase()) {
            FORMAT_MDOC, "mso_mdoc" -> FORMAT_MDOC
            FORMAT_SDJWT, "dc+sd-jwt" -> FORMAT_SDJWT
            else -> throw IllegalArgumentException("Unsupported status-list credential format '$rawFormat'")
        }

        internal fun sanitizeClientIp(raw: String): String {
            val cleaned = raw
                .filter { it.code in 0x21..0x7E }
                .take(64)
            return cleaned.ifEmpty { "unknown" }
        }

        /**
         * Returns zeroed summary rows for every factory in [registry] when issuance tracking is disabled.
         */
        fun emptyTypeSummaries(
            registry: ToolsCredentialFactoryRegistry,
            issuerBaseUrl: String,
        ): List<AdminIssuedCredentialTypeSummaryDto> {
            val normalizedBase = issuerBaseUrl.trimEnd('/')
            return registry.factories.map { factory ->
                AdminIssuedCredentialTypeSummaryDto(
                    configurationId = factory.configurationId,
                    name = factory.name,
                    format = factory.format.formatId,
                    docTypeOrVct = factory.docTypeOrVct,
                    logoUrl = "$normalizedBase/assets/${factory.logoAsset}",
                    instanceCount = 0,
                    totalCredentials = 0,
                    activeCredentials = 0,
                    revokedCredentials = 0,
                    expiredCredentials = 0,
                    lastIssuedAtEpochSeconds = null,
                )
            }
        }

        /**
         * Initializes an [IssuedCredentialStore] backed by [storage].
         */
        suspend fun create(
            storage: Storage,
            clock: Clock = Clock.System,
            random: Random = Crypto.secureRandom,
            maxInstances: Int = DEFAULT_MAX_INSTANCES,
            maxCredentials: Int = DEFAULT_MAX_CREDENTIALS,
            listCapacity: Int = DEFAULT_LIST_CAPACITY,
        ): IssuedCredentialStore {
            require(maxInstances > 0) { "maxInstances must be positive" }
            require(maxCredentials > 0) { "maxCredentials must be positive" }
            require(listCapacity >= 2) { "listCapacity must be at least 2" }

            val statusListsTable = storage.getTable(statusListsTableSpec)
            val instancesTable = storage.getTable(instancesTableSpec)
            val credentialsTable = storage.getTable(credentialsTableSpec)

            val loadedLists = mutableMapOf<String, MutableStatusListState>()
            for ((id, raw) in statusListsTable.enumerateWithData()) {
                val rec = try {
                    json.decodeFromString(StatusListRecord.serializer(), raw.toByteArray().decodeToString())
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    continue
                }
                val allocated = rec.allocatedIndices.toMutableSet()
                val revoked = rec.revokedIndices.toMutableSet()
                allocated.addAll(revoked)
                loadedLists[id] = MutableStatusListState(
                    id = rec.id,
                    iacaRoot = rec.iacaRoot,
                    credentialFormat = rec.credentialFormat,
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

            val loadedInstances = mutableMapOf<String, IssuedWalletInstanceRecord>()
            for ((id, raw) in instancesTable.enumerateWithData()) {
                val rec = try {
                    json.decodeFromString(IssuedWalletInstanceRecord.serializer(), raw.toByteArray().decodeToString())
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    continue
                }
                loadedInstances[id] = rec
            }

            val loadedCreds = mutableMapOf<String, IssuedCredentialRecord>()
            val byInstance = mutableMapOf<String, MutableSet<String>>()
            for ((id, raw) in credentialsTable.enumerateWithData()) {
                val rec = try {
                    json.decodeFromString(IssuedCredentialRecord.serializer(), raw.toByteArray().decodeToString())
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    continue
                }
                loadedCreds[id] = rec
                byInstance.getOrPut(rec.instanceId) { linkedSetOf() }.add(id)
            }

            return IssuedCredentialStore(
                statusListsTable = statusListsTable,
                instancesTable = instancesTable,
                credentialsTable = credentialsTable,
                clock = clock,
                random = random,
                maxInstances = maxInstances,
                maxCredentials = maxCredentials,
                listCapacity = listCapacity,
                statusLists = loadedLists,
                instances = loadedInstances,
                credentials = loadedCreds,
                credentialsByInstance = byInstance,
            )
        }
    }
}
