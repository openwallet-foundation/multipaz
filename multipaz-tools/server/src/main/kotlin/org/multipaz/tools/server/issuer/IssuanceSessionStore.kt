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
import kotlin.time.Instant

/**
 * Serialized state for an OpenID4VCI issuance session (Authorization Code or Pre-authorized).
 *
 * Security bindings enforced across steps:
 * - [walletName] locks the session to the exact registered wallet that authenticated at PAR (or
 *   initial pre-authorized `/token`), and `/credential` validates `key-attestation+jwt` against
 *   that **same** wallet's `keyAttestationCert`.
 * - [clientAttestationJwk] pins the wallet's ephemeral attestation PoP key.
 * - [dpopJwk] pins the wallet's DPoP key across PAR, `/token`, and `/credential`.
 * - [authorizationCodeUsed] and [preAuthorizedCodeUsed] enforce single-use codes.
 * - [txCodeFailedAttempts] locks out pre-authorized codes after [MAX_TX_CODE_ATTEMPTS] failures.
 */
@Serializable
data class IssuanceSession(
    val id: String,
    @SerialName("flow_type") val flowType: String, // "authorization_code" or "pre_authorized"
    @SerialName("configuration_id") val configurationId: String,
    val scope: String,
    @SerialName("client_id") val clientId: String? = null,
    @SerialName("wallet_name") val walletName: String? = null,
    @SerialName("client_attestation_jwk") val clientAttestationJwk: String? = null,
    @SerialName("dpop_jwk") val dpopJwk: String? = null,
    @SerialName("redirect_uri") val redirectUri: String? = null,
    @SerialName("code_challenge_base64_url") val codeChallengeBase64Url: String? = null,
    @SerialName("client_state") val clientState: String? = null,
    @SerialName("identity_id") val identityId: String? = null,
    @SerialName("authorized_at_epoch_seconds") val authorizedAtEpochSeconds: Long? = null,
    @SerialName("authorization_code_used") val authorizationCodeUsed: Boolean = false,
    @SerialName("pre_authorized_code_used") val preAuthorizedCodeUsed: Boolean = false,
    @SerialName("tx_code_numeric") val txCodeNumeric: Boolean? = null,
    @SerialName("tx_code_length") val txCodeLength: Int? = null,
    @SerialName("tx_code_description") val txCodeDescription: String? = null,
    @SerialName("tx_code_hash_base64_url") val txCodeHashBase64Url: String? = null,
    @SerialName("tx_code_failed_attempts") val txCodeFailedAttempts: Int = 0,
    @SerialName("issued_credential_count") val issuedCredentialCount: Long = 0L,
    @SerialName("custom_draft") val customDraft: CredentialClaimsDraft? = null,
    @SerialName("proof_profile_slug") val proofProfileSlug: String? = null,
    @SerialName("proof_policy") val proofPolicy: ProofPolicyDto? = null,
    val revoked: Boolean = false,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long,
) {
    /**
     * Returns `true` only for unredeemed pre-authorized offers created without wallet
     * authentication. Once redeemed via `/token`, a session transitions into the protected active
     * bucket so unauthenticated offer traffic cannot evict refreshable wallet sessions.
     */
    internal val isUnredeemedPreAuthOffer: Boolean
        get() = flowType == FLOW_PRE_AUTHORIZED && !preAuthorizedCodeUsed && walletName == null

    companion object {
        const val FLOW_AUTH_CODE = "authorization_code"
        const val FLOW_PRE_AUTHORIZED = "pre_authorized"
        const val FLOW_MPZPASS = "mpzpass"
        const val MAX_TX_CODE_ATTEMPTS = 5
    }
}

/**
 * SQLite-backed store of active OpenID4VCI [IssuanceSession] records with bounded per-flow
 * counts, total byte caps, and a lightweight in-memory index so creation never performs full-table
 * heap scans and pre-authorized offer floods cannot evict active authenticated PAR sessions.
 */
class IssuanceSessionStore private constructor(
    private val table: StorageTable,
    private val clock: Clock,
    private val random: Random,
    private val maxAuthCodeSessions: Int,
    private val maxPreAuthSessions: Int,
    private val maxAuthCodeTotalBytes: Long,
    private val maxPreAuthTotalBytes: Long,
    private val index: MutableMap<String, SessionMeta>,
) {
    private val mutex = Mutex()

    /**
     * Generates a fresh session ID, persists [builder] with expiration, and returns the saved session.
     *
     * Eviction is strictly isolated per `flowType`: unauthenticated pre-authorized offers can only
     * evict the oldest pre-authorized offers, never active authenticated Authorization Code / PAR
     * sessions.
     */
    suspend fun createSession(builder: (sessionId: String) -> IssuanceSession): IssuanceSession = mutex.withLock {
        val nowEpoch = clock.now().epochSeconds
        pruneExpiredLocked(nowEpoch)
        val id = ByteString(random.nextBytes(18)).toBase64Url()
        val session = builder(id)
        val bytes = ByteString(json.encodeToString(IssuanceSession.serializer(), session).encodeToByteArray())
        enforceBucketCapacityLocked(
            unredeemedPreAuth = session.isUnredeemedPreAuthOffer,
            incomingBytes = bytes.size,
            excludingId = null,
        )
        table.insert(
            key = id,
            data = bytes,
            expiration = Instant.fromEpochSeconds(session.expiresAtEpochSeconds + 30),
        )
        index[id] = SessionMeta(
            expiresAtEpochSeconds = session.expiresAtEpochSeconds,
            sizeBytes = bytes.size,
            unredeemedPreAuth = session.isUnredeemedPreAuthOffer,
        )
        session
    }

    /**
     * Retrieves a non-expired session by [id], or `null` if unknown/expired.
     */
    suspend fun getSession(id: String): IssuanceSession? = mutex.withLock {
        val meta = index[id]
        val nowEpoch = clock.now().epochSeconds
        if (meta != null && meta.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return@withLock null
        }
        val raw = table.get(id) ?: run {
            index.remove(id)
            return@withLock null
        }
        val session = json.decodeFromString(IssuanceSession.serializer(), raw.toByteArray().decodeToString())
        if (session.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return@withLock null
        }
        session
    }

    /**
     * Atomically updates an existing session using [transform], returning the updated value or
     * `null` if the session is missing or expired.
     */
    suspend fun updateSession(
        id: String,
        transform: (IssuanceSession) -> IssuanceSession,
    ): IssuanceSession? = mutex.withLock {
        val nowEpoch = clock.now().epochSeconds
        val meta = index[id]
        if (meta != null && meta.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return@withLock null
        }
        val raw = table.get(id) ?: run {
            index.remove(id)
            return@withLock null
        }
        val current = json.decodeFromString(IssuanceSession.serializer(), raw.toByteArray().decodeToString())
        if (current.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return@withLock null
        }
        val updated = transform(current)
        val bytes = ByteString(json.encodeToString(IssuanceSession.serializer(), updated).encodeToByteArray())
        enforceBucketCapacityLocked(
            unredeemedPreAuth = updated.isUnredeemedPreAuthOffer,
            incomingBytes = bytes.size,
            excludingId = id,
        )
        table.update(
            key = id,
            data = bytes,
            expiration = Instant.fromEpochSeconds(updated.expiresAtEpochSeconds + 30),
        )
        index[id] = SessionMeta(
            expiresAtEpochSeconds = updated.expiresAtEpochSeconds,
            sizeBytes = bytes.size,
            unredeemedPreAuth = updated.isUnredeemedPreAuthOffer,
        )
        updated
    }

    /**
     * Marks an active session as permanently revoked so subsequent `refresh_token` and
     * `/credential` requests fail with a revocation error until the session expires.
     *
     * @return `true` if the session existed and was non-expired, `false` otherwise.
     */
    suspend fun revokeSession(id: String): Boolean = mutex.withLock {
        val nowEpoch = clock.now().epochSeconds
        val meta = index[id]
        if (meta != null && meta.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return@withLock false
        }
        val raw = table.get(id) ?: run {
            index.remove(id)
            return@withLock false
        }
        val current = json.decodeFromString(IssuanceSession.serializer(), raw.toByteArray().decodeToString())
        if (current.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return@withLock false
        }
        if (current.revoked) {
            return@withLock true
        }
        val updated = current.copy(revoked = true)
        val bytes = ByteString(json.encodeToString(IssuanceSession.serializer(), updated).encodeToByteArray())
        table.update(
            key = id,
            data = bytes,
            expiration = Instant.fromEpochSeconds(updated.expiresAtEpochSeconds + 30),
        )
        index[id] = SessionMeta(
            expiresAtEpochSeconds = updated.expiresAtEpochSeconds,
            sizeBytes = bytes.size,
            unredeemedPreAuth = updated.isUnredeemedPreAuthOffer,
        )
        true
    }

    private suspend fun pruneExpiredLocked(nowEpoch: Long) {
        val expiredIds = index.entries
            .filter { it.value.expiresAtEpochSeconds <= nowEpoch }
            .map { it.key }
        for (id in expiredIds) {
            index.remove(id)
            table.delete(id)
        }
    }

    private suspend fun enforceBucketCapacityLocked(
        unredeemedPreAuth: Boolean,
        incomingBytes: Int,
        excludingId: String?,
    ) {
        val maxCount = if (unredeemedPreAuth) {
            maxPreAuthSessions
        } else {
            maxAuthCodeSessions
        }
        val maxBytes = if (unredeemedPreAuth) {
            maxPreAuthTotalBytes
        } else {
            maxAuthCodeTotalBytes
        }
        require(incomingBytes.toLong() <= maxBytes) {
            "Issuance session payload exceeds maximum allowed size"
        }
        val bucketEntries = index.entries
            .filter { it.key != excludingId && it.value.unredeemedPreAuth == unredeemedPreAuth }
            .sortedBy { it.value.expiresAtEpochSeconds }
            .toMutableList()
        var currentCount = bucketEntries.size
        var currentBytes = bucketEntries.sumOf { it.value.sizeBytes.toLong() }
        var idx = 0
        while (idx < bucketEntries.size &&
            (currentCount >= maxCount || currentBytes + incomingBytes > maxBytes)
        ) {
            val victim = bucketEntries[idx++]
            index.remove(victim.key)
            table.delete(victim.key)
            currentCount--
            currentBytes -= victim.value.sizeBytes.toLong()
        }
    }

    private data class SessionMeta(
        val expiresAtEpochSeconds: Long,
        val sizeBytes: Int,
        val unredeemedPreAuth: Boolean,
    )

    companion object {
        const val DEFAULT_MAX_AUTH_CODE_SESSIONS = 2_000
        const val DEFAULT_MAX_PRE_AUTH_SESSIONS = 500
        const val DEFAULT_MAX_AUTH_CODE_TOTAL_BYTES = 64L * 1024L * 1024L
        const val DEFAULT_MAX_PRE_AUTH_TOTAL_BYTES = 48L * 1024L * 1024L

        private val json = Json { ignoreUnknownKeys = false }

        private val tableSpec = StorageTableSpec(
            name = "issuer_sessions",
            supportPartitions = false,
            supportExpiration = true,
        )

        suspend fun create(
            storage: Storage,
            clock: Clock = Clock.System,
            random: Random = Crypto.secureRandom,
            maxAuthCodeSessions: Int = DEFAULT_MAX_AUTH_CODE_SESSIONS,
            maxPreAuthSessions: Int = DEFAULT_MAX_PRE_AUTH_SESSIONS,
            maxAuthCodeTotalBytes: Long = DEFAULT_MAX_AUTH_CODE_TOTAL_BYTES,
            maxPreAuthTotalBytes: Long = DEFAULT_MAX_PRE_AUTH_TOTAL_BYTES,
        ): IssuanceSessionStore {
            val table = storage.getTable(tableSpec)
            val nowEpoch = clock.now().epochSeconds
            val initialIndex = mutableMapOf<String, SessionMeta>()
            for ((id, raw) in table.enumerateWithData()) {
                val session = try {
                    json.decodeFromString(IssuanceSession.serializer(), raw.toByteArray().decodeToString())
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    table.delete(id)
                    continue
                }
                if (session.expiresAtEpochSeconds <= nowEpoch) {
                    table.delete(id)
                } else {
                    initialIndex[id] = SessionMeta(
                        expiresAtEpochSeconds = session.expiresAtEpochSeconds,
                        sizeBytes = raw.size,
                        unredeemedPreAuth = session.isUnredeemedPreAuthOffer,
                    )
                }
            }
            return IssuanceSessionStore(
                table = table,
                clock = clock,
                random = random,
                maxAuthCodeSessions = maxAuthCodeSessions,
                maxPreAuthSessions = maxPreAuthSessions,
                maxAuthCodeTotalBytes = maxAuthCodeTotalBytes,
                maxPreAuthTotalBytes = maxPreAuthTotalBytes,
                index = initialIndex,
            )
        }
    }
}
