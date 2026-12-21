package org.multipaz.issuer.openid4vci

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import org.multipaz.crypto.Crypto
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.toBase64Url
import java.util.concurrent.ConcurrentHashMap
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Serialized state for an OpenID4VCI issuance session (Authorization Code or Pre-Authorized).
 *
 * Security bindings enforced across protocol steps:
 * - [walletId] locks the session to the exact authenticated wallet from PAR (or initial
 *   pre-authorized `/token`), and `/credential` validates `key-attestation+jwt` against that same
 *   wallet identifier.
 * - [clientAttestationJwk] pins the wallet's ephemeral attestation PoP public key.
 * - [dpopJwk] pins the wallet's DPoP public key across PAR, `/token`, and `/credential`.
 * - [authorizationCodeUsed] and [preAuthorizedCodeUsed] enforce single-use codes.
 * - [txCodeFailedAttempts] locks out pre-authorized codes after [MAX_TX_CODE_ATTEMPTS] failures.
 *
 * @property id Unique opaque session identifier.
 * @property flowType Either [FLOW_AUTH_CODE] or [FLOW_PRE_AUTHORIZED].
 * @property configurationId Authorized OpenID4VCI credential configuration identifier.
 * @property scope Authorized OAuth 2.0 scope matching [configurationId].
 * @property clientId OAuth `client_id` bound to the session.
 * @property walletId Stable wallet identifier returned by [WalletTrustVerifier.verifyWalletAttestation].
 * @property walletDisplayName Human-readable wallet display name at authentication time.
 * @property clientAttestationJwk Pinned client attestation `cnf.jwk` JSON string.
 * @property dpopJwk Pinned DPoP public key JWK JSON string.
 * @property redirectUri Pending OAuth `redirect_uri` (cleared after token exchange).
 * @property codeChallengeBase64Url Pending PKCE S256 challenge (cleared after token exchange).
 * @property clientState Pending OAuth `state` parameter (cleared after token exchange).
 * @property authorizedAtEpochSeconds Epoch second when authorization or pre-auth offer creation completed.
 * @property authorizationCodeUsed Whether the single-use authorization code has been exchanged.
 * @property preAuthorizedCodeUsed Whether the single-use pre-authorized code has been exchanged.
 * @property txCodeNumeric Whether the expected `tx_code` is numeric (`true`) or alphanumeric (`false`).
 * @property txCodeLength Expected `tx_code` character length.
 * @property txCodeDescription Human-readable prompt describing the `tx_code`.
 * @property txCodeHashBase64Url Base64url-encoded SHA-256 digest of the expected `tx_code`.
 * @property txCodeFailedAttempts Number of failed `tx_code` verification attempts.
 * @property issuedCredentialCount Total credentials reserved/minted under this session (used for refresh indexing).
 * @property applicationData Opaque host-owned JSON payload carried from approval or offer creation to minting.
 * @property proofProfileSlug Optional scoped proof-profile slug for `/p/{profile}` endpoints.
 * @property proofPolicy Optional validated [ProofPolicy] locked to this session.
 * @property revoked Whether the session has been permanently revoked.
 * @property expiresAtEpochSeconds Epoch second after which the session is considered expired.
 */
@Serializable
data class IssuanceSession(
    val id: String,
    @SerialName("flow_type") val flowType: String,
    @SerialName("configuration_id") val configurationId: String,
    val scope: String,
    @SerialName("client_id") val clientId: String? = null,
    @SerialName("wallet_id") val walletId: String? = null,
    @SerialName("wallet_display_name") val walletDisplayName: String? = null,
    @SerialName("client_attestation_jwk") val clientAttestationJwk: String? = null,
    @SerialName("dpop_jwk") val dpopJwk: String? = null,
    @SerialName("redirect_uri") val redirectUri: String? = null,
    @SerialName("code_challenge_base64_url") val codeChallengeBase64Url: String? = null,
    @SerialName("client_state") val clientState: String? = null,
    @SerialName("authorized_at_epoch_seconds") val authorizedAtEpochSeconds: Long? = null,
    @SerialName("authorization_code_used") val authorizationCodeUsed: Boolean = false,
    @SerialName("pre_authorized_code_used") val preAuthorizedCodeUsed: Boolean = false,
    @SerialName("tx_code_numeric") val txCodeNumeric: Boolean? = null,
    @SerialName("tx_code_length") val txCodeLength: Int? = null,
    @SerialName("tx_code_description") val txCodeDescription: String? = null,
    @SerialName("tx_code_hash_base64_url") val txCodeHashBase64Url: String? = null,
    @SerialName("tx_code_failed_attempts") val txCodeFailedAttempts: Int = 0,
    @SerialName("issued_credential_count") val issuedCredentialCount: Long = 0L,
    @SerialName("application_data") val applicationData: JsonObject? = null,
    @SerialName("proof_profile_slug") val proofProfileSlug: String? = null,
    @SerialName("proof_policy") val proofPolicy: ProofPolicy? = null,
    val revoked: Boolean = false,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long,
) {
    /**
     * Returns `true` only for unredeemed pre-authorized offers created without wallet
     * authentication. Once redeemed via `/token`, a session moves into the protected active
     * bucket so unauthenticated offer floods cannot evict refreshable wallet sessions.
     */
    internal val isUnredeemedPreAuthOffer: Boolean
        get() = flowType == FLOW_PRE_AUTHORIZED && !preAuthorizedCodeUsed && walletId == null

    companion object {
        /** Flow identifier for OAuth 2.0 Authorization Code issuance. */
        const val FLOW_AUTH_CODE = "authorization_code"

        /** Flow identifier for OpenID4VCI Pre-Authorized Code issuance. */
        const val FLOW_PRE_AUTHORIZED = "pre_authorized"

        /** Maximum failed `tx_code` attempts allowed before a pre-authorized code is locked. */
        const val MAX_TX_CODE_ATTEMPTS = 5
    }
}

/**
 * [Storage]-backed store of active OpenID4VCI [IssuanceSession] records with bounded per-flow
 * counts, total byte caps, and an in-memory index so session creation avoids full-table scans and
 * unauthenticated pre-authorized offer floods cannot evict authenticated PAR or active sessions.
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
     * Generates a fresh session ID, persists the result of [builder], and returns the saved session.
     *
     * Eviction is strictly isolated between unredeemed pre-authorized offers and authenticated
     * sessions.
     *
     * @param builder Factory constructing the [IssuanceSession] for the generated session ID.
     * @return Persisted [IssuanceSession].
     * @throws IllegalArgumentException if the serialized session exceeds its bucket byte limit.
     */
    suspend fun createSession(builder: (sessionId: String) -> IssuanceSession): IssuanceSession = mutex.withLock {
        val nowEpoch = clock.now().epochSeconds
        pruneExpiredLocked(nowEpoch)
        val id = ByteString(random.nextBytes(SESSION_ID_BYTES)).toBase64Url()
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
            expiration = Instant.fromEpochSeconds(session.expiresAtEpochSeconds + EXPIRATION_GRACE_SECONDS),
        )
        index[id] = SessionMeta(
            expiresAtEpochSeconds = session.expiresAtEpochSeconds,
            sizeBytes = bytes.size,
            unredeemedPreAuth = session.isUnredeemedPreAuthOffer,
        )
        session
    }

    /**
     * Retrieves a non-expired session by [id], deleting it if expired.
     *
     * @param id Session identifier.
     * @return Matching [IssuanceSession], or `null` if unknown or expired.
     */
    suspend fun getSession(id: String): IssuanceSession? = mutex.withLock {
        loadActiveLocked(id, clock.now().epochSeconds)
    }

    /**
     * Atomically transforms and persists an existing non-expired session under the store mutex.
     *
     * @param id Session identifier.
     * @param transform Pure function producing the updated [IssuanceSession].
     * @return Updated [IssuanceSession], or `null` if unknown or expired.
     * @throws IllegalArgumentException if the updated session exceeds its bucket byte limit.
     */
    suspend fun updateSession(
        id: String,
        transform: (IssuanceSession) -> IssuanceSession,
    ): IssuanceSession? = mutex.withLock {
        val nowEpoch = clock.now().epochSeconds
        val current = loadActiveLocked(id, nowEpoch) ?: return@withLock null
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
            expiration = Instant.fromEpochSeconds(updated.expiresAtEpochSeconds + EXPIRATION_GRACE_SECONDS),
        )
        index[id] = SessionMeta(
            expiresAtEpochSeconds = updated.expiresAtEpochSeconds,
            sizeBytes = bytes.size,
            unredeemedPreAuth = updated.isUnredeemedPreAuthOffer,
        )
        updated
    }

    /**
     * Permanently marks an active session as revoked so subsequent `refresh_token` and
     * `/credential` requests are rejected until the session expires.
     *
     * @param id Session identifier.
     * @return `true` if the session existed and was non-expired, `false` otherwise.
     */
    suspend fun revokeSession(id: String): Boolean = mutex.withLock {
        val nowEpoch = clock.now().epochSeconds
        val current = loadActiveLocked(id, nowEpoch) ?: return@withLock false
        if (current.revoked) {
            return@withLock true
        }
        val updated = current.copy(revoked = true)
        val bytes = ByteString(json.encodeToString(IssuanceSession.serializer(), updated).encodeToByteArray())
        table.update(
            key = id,
            data = bytes,
            expiration = Instant.fromEpochSeconds(updated.expiresAtEpochSeconds + EXPIRATION_GRACE_SECONDS),
        )
        index[id] = SessionMeta(
            expiresAtEpochSeconds = updated.expiresAtEpochSeconds,
            sizeBytes = bytes.size,
            unredeemedPreAuth = updated.isUnredeemedPreAuthOffer,
        )
        true
    }

    private suspend fun loadActiveLocked(id: String, nowEpoch: Long): IssuanceSession? {
        val meta = index[id]
        if (meta != null && meta.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return null
        }
        val raw = table.get(id) ?: run {
            index.remove(id)
            return null
        }
        val session = json.decodeFromString(IssuanceSession.serializer(), raw.toByteArray().decodeToString())
        if (session.expiresAtEpochSeconds <= nowEpoch) {
            index.remove(id)
            table.delete(id)
            return null
        }
        return session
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
        val maxCount = if (unredeemedPreAuth) maxPreAuthSessions else maxAuthCodeSessions
        val maxBytes = if (unredeemedPreAuth) maxPreAuthTotalBytes else maxAuthCodeTotalBytes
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
        /** Default [Storage] table name for persisted issuance sessions. */
        const val DEFAULT_TABLE_NAME = "issuer_sessions"

        /** Default maximum number of authenticated / active sessions. */
        const val DEFAULT_MAX_AUTH_CODE_SESSIONS = 2_000

        /** Default maximum number of unredeemed pre-authorized offer sessions. */
        const val DEFAULT_MAX_PRE_AUTH_SESSIONS = 500

        /** Default maximum total serialized bytes for authenticated / active sessions. */
        const val DEFAULT_MAX_AUTH_CODE_TOTAL_BYTES = 64L * 1024L * 1024L

        /** Default maximum total serialized bytes for unredeemed pre-authorized offer sessions. */
        const val DEFAULT_MAX_PRE_AUTH_TOTAL_BYTES = 48L * 1024L * 1024L

        private const val SESSION_ID_BYTES = 18
        private const val EXPIRATION_GRACE_SECONDS = 30L

        private val json = Json { ignoreUnknownKeys = true }
        private val tableSpecs = ConcurrentHashMap<String, StorageTableSpec>()

        private fun tableSpecFor(tableName: String): StorageTableSpec =
            tableSpecs.computeIfAbsent(tableName) {
                StorageTableSpec(
                    name = it,
                    supportPartitions = false,
                    supportExpiration = true,
                )
            }

        /**
         * Opens or initializes an [IssuanceSessionStore] backed by [storage], pruning expired or
         * unreadable records during startup.
         *
         * @param storage Multipaz [Storage] instance.
         * @param tableName Table name within [storage] (defaults to `"issuer_sessions"`).
         * @param clock Clock source used for expiration checks.
         * @param random Cryptographically secure random source for session ID generation.
         * @param maxAuthCodeSessions Maximum count for authenticated / active sessions.
         * @param maxPreAuthSessions Maximum count for unredeemed pre-authorized offers.
         * @param maxAuthCodeTotalBytes Maximum serialized byte size for authenticated / active sessions.
         * @param maxPreAuthTotalBytes Maximum serialized byte size for unredeemed pre-authorized offers.
         * @return Initialized [IssuanceSessionStore].
         */
        suspend fun create(
            storage: Storage,
            tableName: String = DEFAULT_TABLE_NAME,
            clock: Clock = Clock.System,
            random: Random = Crypto.secureRandom,
            maxAuthCodeSessions: Int = DEFAULT_MAX_AUTH_CODE_SESSIONS,
            maxPreAuthSessions: Int = DEFAULT_MAX_PRE_AUTH_SESSIONS,
            maxAuthCodeTotalBytes: Long = DEFAULT_MAX_AUTH_CODE_TOTAL_BYTES,
            maxPreAuthTotalBytes: Long = DEFAULT_MAX_PRE_AUTH_TOTAL_BYTES,
        ): IssuanceSessionStore {
            val table = storage.getTable(tableSpecFor(tableName))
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
