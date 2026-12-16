@file:OptIn(kotlin.time.ExperimentalTime::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package org.multipaz.tools.server

import io.ktor.http.HttpStatusCode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.bytestring.ByteString
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.Crypto
import org.multipaz.util.Constants
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.security.MessageDigest
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinx.serialization.Serializable

/**
 * Response returned when creating an Annex A relay session.
 */
@Serializable
data class CreateAnnexASessionResponse(
    val sessionId: String,
    val browserToken: String,
    val expiresAtEpochSeconds: Long,
)

/**
 * Response returned to the browser poller when a wallet CBOR payload arrives.
 */
@Serializable
data class AnnexAWalletMessageResponse(
    val step: Int,
    val payloadBase64Url: String,
)

/**
 * Request body sent by the browser to reply to the wallet for a given step.
 */
@Serializable
data class AnnexAReplyRequest(
    val step: Int,
    val payloadBase64Url: String,
)

/**
 * Exception mapping Annex A relay state errors to HTTP status codes.
 */
class AnnexARelayException(
    val status: HttpStatusCode,
    override val message: String,
) : Exception(message)

/**
 * Zero-knowledge HTTP long-polling relay for ISO/IEC 18013-7 Annex A cross-device flows.
 *
 * The server relays opaque CBOR messages (`DeviceEngagementMessage`, `SessionEstablishment`/`SessionData`)
 * between the wallet (`POST /api/annex-a/s/{id}`) and the browser (`GET .../poll`, `POST .../reply`)
 * without holding session keys or decrypting credentials.
 */
class AnnexARelayService(
    private val clock: Clock = Clock.System,
    private val maxSessions: Int = MAX_SESSIONS,
    private val sessionTtl: Duration = SESSION_TTL,
    private val pollTimeout: Duration = POLL_TIMEOUT,
    private val walletWaitTimeout: Duration = WALLET_WAIT_TIMEOUT,
    private val maxTotalBufferedBytes: Long = MAX_TOTAL_BUFFERED_BYTES,
    private val random: Random = Crypto.secureRandom,
) {
    init {
        require(maxSessions > 0) { "maxSessions must be positive" }
        require(maxTotalBufferedBytes > 0) { "maxTotalBufferedBytes must be positive" }
    }

    /**
     * Capacity reservation acquired before reading a wallet POST body so concurrent requests and
     * global buffer limits are enforced prior to buffering payload bytes.
     */
    class WalletPostReservation internal constructor(
        internal val sessionId: String,
        internal val step: Int,
        val maxBodyBytes: Int,
        internal val token: Any,
    )

    private class RelaySession(
        val sessionId: String,
        val browserToken: String,
        val createdAt: Instant,
        var lastActivityAt: Instant,
        var nextWalletStep: Int = 1,
        var queuedMessage: AnnexAWalletMessageResponse? = null,
        var queuedMessageBytes: Int = 0,
        var pendingPoll: CompletableDeferred<AnnexAWalletMessageResponse?>? = null,
        var pendingWalletReply: CompletableDeferred<ByteArray?>? = null,
        var walletPostInFlight: Boolean = false,
        var activeReservationToken: Any? = null,
        var reservedBytes: Int = 0,
        var completed: Boolean = false,
    )

    private data class CreationRateBucket(
        val windowStart: Instant,
        var count: Int,
    )

    private val mutex = Mutex()
    private val sessions = mutableMapOf<String, RelaySession>()
    private val creationBuckets = mutableMapOf<String, CreationRateBucket>()
    private var totalBufferedBytes: Long = 0L

    private fun isExpired(session: RelaySession, now: Instant): Boolean =
        (now - session.createdAt) >= sessionTtl || (now - session.lastActivityAt) >= sessionTtl

    private fun closeSessionSignals(session: RelaySession) {
        session.completed = true
        totalBufferedBytes = (totalBufferedBytes - session.reservedBytes - session.queuedMessageBytes).coerceAtLeast(0L)
        session.reservedBytes = 0
        session.queuedMessageBytes = 0
        session.activeReservationToken = null
        session.walletPostInFlight = false
        session.queuedMessage = null
        session.pendingPoll?.complete(null)
        session.pendingPoll = null
        session.pendingWalletReply?.complete(null)
        session.pendingWalletReply = null
    }

    private fun pruneLocked(now: Instant) {
        val expiredIds = sessions.entries
            .filter { (_, session) -> isExpired(session, now) }
            .map { it.key }
        for (id in expiredIds) {
            sessions.remove(id)?.let { closeSessionSignals(it) }
        }

        val expiredIps = creationBuckets.entries
            .filter { (_, bucket) -> (now - bucket.windowStart) >= CREATION_RATE_WINDOW }
            .map { it.key }
        for (ip in expiredIps) {
            creationBuckets.remove(ip)
        }
        while (creationBuckets.size >= MAX_TRACKED_IPS) {
            val oldestIp = creationBuckets.minByOrNull { it.value.windowStart }?.key ?: break
            creationBuckets.remove(oldestIp)
        }
    }

    private fun authorizeSessionLocked(
        sessionId: String,
        bearerToken: String?,
        now: Instant,
    ): RelaySession {
        pruneLocked(now)
        val session = sessions[sessionId]
            ?: throw AnnexARelayException(HttpStatusCode.NotFound, "Unknown or expired Annex A session")
        if (bearerToken.isNullOrEmpty() || !constantTimeEquals(session.browserToken, bearerToken)) {
            throw AnnexARelayException(HttpStatusCode.Unauthorized, "Invalid or missing session token")
        }
        return session
    }

    /**
     * Creates a new expiring relay session for [clientIp].
     *
     * @throws RateLimitExceededException if per-IP creation limits or [maxSessions] capacity are exceeded.
     */
    suspend fun createSession(clientIp: String): CreateAnnexASessionResponse = mutex.withLock {
        val now = clock.now()
        pruneLocked(now)

        val existingBucket = creationBuckets[clientIp]
        if (existingBucket != null && (now - existingBucket.windowStart) < CREATION_RATE_WINDOW) {
            if (existingBucket.count >= MAX_SESSIONS_PER_MINUTE_PER_IP) {
                val remainingSec = (CREATION_RATE_WINDOW - (now - existingBucket.windowStart)).inWholeSeconds + 1
                throw RateLimitExceededException(
                    "Session creation rate limit exceeded. Try again in $remainingSec seconds."
                )
            }
            existingBucket.count += 1
        } else {
            creationBuckets[clientIp] = CreationRateBucket(windowStart = now, count = 1)
        }

        if (sessions.size >= maxSessions) {
            throw RateLimitExceededException("Relay capacity limit reached. Please try again shortly.")
        }

        var sessionId: String
        do {
            sessionId = ByteString(random.nextBytes(SESSION_ID_BYTES)).toBase64Url()
        } while (sessions.containsKey(sessionId))
        val browserToken = ByteString(random.nextBytes(BROWSER_TOKEN_BYTES)).toBase64Url()

        val session = RelaySession(
            sessionId = sessionId,
            browserToken = browserToken,
            createdAt = now,
            lastActivityAt = now,
        )
        sessions[sessionId] = session
        CreateAnnexASessionResponse(
            sessionId = sessionId,
            browserToken = browserToken,
            expiresAtEpochSeconds = (now + sessionTtl).epochSeconds,
        )
    }

    /**
     * Authorizes a browser reply request for [sessionId] before buffering the request body.
     */
    suspend fun authorizeReplyRequest(
        sessionId: String,
        bearerToken: String?,
    ) {
        mutex.withLock {
            val now = clock.now()
            val session = authorizeSessionLocked(sessionId, bearerToken, now)
            if (session.completed || session.nextWalletStep > 2) {
                throw AnnexARelayException(HttpStatusCode.Conflict, "Annex A session already completed")
            }
        }
    }

    /**
     * Atomically reserves capacity and in-flight ownership for a wallet POST to [sessionId].
     */
    suspend fun reserveWalletPost(sessionId: String): WalletPostReservation = mutex.withLock {
        val now = clock.now()
        pruneLocked(now)
        val session = sessions[sessionId]
            ?: throw AnnexARelayException(HttpStatusCode.NotFound, "Unknown or expired Annex A session")
        if (session.completed || session.nextWalletStep > 2) {
            throw AnnexARelayException(HttpStatusCode.Conflict, "Annex A session already completed")
        }
        if (session.walletPostInFlight || session.pendingWalletReply != null) {
            throw AnnexARelayException(HttpStatusCode.Conflict, "A wallet message is already awaiting reply")
        }
        val step = session.nextWalletStep
        val maxBodyBytes = if (step == 1) MAX_STEP1_BYTES else MAX_STEP2_BYTES
        if (totalBufferedBytes + maxBodyBytes > maxTotalBufferedBytes) {
            throw AnnexARelayException(HttpStatusCode.TooManyRequests, "Relay buffer capacity reached")
        }
        val token = Any()
        totalBufferedBytes += maxBodyBytes
        session.walletPostInFlight = true
        session.activeReservationToken = token
        session.reservedBytes = maxBodyBytes
        WalletPostReservation(
            sessionId = sessionId,
            step = step,
            maxBodyBytes = maxBodyBytes,
            token = token,
        )
    }

    /**
     * Releases an uncommitted [reservation] if body reading or validation failed or was cancelled.
     */
    suspend fun releaseWalletPostReservation(reservation: WalletPostReservation) {
        withContext(NonCancellable) {
            mutex.withLock {
                val session = sessions[reservation.sessionId] ?: return@withLock
                if (session.activeReservationToken === reservation.token) {
                    totalBufferedBytes = (totalBufferedBytes - session.reservedBytes).coerceAtLeast(0L)
                    session.reservedBytes = 0
                    session.activeReservationToken = null
                    session.walletPostInFlight = false
                }
            }
        }
    }

    /**
     * Determines the maximum allowed request body size for an incoming wallet POST to [sessionId].
     */
    suspend fun expectedMaxWalletBodyBytes(sessionId: String): Int = mutex.withLock {
        val now = clock.now()
        pruneLocked(now)
        val session = sessions[sessionId]
            ?: throw AnnexARelayException(HttpStatusCode.NotFound, "Unknown or expired Annex A session")
        if (session.completed || session.nextWalletStep > 2) {
            throw AnnexARelayException(HttpStatusCode.Conflict, "Annex A session already completed")
        }
        if (session.walletPostInFlight || session.pendingWalletReply != null) {
            throw AnnexARelayException(HttpStatusCode.Conflict, "A wallet message is already awaiting reply")
        }
        if (session.nextWalletStep == 1) MAX_STEP1_BYTES else MAX_STEP2_BYTES
    }

    /**
     * Delivers an incoming wallet CBOR message to the browser and awaits the browser's CBOR reply.
     */
    suspend fun handleWalletPost(
        sessionId: String,
        walletPayload: ByteArray,
    ): ByteArray {
        val reservation = reserveWalletPost(sessionId)
        return try {
            completeWalletPost(reservation, walletPayload)
        } finally {
            releaseWalletPostReservation(reservation)
        }
    }

    /**
     * Delivers a buffered wallet CBOR message using a previously acquired [reservation] and awaits
     * the browser's CBOR reply.
     */
    suspend fun completeWalletPost(
        reservation: WalletPostReservation,
        walletPayload: ByteArray,
    ): ByteArray {
        require(walletPayload.isNotEmpty()) { "Wallet request body must not be empty" }
        if (walletPayload.size > reservation.maxBodyBytes) {
            throw AnnexARelayException(HttpStatusCode.PayloadTooLarge, "Request body too large")
        }

        val sessionId = reservation.sessionId
        val step = reservation.step
        val replyDeferred = CompletableDeferred<ByteArray?>()
        val session: RelaySession

        val msg = AnnexAWalletMessageResponse(
            step = step,
            payloadBase64Url = ByteString(walletPayload).toBase64Url(),
        )
        val msgBytes = msg.payloadBase64Url.length

        mutex.withLock {
            val now = clock.now()
            pruneLocked(now)
            session = sessions[sessionId]
                ?: throw AnnexARelayException(HttpStatusCode.NotFound, "Unknown or expired Annex A session")
            if (session.completed || session.nextWalletStep != step) {
                throw AnnexARelayException(HttpStatusCode.Conflict, "Annex A session already completed")
            }
            if (session.activeReservationToken !== reservation.token) {
                throw AnnexARelayException(HttpStatusCode.Conflict, "Annex A wallet reservation expired")
            }
            totalBufferedBytes = (totalBufferedBytes - session.reservedBytes).coerceAtLeast(0L)
            session.reservedBytes = 0
            session.activeReservationToken = null

            if (session.pendingWalletReply != null) {
                throw AnnexARelayException(HttpStatusCode.Conflict, "A wallet message is already awaiting reply")
            }
            session.lastActivityAt = now
            session.pendingWalletReply = replyDeferred

            val waiter = session.pendingPoll
            if (waiter != null && waiter.complete(msg)) {
                session.pendingPoll = null
            } else {
                if (totalBufferedBytes + msgBytes > maxTotalBufferedBytes) {
                    session.pendingWalletReply = null
                    session.walletPostInFlight = false
                    throw AnnexARelayException(HttpStatusCode.TooManyRequests, "Relay buffer capacity reached")
                }
                if (session.queuedMessage != null) {
                    totalBufferedBytes = (totalBufferedBytes - session.queuedMessageBytes).coerceAtLeast(0L)
                }
                session.queuedMessage = msg
                session.queuedMessageBytes = msgBytes
                totalBufferedBytes += msgBytes
            }
        }

        val replyBytes = try {
            withTimeoutOrNull(walletWaitTimeout) {
                replyDeferred.await()
            }
        } catch (e: CancellationException) {
            withContext(NonCancellable) {
                mutex.withLock {
                    sessions.remove(sessionId)?.let { closeSessionSignals(it) }
                }
            }
            throw e
        }

        return mutex.withLock {
            if (session.pendingWalletReply === replyDeferred) {
                session.pendingWalletReply = null
            }
            session.walletPostInFlight = false
            if (replyBytes != null) {
                session.lastActivityAt = clock.now()
                session.nextWalletStep = step + 1
                if (step >= 2) {
                    closeSessionSignals(session)
                    sessions.remove(sessionId)
                }
                replyBytes
            } else if (step == 2) {
                // On step 2 timeout or browser cancellation, return clean SESSION_TERMINATION CBOR
                // so the wallet closes its HTTP exchange gracefully.
                closeSessionSignals(session)
                sessions.remove(sessionId)
                SESSION_TERMINATION_CBOR
            } else {
                closeSessionSignals(session)
                sessions.remove(sessionId)
                throw AnnexARelayException(HttpStatusCode.GatewayTimeout, "Timed out waiting for verifier reply")
            }
        }
    }

    /**
     * Long-polls for the next incoming wallet CBOR message for [sessionId].
     *
     * Returns `null` if [pollTimeout] elapses before a message arrives or if superseded by a newer poll.
     */
    suspend fun pollForWalletMessage(
        sessionId: String,
        bearerToken: String?,
    ): AnnexAWalletMessageResponse? {
        val pollDeferred: CompletableDeferred<AnnexAWalletMessageResponse?>
        val session: RelaySession

        mutex.withLock {
            val now = clock.now()
            session = authorizeSessionLocked(sessionId, bearerToken, now)
            session.lastActivityAt = now

            val queued = session.queuedMessage
            if (queued != null) {
                session.queuedMessage = null
                totalBufferedBytes = (totalBufferedBytes - session.queuedMessageBytes).coerceAtLeast(0L)
                session.queuedMessageBytes = 0
                return queued
            }

            // Supersede any stale poller cleanly with null (HTTP 204)
            session.pendingPoll?.complete(null)
            pollDeferred = CompletableDeferred()
            session.pendingPoll = pollDeferred
        }

        var delivered: AnnexAWalletMessageResponse? = null
        return try {
            delivered = withTimeoutOrNull(pollTimeout) {
                pollDeferred.await()
            }
            delivered
        } finally {
            withContext(NonCancellable) {
                mutex.withLock {
                    if (session.pendingPoll === pollDeferred) {
                        session.pendingPoll = null
                    }
                    if (delivered == null && pollDeferred.isCompleted && !pollDeferred.isCancelled) {
                        val orphaned = pollDeferred.getCompleted()
                        if (orphaned != null && !session.completed && session.queuedMessage == null) {
                            val orphanedBytes = orphaned.payloadBase64Url.length
                            session.queuedMessage = orphaned
                            session.queuedMessageBytes = orphanedBytes
                            totalBufferedBytes += orphanedBytes
                        }
                    }
                }
            }
        }
    }

    /**
     * Submits the browser's CBOR reply for [step] to the waiting wallet HTTP connection.
     */
    suspend fun submitBrowserReply(
        sessionId: String,
        bearerToken: String?,
        step: Int,
        replyPayload: ByteArray,
    ) {
        require(step == 1 || step == 2) { "Invalid Annex A step: $step" }
        val maxAllowed = if (step == 1) MAX_STEP1_REPLY_BYTES else MAX_STEP2_REPLY_BYTES
        if (replyPayload.size > maxAllowed) {
            throw AnnexARelayException(HttpStatusCode.PayloadTooLarge, "Reply body too large")
        }

        mutex.withLock {
            val now = clock.now()
            val session = authorizeSessionLocked(sessionId, bearerToken, now)
            val waiter = session.pendingWalletReply
            if (waiter == null || session.nextWalletStep != step) {
                throw AnnexARelayException(
                    HttpStatusCode.Conflict,
                    "No active wallet request waiting for reply at step $step"
                )
            }
            session.pendingWalletReply = null
            session.lastActivityAt = now
            if (!waiter.complete(replyPayload)) {
                throw AnnexARelayException(HttpStatusCode.Conflict, "Wallet request already completed or timed out")
            }
        }
    }

    /**
     * Decodes a Base64Url reply payload, throwing [IllegalArgumentException] on invalid encoding.
     */
    fun decodeReplyPayload(payloadBase64Url: String): ByteArray {
        val clean = payloadBase64Url.trim()
        require(clean.isNotEmpty()) { "payloadBase64Url must not be empty" }
        return clean.fromBase64Url().toByteArray()
    }

    /**
     * Cancels and removes [sessionId], returning `SESSION_TERMINATION` if a step 2 wallet POST is waiting.
     */
    suspend fun deleteSession(
        sessionId: String,
        bearerToken: String?,
    ) {
        mutex.withLock {
            val now = clock.now()
            val session = authorizeSessionLocked(sessionId, bearerToken, now)
            closeSessionSignals(session)
            sessions.remove(sessionId)
        }
    }

    companion object {
        private const val SESSION_ID_BYTES = 24
        private const val BROWSER_TOKEN_BYTES = 32
        internal const val MAX_SESSIONS = 500
        internal const val MAX_SESSIONS_PER_MINUTE_PER_IP = 20
        private const val MAX_TRACKED_IPS = 10_000

        internal const val MAX_STEP1_BYTES = 256 * 1024
        internal const val MAX_STEP2_BYTES = 4 * 1024 * 1024
        internal const val MAX_STEP1_REPLY_BYTES = 512 * 1024
        internal const val MAX_STEP2_REPLY_BYTES = 64 * 1024
        internal const val MAX_TOTAL_BUFFERED_BYTES = 32L * 1024 * 1024

        internal val SESSION_TTL = 5.minutes
        internal val POLL_TIMEOUT = 20.seconds
        internal val WALLET_WAIT_TIMEOUT = 60.seconds
        private val CREATION_RATE_WINDOW = 1.minutes

        internal val SESSION_TERMINATION_CBOR: ByteArray = Cbor.encode(
            buildCborMap {
                put("status", Constants.SESSION_DATA_STATUS_SESSION_TERMINATION)
            }
        ).toByteArray()

        private fun constantTimeEquals(a: String, b: String): Boolean =
            MessageDigest.isEqual(a.toByteArray(Charsets.UTF_8), b.toByteArray(Charsets.UTF_8))
    }
}
