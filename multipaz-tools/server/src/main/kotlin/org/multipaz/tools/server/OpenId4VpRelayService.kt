@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server

import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.origin
import io.ktor.server.request.contentType
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.put
import io.ktor.server.routing.route
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import java.net.URLDecoder
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

private const val MAX_OPENID4VP_SESSIONS = 1_000
private const val MAX_OPENID4VP_CREATIONS_PER_IP_PER_MINUTE = 60
private const val MAX_OPENID4VP_REQUEST_JWT_CHARS = 64 * 1024
internal const val MAX_OPENID4VP_STAGE_BODY_BYTES = MAX_OPENID4VP_REQUEST_JWT_CHARS + 4096
private const val MAX_OPENID4VP_FORM_BODY_BYTES = 2 * 1024 * 1024
private const val MAX_OPENID4VP_REQUEST_POST_BODY_BYTES = 48 * 1024
private const val MAX_OPENID4VP_WALLET_METADATA_CHARS = 32 * 1024
private const val MAX_OPENID4VP_WALLET_NONCE_CHARS = 512
private const val MAX_OPENID4VP_FORM_PARAMS = 16
private const val MAX_OPENID4VP_FORM_KEY_CHARS = 128
private const val MAX_OPENID4VP_POLL_EVENTS_PER_SESSION = 8
private const val MAX_OPENID4VP_BUFFERED_BYTES = 16 * 1024 * 1024L
private const val MAX_OPENID4VP_TRACKED_IPS = 10_000
private const val MAX_OPENID4VP_ERROR_CODE_CHARS = 64
private const val MAX_OPENID4VP_ERROR_DESC_CHARS = 512

private val COMPACT_JWT_REGEX = Regex("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$")
private val SESSION_ID_REGEX = Regex("^[A-Za-z0-9_-]{16,64}$")
private val ERROR_CODE_REGEX = Regex("^[A-Za-z0-9_.-]{1,64}$")

private val ContentTypeOAuthAuthzReqJwt = ContentType("application", "oauth-authz-req+jwt")

internal const val OPENID4VP_MODE_GET = "get"
internal const val OPENID4VP_MODE_POST = "post"
internal const val OPENID4VP_MODE_BY_VALUE = "by_value"

internal const val OPENID4VP_EVENT_REQUEST_URI_POST = "request_uri_post"
internal const val OPENID4VP_EVENT_DIRECT_POST_RESPONSE = "direct_post_response"

/**
 * Request body for creating a temporary OpenID4VP relay session.
 *
 * @property mode Request passing mode: `"get"` (pre-staged JAR), `"post"` (live `request_uri` POST
 * negotiation), or `"by_value"` (inline `request=` parameter with `response_uri` relay only).
 * @property requestJwt Compact JWS/JWT Authorization Request object when [mode] is `"get"`. Must
 * be `null` for `"post"` and `"by_value"`.
 */
@Serializable
internal data class CreateOpenId4VpSessionRequest(
    val mode: String = OPENID4VP_MODE_GET,
    val requestJwt: String? = null,
)

/**
 * Response returned when creating a temporary OpenID4VP relay session.
 *
 * @property sessionId Random URL-safe session identifier.
 * @property browserToken High-entropy bearer secret required for browser poll/control endpoints.
 * @property expiresAtEpochMs Epoch timestamp (milliseconds) when the session expires.
 */
@Serializable
internal data class CreateOpenId4VpSessionResponse(
    val sessionId: String,
    val browserToken: String,
    val expiresAtEpochMs: Long,
)

/**
 * Event delivered to the browser reader via [GET /api/openid4vp/sessions/{id}/poll].
 *
 * @property eventId Server-generated correlation identifier for this wallet interaction.
 * @property kind Event type: `"request_uri_post"` or `"direct_post_response"`.
 * @property receivedAtEpochMs Epoch timestamp (milliseconds) when the wallet request arrived.
 * @property walletMetadata Raw `wallet_metadata` JSON string when [kind] is `"request_uri_post"`.
 * @property walletNonce Raw `wallet_nonce` string when [kind] is `"request_uri_post"`.
 * @property rawPostParams Strict, duplicate-free form parameter map received from the wallet.
 * @property responseParams Strict, duplicate-free `direct_post` / `direct_post.jwt` form parameters
 * when [kind] is `"direct_post_response"`.
 */
@Serializable
internal data class OpenId4VpWalletEvent(
    val eventId: String,
    val kind: String,
    val receivedAtEpochMs: Long,
    val walletMetadata: String? = null,
    val walletNonce: String? = null,
    val rawPostParams: Map<String, String> = emptyMap(),
    val responseParams: Map<String, String> = emptyMap(),
)

/**
 * Response returned by browser long-poll [GET /api/openid4vp/sessions/{id}/poll].
 *
 * @property timeout `true` when the poll interval elapsed without an incoming wallet event.
 * @property closed `true` when the session was closed or superseded before receiving an event.
 * @property event Next wallet event in FIFO order when available.
 */
@Serializable
internal data class OpenId4VpPollResponse(
    val timeout: Boolean = false,
    val closed: Boolean = false,
    val event: OpenId4VpWalletEvent? = null,
)

@Serializable
internal data class StageOpenId4VpRequestObjectRequest(
    val requestJwt: String,
)

/**
 * Browser reply supplying a signed Request Object (or error) for a pending `"request_uri_post"` event.
 *
 * @property eventId Matching `eventId` from [OpenId4VpWalletEvent].
 * @property requestJwt Freshly signed compact JWS Request Object.
 * @property error OAuth/OpenID4VP error code to return to the wallet when request negotiation fails.
 * @property errorDescription Optional human-readable error description.
 */
@Serializable
internal data class OpenId4VpRespondRequestUriRequest(
    val eventId: String,
    val requestJwt: String? = null,
    val error: String? = null,
    val errorDescription: String? = null,
)

/**
 * In-memory zero-knowledge relay for cross-device OpenID4VP URI scheme sessions (`direct_post` /
 * `direct_post.jwt`).
 *
 * The server holds no reader private keys, no response decryption keys, and no wallet trust roots.
 * It temporarily relays opaque `application/oauth-authz-req+jwt` request objects and
 * `application/x-www-form-urlencoded` wallet submissions (`wallet_metadata`/`wallet_nonce` or
 * encrypted/signed JWE/VP tokens) between mobile wallets and the browser reader session, purging all
 * session state on close or expiration.
 */
internal class OpenId4VpRelayService(
    private val clock: Clock = Clock.System,
    private val sessionTtl: Duration = 5.minutes,
    private val longPollTimeout: Duration = 20.seconds,
    private val requestUriPostTimeout: Duration = 20.seconds,
    private val random: SecureRandom = SecureRandom(),
    private val maxTotalBufferedBytes: Long = MAX_OPENID4VP_BUFFERED_BYTES,
    private val maxFormBodyBytes: Int = MAX_OPENID4VP_FORM_BODY_BYTES,
    private val maxTrackedIps: Int = MAX_OPENID4VP_TRACKED_IPS,
) {
    private val mutex = Mutex()
    private val sessions = mutableMapOf<String, RelaySession>()
    private val ipCreations = mutableMapOf<String, MutableList<Instant>>()
    private val createInFlightReservations = mutableMapOf<Any, Long>()
    private var totalBufferedBytes: Long = 0L

    private class RelaySession(
        val id: String,
        val browserToken: String,
        val mode: String,
        var requestJwt: String?,
        var requestJwtBytes: Long,
        val expiresAt: Instant,
    ) {
        val pendingEvents = ArrayDeque<QueuedEvent>()
        var bufferedEventBytes: Long = 0L
        val inFlightReservations = mutableMapOf<Any, Long>()
        var stagingReservationToken: Any? = null
        var pollWaiter: CompletableDeferred<Boolean>? = null
        val requestObjectWaiters = mutableMapOf<String, CompletableDeferred<RequestObjectReply>>()
        var closed: Boolean = false
    }

    internal data class BufferReservation(
        val sessionId: String?,
        val token: Any,
        val maxBytes: Int,
    )

    private data class QueuedEvent(
        val event: OpenId4VpWalletEvent,
        val byteSize: Long,
    )

    private sealed class RequestObjectReply {
        data class Jwt(val requestJwt: String) : RequestObjectReply()
        data class Error(val error: String, val description: String?) : RequestObjectReply()
        data object SessionClosed : RequestObjectReply()
    }

    internal sealed class CreateSessionReservationResult {
        data class Reserved(val reservation: BufferReservation) : CreateSessionReservationResult()
        data object RateLimited : CreateSessionReservationResult()
        data object TooManySessions : CreateSessionReservationResult()
    }

    internal sealed class CreateSessionResult {
        data class Created(val response: CreateOpenId4VpSessionResponse) : CreateSessionResult()
        data class BadRequest(val error: String, val description: String) : CreateSessionResult()
        data object RateLimited : CreateSessionResult()
        data object TooManySessions : CreateSessionResult()
    }

    internal sealed class StageReservationResult {
        data class Reserved(val reservation: BufferReservation) : StageReservationResult()
        data object Unauthorized : StageReservationResult()
        data object NotFound : StageReservationResult()
        data class Conflict(val description: String) : StageReservationResult()
        data object CapacityExceeded : StageReservationResult()
    }

    internal sealed class StageRequestObjectResult {
        data object Staged : StageRequestObjectResult()
        data class BadRequest(val error: String, val description: String) : StageRequestObjectResult()
        data object Unauthorized : StageRequestObjectResult()
        data object NotFound : StageRequestObjectResult()
        data class Conflict(val description: String) : StageRequestObjectResult()
        data object CapacityExceeded : StageRequestObjectResult()
    }

    internal sealed class WalletGetRequestResult {
        data class Found(val requestJwt: String) : WalletGetRequestResult()
        data class MethodNotAllowed(val allowMethod: String?) : WalletGetRequestResult()
        data object NotFound : WalletGetRequestResult()
    }

    internal sealed class WalletPostRequestReservationResult {
        data class Reserved(val reservation: BufferReservation) : WalletPostRequestReservationResult()
        data class MethodNotAllowed(val allowMethod: String?) : WalletPostRequestReservationResult()
        data object UnsupportedMediaType : WalletPostRequestReservationResult()
        data object NotFound : WalletPostRequestReservationResult()
        data object CapacityExceeded : WalletPostRequestReservationResult()
    }

    internal sealed class WalletPostRequestResult {
        data class Success(val requestJwt: String) : WalletPostRequestResult()
        data class RequestError(val error: String, val description: String?) : WalletPostRequestResult()
        data class BadRequest(val error: String, val description: String) : WalletPostRequestResult()
        data class MethodNotAllowed(val allowMethod: String?) : WalletPostRequestResult()
        data object NotFound : WalletPostRequestResult()
        data object SessionGone : WalletPostRequestResult()
        data object GatewayTimeout : WalletPostRequestResult()
        data object CapacityExceeded : WalletPostRequestResult()
    }

    internal sealed class WalletDirectPostReservationResult {
        data class Reserved(val reservation: BufferReservation) : WalletDirectPostReservationResult()
        data object UnsupportedMediaType : WalletDirectPostReservationResult()
        data object NotFound : WalletDirectPostReservationResult()
        data object CapacityExceeded : WalletDirectPostReservationResult()
    }

    internal sealed class WalletDirectPostResult {
        data object Accepted : WalletDirectPostResult()
        data class BadRequest(val error: String, val description: String) : WalletDirectPostResult()
        data object NotFound : WalletDirectPostResult()
        data object CapacityExceeded : WalletDirectPostResult()
    }

    internal sealed class BrowserPollResult {
        data class Ok(val body: OpenId4VpPollResponse) : BrowserPollResult()
        data object Unauthorized : BrowserPollResult()
        data object NotFound : BrowserPollResult()
    }

    internal sealed class RequestObjectReplyReservationResult {
        data class Reserved(val reservation: BufferReservation) : RequestObjectReplyReservationResult()
        data object Unauthorized : RequestObjectReplyReservationResult()
        data object NotFound : RequestObjectReplyReservationResult()
        data object CapacityExceeded : RequestObjectReplyReservationResult()
    }

    internal sealed class BrowserRequestObjectReplyResult {
        data object Accepted : BrowserRequestObjectReplyResult()
        data class BadRequest(val error: String, val description: String) : BrowserRequestObjectReplyResult()
        data object Unauthorized : BrowserRequestObjectReplyResult()
        data object NotFound : BrowserRequestObjectReplyResult()
    }

    internal sealed class DeleteResult {
        data object Deleted : DeleteResult()
        data object Unauthorized : DeleteResult()
        data object NotFound : DeleteResult()
    }

    suspend fun reserveCreateSession(clientIp: String): CreateSessionReservationResult = mutex.withLock {
        val now = clock.now()
        purgeExpiredLocked(now)

        val oneMinuteAgo = now - 1.minutes
        val ipHistory = ipCreations[clientIp]
        if (ipHistory != null) {
            ipHistory.removeAll { it < oneMinuteAgo }
            if (ipHistory.size >= MAX_OPENID4VP_CREATIONS_PER_IP_PER_MINUTE) {
                return@withLock CreateSessionReservationResult.RateLimited
            }
        }
        if (sessions.size >= MAX_OPENID4VP_SESSIONS ||
            totalBufferedBytes + MAX_OPENID4VP_STAGE_BODY_BYTES > maxTotalBufferedBytes
        ) {
            return@withLock CreateSessionReservationResult.TooManySessions
        }
        val token = Any()
        createInFlightReservations[token] = MAX_OPENID4VP_STAGE_BODY_BYTES.toLong()
        totalBufferedBytes += MAX_OPENID4VP_STAGE_BODY_BYTES.toLong()
        CreateSessionReservationResult.Reserved(
            BufferReservation(
                sessionId = null,
                token = token,
                maxBytes = MAX_OPENID4VP_STAGE_BODY_BYTES,
            )
        )
    }

    suspend fun releaseReservation(reservation: BufferReservation) {
        withContext(NonCancellable) {
            mutex.withLock {
                releaseReservationLocked(reservation)
            }
        }
    }

    private fun releaseReservationLocked(reservation: BufferReservation) {
        val sid = reservation.sessionId
        if (sid == null) {
            val removed = createInFlightReservations.remove(reservation.token) ?: return
            totalBufferedBytes = (totalBufferedBytes - removed).coerceAtLeast(0L)
            return
        }
        val session = sessions[sid] ?: return
        val removed = session.inFlightReservations.remove(reservation.token) ?: return
        if (session.stagingReservationToken === reservation.token) {
            session.stagingReservationToken = null
        }
        totalBufferedBytes = (totalBufferedBytes - removed).coerceAtLeast(0L)
    }

    suspend fun createSession(
        clientIp: String,
        request: CreateOpenId4VpSessionRequest,
    ): CreateSessionResult {
        val reserved = when (val res = reserveCreateSession(clientIp)) {
            is CreateSessionReservationResult.Reserved -> res.reservation
            CreateSessionReservationResult.RateLimited -> return CreateSessionResult.RateLimited
            CreateSessionReservationResult.TooManySessions -> return CreateSessionResult.TooManySessions
        }
        return try {
            completeCreateSession(reserved, clientIp, request)
        } finally {
            releaseReservation(reserved)
        }
    }

    suspend fun completeCreateSession(
        reservation: BufferReservation,
        clientIp: String,
        request: CreateOpenId4VpSessionRequest,
    ): CreateSessionResult {
        var normalizedJwt: String? = null
        when (request.mode) {
            OPENID4VP_MODE_GET -> {
                if (request.requestJwt != null) {
                    val (validated, bad) = validateCompactRequestJwt(request.requestJwt)
                    if (bad != null) return bad
                    normalizedJwt = validated
                }
            }
            OPENID4VP_MODE_POST, OPENID4VP_MODE_BY_VALUE -> {
                if (request.requestJwt != null) {
                    return CreateSessionResult.BadRequest(
                        error = "invalid_request",
                        description = "'requestJwt' must be omitted when mode is '${request.mode}'",
                    )
                }
            }
            else -> {
                return CreateSessionResult.BadRequest(
                    error = "invalid_request",
                    description = "Unsupported mode '${request.mode}'; expected 'get', 'post', or 'by_value'",
                )
            }
        }

        val jwtByteSize = normalizedJwt?.toByteArray(Charsets.UTF_8)?.size?.toLong() ?: 0L

        return mutex.withLock {
            val now = clock.now()
            purgeExpiredLocked(now)
            releaseReservationLocked(reservation)

            val oneMinuteAgo = now - 1.minutes
            val existingHistory = ipCreations[clientIp]
            if (existingHistory != null) {
                existingHistory.removeAll { it < oneMinuteAgo }
                if (existingHistory.size >= MAX_OPENID4VP_CREATIONS_PER_IP_PER_MINUTE) {
                    return@withLock CreateSessionResult.RateLimited
                }
            }

            if (sessions.size >= MAX_OPENID4VP_SESSIONS ||
                totalBufferedBytes + jwtByteSize > maxTotalBufferedBytes
            ) {
                return@withLock CreateSessionResult.TooManySessions
            }

            if (existingHistory == null) {
                evictOldestIpBucketLocked(maxSize = maxTrackedIps - 1)
            }
            val ipHistory = existingHistory ?: mutableListOf<Instant>().also { ipCreations[clientIp] = it }

            var id: String
            do {
                id = generateToken(18)
            } while (sessions.containsKey(id))
            val browserToken = generateToken(24)
            val expiresAt = now + sessionTtl
            val session = RelaySession(
                id = id,
                browserToken = browserToken,
                mode = request.mode,
                requestJwt = normalizedJwt,
                requestJwtBytes = jwtByteSize,
                expiresAt = expiresAt,
            )
            sessions[id] = session
            totalBufferedBytes += jwtByteSize
            ipHistory.add(now)

            CreateSessionResult.Created(
                CreateOpenId4VpSessionResponse(
                    sessionId = id,
                    browserToken = browserToken,
                    expiresAtEpochMs = expiresAt.toEpochMilliseconds(),
                )
            )
        }
    }

    suspend fun reserveStageRequestObject(
        sessionId: String,
        bearerToken: String,
    ): StageReservationResult {
        if (!SESSION_ID_REGEX.matches(sessionId)) {
            return StageReservationResult.NotFound
        }
        return mutex.withLock {
            val now = clock.now()
            purgeExpiredLocked(now)
            val session = sessions[sessionId] ?: return@withLock StageReservationResult.NotFound
            if (!constantTimeEquals(session.browserToken, bearerToken)) {
                return@withLock StageReservationResult.Unauthorized
            }
            if (session.mode != OPENID4VP_MODE_GET) {
                return@withLock StageReservationResult.Conflict(
                    "Staging a static Request Object is only supported for mode 'get'"
                )
            }
            if (session.requestJwt != null || session.stagingReservationToken != null) {
                return@withLock StageReservationResult.Conflict(
                    "Request Object has already been staged for this session"
                )
            }
            if (totalBufferedBytes + MAX_OPENID4VP_STAGE_BODY_BYTES > maxTotalBufferedBytes) {
                return@withLock StageReservationResult.CapacityExceeded
            }
            val token = Any()
            session.stagingReservationToken = token
            session.inFlightReservations[token] = MAX_OPENID4VP_STAGE_BODY_BYTES.toLong()
            totalBufferedBytes += MAX_OPENID4VP_STAGE_BODY_BYTES.toLong()
            StageReservationResult.Reserved(
                BufferReservation(
                    sessionId = sessionId,
                    token = token,
                    maxBytes = MAX_OPENID4VP_STAGE_BODY_BYTES,
                )
            )
        }
    }

    suspend fun stageRequestObject(
        sessionId: String,
        bearerToken: String,
        rawRequestJwt: String,
    ): StageRequestObjectResult {
        val reservation = when (val res = reserveStageRequestObject(sessionId, bearerToken)) {
            is StageReservationResult.Reserved -> res.reservation
            StageReservationResult.Unauthorized -> return StageRequestObjectResult.Unauthorized
            StageReservationResult.NotFound -> return StageRequestObjectResult.NotFound
            is StageReservationResult.Conflict -> return StageRequestObjectResult.Conflict(res.description)
            StageReservationResult.CapacityExceeded -> return StageRequestObjectResult.CapacityExceeded
        }
        return try {
            completeStageRequestObject(reservation, rawRequestJwt)
        } finally {
            releaseReservation(reservation)
        }
    }

    suspend fun completeStageRequestObject(
        reservation: BufferReservation,
        rawRequestJwt: String,
    ): StageRequestObjectResult {
        val sessionId = reservation.sessionId ?: return StageRequestObjectResult.NotFound
        val (validatedJwt, bad) = validateCompactRequestJwt(rawRequestJwt)
        if (bad != null || validatedJwt == null) {
            return StageRequestObjectResult.BadRequest(
                error = bad?.error ?: "invalid_request",
                description = bad?.description ?: "Invalid compact JWT/JWS",
            )
        }
        val jwtByteSize = validatedJwt.toByteArray(Charsets.UTF_8).size.toLong()
        return mutex.withLock {
            val now = clock.now()
            purgeExpiredLocked(now)
            val session = sessions[sessionId] ?: return@withLock StageRequestObjectResult.NotFound
            releaseReservationLocked(reservation)
            if (session.closed || session.mode != OPENID4VP_MODE_GET || session.requestJwt != null) {
                return@withLock StageRequestObjectResult.Conflict(
                    "Request Object has already been staged or session is closed"
                )
            }
            if (totalBufferedBytes + jwtByteSize > maxTotalBufferedBytes) {
                return@withLock StageRequestObjectResult.CapacityExceeded
            }
            session.requestJwt = validatedJwt
            session.requestJwtBytes = jwtByteSize
            totalBufferedBytes += jwtByteSize
            StageRequestObjectResult.Staged
        }
    }

    suspend fun getRequestObject(sessionId: String): WalletGetRequestResult {
        if (!SESSION_ID_REGEX.matches(sessionId)) {
            return WalletGetRequestResult.NotFound
        }
        return mutex.withLock {
            val now = clock.now()
            purgeExpiredLocked(now)
            val session = sessions[sessionId] ?: return@withLock WalletGetRequestResult.NotFound
            when (session.mode) {
                OPENID4VP_MODE_GET -> {
                    val jwt = session.requestJwt ?: return@withLock WalletGetRequestResult.NotFound
                    WalletGetRequestResult.Found(jwt)
                }
                OPENID4VP_MODE_POST -> WalletGetRequestResult.MethodNotAllowed(allowMethod = "POST")
                else -> WalletGetRequestResult.MethodNotAllowed(allowMethod = null)
            }
        }
    }

    suspend fun reserveWalletPostRequest(
        sessionId: String,
        isFormUrlEncoded: Boolean,
    ): WalletPostRequestReservationResult {
        if (!SESSION_ID_REGEX.matches(sessionId)) {
            return WalletPostRequestReservationResult.NotFound
        }
        return mutex.withLock {
            val now = clock.now()
            purgeExpiredLocked(now)
            val session = sessions[sessionId] ?: return@withLock WalletPostRequestReservationResult.NotFound
            when (session.mode) {
                OPENID4VP_MODE_GET -> return@withLock WalletPostRequestReservationResult.MethodNotAllowed(allowMethod = "GET")
                OPENID4VP_MODE_BY_VALUE -> return@withLock WalletPostRequestReservationResult.MethodNotAllowed(allowMethod = null)
            }
            if (!isFormUrlEncoded) {
                return@withLock WalletPostRequestReservationResult.UnsupportedMediaType
            }
            if (session.pendingEvents.size + session.inFlightReservations.size >= MAX_OPENID4VP_POLL_EVENTS_PER_SESSION ||
                session.requestObjectWaiters.size >= MAX_OPENID4VP_POLL_EVENTS_PER_SESSION ||
                totalBufferedBytes + MAX_OPENID4VP_REQUEST_POST_BODY_BYTES > maxTotalBufferedBytes
            ) {
                return@withLock WalletPostRequestReservationResult.CapacityExceeded
            }
            val token = Any()
            session.inFlightReservations[token] = MAX_OPENID4VP_REQUEST_POST_BODY_BYTES.toLong()
            totalBufferedBytes += MAX_OPENID4VP_REQUEST_POST_BODY_BYTES.toLong()
            WalletPostRequestReservationResult.Reserved(
                BufferReservation(
                    sessionId = sessionId,
                    token = token,
                    maxBytes = MAX_OPENID4VP_REQUEST_POST_BODY_BYTES,
                )
            )
        }
    }

    suspend fun postRequestObjectParams(
        sessionId: String,
        params: Map<String, String>,
    ): WalletPostRequestResult {
        val reservation = when (val res = reserveWalletPostRequest(sessionId, isFormUrlEncoded = true)) {
            is WalletPostRequestReservationResult.Reserved -> res.reservation
            is WalletPostRequestReservationResult.MethodNotAllowed ->
                return WalletPostRequestResult.MethodNotAllowed(res.allowMethod)
            WalletPostRequestReservationResult.UnsupportedMediaType ->
                return WalletPostRequestResult.BadRequest("unsupported_media_type", "Expected application/x-www-form-urlencoded")
            WalletPostRequestReservationResult.NotFound -> return WalletPostRequestResult.NotFound
            WalletPostRequestReservationResult.CapacityExceeded -> return WalletPostRequestResult.CapacityExceeded
        }
        return try {
            completePostRequestObjectParams(reservation, params)
        } finally {
            releaseReservation(reservation)
        }
    }

    suspend fun completePostRequestObjectParams(
        reservation: BufferReservation,
        params: Map<String, String>,
    ): WalletPostRequestResult {
        val sessionId = reservation.sessionId ?: return WalletPostRequestResult.NotFound
        val walletMetadata = params["wallet_metadata"]
        if (walletMetadata != null && walletMetadata.length > MAX_OPENID4VP_WALLET_METADATA_CHARS) {
            return WalletPostRequestResult.BadRequest(
                error = "invalid_wallet_metadata",
                description = "wallet_metadata exceeds maximum allowed length",
            )
        }
        val walletNonce = params["wallet_nonce"]
        if (walletNonce != null && walletNonce.length > MAX_OPENID4VP_WALLET_NONCE_CHARS) {
            return WalletPostRequestResult.BadRequest(
                error = "invalid_request",
                description = "wallet_nonce exceeds maximum allowed length",
            )
        }

        val eventId = generateToken(12)
        val replyDeferred = CompletableDeferred<RequestObjectReply>()
        val eventBytes = estimateParamMapBytes(params)

        val enqueueStatus = mutex.withLock {
            val now = clock.now()
            purgeExpiredLocked(now)
            val session = sessions[sessionId] ?: return@withLock null
            releaseReservationLocked(reservation)
            if (session.closed) {
                return@withLock null
            }
            when (session.mode) {
                OPENID4VP_MODE_GET -> return@withLock WalletPostRequestResult.MethodNotAllowed(allowMethod = "GET")
                OPENID4VP_MODE_BY_VALUE -> return@withLock WalletPostRequestResult.MethodNotAllowed(allowMethod = null)
            }
            if (session.pendingEvents.size >= MAX_OPENID4VP_POLL_EVENTS_PER_SESSION ||
                session.requestObjectWaiters.size >= MAX_OPENID4VP_POLL_EVENTS_PER_SESSION ||
                totalBufferedBytes + eventBytes > maxTotalBufferedBytes
            ) {
                return@withLock WalletPostRequestResult.CapacityExceeded
            }

            val event = OpenId4VpWalletEvent(
                eventId = eventId,
                kind = OPENID4VP_EVENT_REQUEST_URI_POST,
                receivedAtEpochMs = now.toEpochMilliseconds(),
                walletMetadata = walletMetadata,
                walletNonce = walletNonce,
                rawPostParams = params,
            )
            session.requestObjectWaiters[eventId] = replyDeferred
            enqueueEventLocked(session, QueuedEvent(event, eventBytes))
            WalletPostRequestResult.Success("") // Sentinel indicating queued
        }

        when (enqueueStatus) {
            null -> return WalletPostRequestResult.NotFound
            is WalletPostRequestResult.MethodNotAllowed -> return enqueueStatus
            WalletPostRequestResult.CapacityExceeded -> return WalletPostRequestResult.CapacityExceeded
            else -> {}
        }

        val reply = try {
            withTimeoutOrNull(requestUriPostTimeout) {
                replyDeferred.await()
            }
        } finally {
            withContext(NonCancellable) {
                mutex.withLock {
                    val session = sessions[sessionId]
                    if (session != null) {
                        session.requestObjectWaiters.remove(eventId)
                        if (!replyDeferred.isCompleted) {
                            removePendingEventLocked(session, eventId)
                        }
                    }
                }
            }
        }

        return when (reply) {
            null -> WalletPostRequestResult.GatewayTimeout
            is RequestObjectReply.Jwt -> WalletPostRequestResult.Success(reply.requestJwt)
            is RequestObjectReply.Error -> WalletPostRequestResult.RequestError(reply.error, reply.description)
            RequestObjectReply.SessionClosed -> WalletPostRequestResult.SessionGone
        }
    }

    suspend fun reserveWalletDirectPost(
        sessionId: String,
        isFormUrlEncoded: Boolean,
    ): WalletDirectPostReservationResult {
        if (!SESSION_ID_REGEX.matches(sessionId)) {
            return WalletDirectPostReservationResult.NotFound
        }
        return mutex.withLock {
            val now = clock.now()
            purgeExpiredLocked(now)
            val session = sessions[sessionId] ?: return@withLock WalletDirectPostReservationResult.NotFound
            if (!isFormUrlEncoded) {
                return@withLock WalletDirectPostReservationResult.UnsupportedMediaType
            }
            if (session.pendingEvents.size + session.inFlightReservations.size >= MAX_OPENID4VP_POLL_EVENTS_PER_SESSION ||
                totalBufferedBytes + maxFormBodyBytes > maxTotalBufferedBytes
            ) {
                return@withLock WalletDirectPostReservationResult.CapacityExceeded
            }
            val token = Any()
            session.inFlightReservations[token] = maxFormBodyBytes.toLong()
            totalBufferedBytes += maxFormBodyBytes.toLong()
            WalletDirectPostReservationResult.Reserved(
                BufferReservation(
                    sessionId = sessionId,
                    token = token,
                    maxBytes = maxFormBodyBytes,
                )
            )
        }
    }

    suspend fun postWalletResponse(
        sessionId: String,
        params: Map<String, String>,
    ): WalletDirectPostResult {
        val reservation = when (val res = reserveWalletDirectPost(sessionId, isFormUrlEncoded = true)) {
            is WalletDirectPostReservationResult.Reserved -> res.reservation
            WalletDirectPostReservationResult.UnsupportedMediaType ->
                return WalletDirectPostResult.BadRequest("unsupported_media_type", "Expected application/x-www-form-urlencoded")
            WalletDirectPostReservationResult.NotFound -> return WalletDirectPostResult.NotFound
            WalletDirectPostReservationResult.CapacityExceeded -> return WalletDirectPostResult.CapacityExceeded
        }
        return try {
            completePostWalletResponse(reservation, params)
        } finally {
            releaseReservation(reservation)
        }
    }

    suspend fun completePostWalletResponse(
        reservation: BufferReservation,
        params: Map<String, String>,
    ): WalletDirectPostResult {
        val sessionId = reservation.sessionId ?: return WalletDirectPostResult.NotFound
        val hasRecognizedPayload = params.containsKey("response") ||
            params.containsKey("vp_token") ||
            params.containsKey("error")
        if (!hasRecognizedPayload) {
            return WalletDirectPostResult.BadRequest(
                error = "invalid_request",
                description = "Expected 'response', 'vp_token', or 'error' in direct_post form body",
            )
        }

        val eventId = generateToken(12)
        val eventBytes = estimateParamMapBytes(params)

        return mutex.withLock {
            val now = clock.now()
            purgeExpiredLocked(now)
            val session = sessions[sessionId] ?: return@withLock WalletDirectPostResult.NotFound
            releaseReservationLocked(reservation)
            if (session.closed) {
                return@withLock WalletDirectPostResult.NotFound
            }
            if (session.pendingEvents.size >= MAX_OPENID4VP_POLL_EVENTS_PER_SESSION ||
                totalBufferedBytes + eventBytes > maxTotalBufferedBytes
            ) {
                return@withLock WalletDirectPostResult.CapacityExceeded
            }

            val event = OpenId4VpWalletEvent(
                eventId = eventId,
                kind = OPENID4VP_EVENT_DIRECT_POST_RESPONSE,
                receivedAtEpochMs = now.toEpochMilliseconds(),
                responseParams = params,
            )
            enqueueEventLocked(session, QueuedEvent(event, eventBytes))
            WalletDirectPostResult.Accepted
        }
    }

    suspend fun pollSession(
        sessionId: String,
        bearerToken: String,
    ): BrowserPollResult {
        if (!SESSION_ID_REGEX.matches(sessionId)) {
            return BrowserPollResult.NotFound
        }

        val deadline = clock.now() + longPollTimeout
        while (true) {
            var localWaiter: CompletableDeferred<Boolean>? = null
            val immediate = mutex.withLock {
                val now = clock.now()
                purgeExpiredLocked(now)
                val session = sessions[sessionId] ?: return@withLock BrowserPollResult.NotFound
                if (!constantTimeEquals(session.browserToken, bearerToken)) {
                    return@withLock BrowserPollResult.Unauthorized
                }
                if (session.pendingEvents.isNotEmpty()) {
                    val popped = popEventLocked(session)
                    return@withLock BrowserPollResult.Ok(
                        OpenId4VpPollResponse(event = popped.event)
                    )
                }
                if (session.closed) {
                    return@withLock BrowserPollResult.Ok(OpenId4VpPollResponse(closed = true))
                }
                if (now >= deadline) {
                    return@withLock BrowserPollResult.Ok(OpenId4VpPollResponse(timeout = true))
                }
                // Supersede any stale concurrent poller cleanly without throwing CancellationException.
                session.pollWaiter?.complete(false)
                val waiter = CompletableDeferred<Boolean>()
                session.pollWaiter = waiter
                localWaiter = waiter
                null
            }
            if (immediate != null) {
                return immediate
            }

            val waiter = localWaiter ?: return BrowserPollResult.NotFound
            val remaining = (deadline - clock.now()).coerceAtLeast(Duration.ZERO)
            val wokeSignal = try {
                withTimeoutOrNull(remaining) {
                    waiter.await()
                }
            } finally {
                withContext(NonCancellable) {
                    mutex.withLock {
                        val session = sessions[sessionId]
                        if (session != null && session.pollWaiter === waiter) {
                            session.pollWaiter = null
                        }
                    }
                }
            }
            if (wokeSignal == false) {
                return BrowserPollResult.Ok(OpenId4VpPollResponse(closed = true))
            }
            // If wokeSignal == null (timeout) or true (event/close), re-acquire lock to check state.
        }
    }

    suspend fun reserveRequestObjectReply(
        sessionId: String,
        bearerToken: String,
    ): RequestObjectReplyReservationResult {
        if (!SESSION_ID_REGEX.matches(sessionId)) {
            return RequestObjectReplyReservationResult.NotFound
        }
        return mutex.withLock {
            val now = clock.now()
            purgeExpiredLocked(now)
            val session = sessions[sessionId] ?: return@withLock RequestObjectReplyReservationResult.NotFound
            if (!constantTimeEquals(session.browserToken, bearerToken)) {
                return@withLock RequestObjectReplyReservationResult.Unauthorized
            }
            if (session.requestObjectWaiters.isEmpty()) {
                return@withLock RequestObjectReplyReservationResult.NotFound
            }
            if (totalBufferedBytes + MAX_OPENID4VP_STAGE_BODY_BYTES > maxTotalBufferedBytes) {
                return@withLock RequestObjectReplyReservationResult.CapacityExceeded
            }
            val token = Any()
            session.inFlightReservations[token] = MAX_OPENID4VP_STAGE_BODY_BYTES.toLong()
            totalBufferedBytes += MAX_OPENID4VP_STAGE_BODY_BYTES.toLong()
            RequestObjectReplyReservationResult.Reserved(
                BufferReservation(
                    sessionId = sessionId,
                    token = token,
                    maxBytes = MAX_OPENID4VP_STAGE_BODY_BYTES,
                )
            )
        }
    }

    suspend fun deliverRequestObjectReply(
        sessionId: String,
        bearerToken: String,
        request: OpenId4VpRespondRequestUriRequest,
    ): BrowserRequestObjectReplyResult {
        val reservation = when (val res = reserveRequestObjectReply(sessionId, bearerToken)) {
            is RequestObjectReplyReservationResult.Reserved -> res.reservation
            RequestObjectReplyReservationResult.Unauthorized -> return BrowserRequestObjectReplyResult.Unauthorized
            RequestObjectReplyReservationResult.NotFound -> return BrowserRequestObjectReplyResult.NotFound
            RequestObjectReplyReservationResult.CapacityExceeded ->
                return BrowserRequestObjectReplyResult.BadRequest("server_busy", "Maximum relay buffer capacity reached")
        }
        return try {
            completeRequestObjectReply(reservation, request)
        } finally {
            releaseReservation(reservation)
        }
    }

    suspend fun completeRequestObjectReply(
        reservation: BufferReservation,
        request: OpenId4VpRespondRequestUriRequest,
    ): BrowserRequestObjectReplyResult {
        val sessionId = reservation.sessionId ?: return BrowserRequestObjectReplyResult.NotFound

        val reply: RequestObjectReply = when {
            request.requestJwt != null && request.error != null -> {
                return BrowserRequestObjectReplyResult.BadRequest(
                    error = "invalid_request",
                    description = "Specify either 'requestJwt' or 'error', not both",
                )
            }
            request.requestJwt != null -> {
                val (validatedJwt, bad) = validateCompactRequestJwt(request.requestJwt)
                if (bad != null || validatedJwt == null) {
                    return BrowserRequestObjectReplyResult.BadRequest(
                        error = bad?.error ?: "invalid_request",
                        description = bad?.description ?: "Invalid compact JWT/JWS",
                    )
                }
                RequestObjectReply.Jwt(validatedJwt)
            }
            request.error != null -> {
                val code = request.error.trim()
                if (!ERROR_CODE_REGEX.matches(code)) {
                    return BrowserRequestObjectReplyResult.BadRequest(
                        error = "invalid_request",
                        description = "'error' must be a short ASCII error code",
                    )
                }
                val desc = request.errorDescription?.trim()?.take(MAX_OPENID4VP_ERROR_DESC_CHARS)
                RequestObjectReply.Error(code, desc)
            }
            else -> {
                return BrowserRequestObjectReplyResult.BadRequest(
                    error = "invalid_request",
                    description = "Either 'requestJwt' or 'error' is required",
                )
            }
        }

        return mutex.withLock {
            val now = clock.now()
            purgeExpiredLocked(now)
            val session = sessions[sessionId] ?: return@withLock BrowserRequestObjectReplyResult.NotFound
            releaseReservationLocked(reservation)
            if (session.closed) {
                return@withLock BrowserRequestObjectReplyResult.NotFound
            }
            val waiter = session.requestObjectWaiters.remove(request.eventId)
                ?: return@withLock BrowserRequestObjectReplyResult.NotFound
            waiter.complete(reply)
            BrowserRequestObjectReplyResult.Accepted
        }
    }

    suspend fun deleteSession(
        sessionId: String,
        bearerToken: String,
    ): DeleteResult {
        if (!SESSION_ID_REGEX.matches(sessionId)) {
            return DeleteResult.NotFound
        }
        return mutex.withLock {
            val now = clock.now()
            purgeExpiredLocked(now)
            val session = sessions[sessionId] ?: return@withLock DeleteResult.NotFound
            if (!constantTimeEquals(session.browserToken, bearerToken)) {
                return@withLock DeleteResult.Unauthorized
            }
            sessions.remove(sessionId)
            closeSessionLocked(session)
            DeleteResult.Deleted
        }
    }

    internal suspend fun activeSessionCount(): Int = mutex.withLock {
        purgeExpiredLocked(clock.now())
        sessions.size
    }

    private fun enqueueEventLocked(session: RelaySession, queuedEvent: QueuedEvent) {
        session.pendingEvents.addLast(queuedEvent)
        session.bufferedEventBytes += queuedEvent.byteSize
        totalBufferedBytes += queuedEvent.byteSize
        session.pollWaiter?.let { waiter ->
            session.pollWaiter = null
            waiter.complete(true)
        }
    }

    private fun removePendingEventLocked(session: RelaySession, eventId: String) {
        val iterator = session.pendingEvents.iterator()
        while (iterator.hasNext()) {
            val item = iterator.next()
            if (item.event.eventId == eventId) {
                iterator.remove()
                session.bufferedEventBytes = (session.bufferedEventBytes - item.byteSize).coerceAtLeast(0L)
                totalBufferedBytes = (totalBufferedBytes - item.byteSize).coerceAtLeast(0L)
                break
            }
        }
    }

    private fun popEventLocked(session: RelaySession): QueuedEvent {
        val popped = session.pendingEvents.removeFirst()
        session.bufferedEventBytes = (session.bufferedEventBytes - popped.byteSize).coerceAtLeast(0L)
        totalBufferedBytes = (totalBufferedBytes - popped.byteSize).coerceAtLeast(0L)
        return popped
    }

    private fun purgeExpiredLocked(now: Instant) {
        val expiredKeys = sessions.entries
            .filter { it.value.expiresAt <= now }
            .map { it.key }
        for (key in expiredKeys) {
            val session = sessions.remove(key) ?: continue
            closeSessionLocked(session)
        }
        val oneMinuteAgo = now - 1.minutes
        val staleIps = ipCreations.entries
            .filter { entry ->
                entry.value.removeAll { it < oneMinuteAgo }
                entry.value.isEmpty()
            }
            .map { it.key }
        for (ip in staleIps) {
            ipCreations.remove(ip)
        }
        evictOldestIpBucketLocked(maxSize = maxTrackedIps)
    }

    private fun evictOldestIpBucketLocked(maxSize: Int) {
        val target = maxSize.coerceAtLeast(0)
        while (ipCreations.size > target) {
            val oldestIp = ipCreations.minByOrNull { entry ->
                entry.value.maxOrNull() ?: Instant.DISTANT_PAST
            }?.key ?: break
            ipCreations.remove(oldestIp)
        }
    }

    private fun closeSessionLocked(session: RelaySession) {
        if (session.closed) return
        session.closed = true
        val inFlightSum = session.inFlightReservations.values.sum()
        totalBufferedBytes = (totalBufferedBytes - session.requestJwtBytes - session.bufferedEventBytes - inFlightSum)
            .coerceAtLeast(0L)
        session.inFlightReservations.clear()
        session.stagingReservationToken = null
        session.bufferedEventBytes = 0L
        session.pendingEvents.clear()
        session.pollWaiter?.complete(false)
        session.pollWaiter = null
        session.requestObjectWaiters.values.forEach { waiter ->
            waiter.complete(RequestObjectReply.SessionClosed)
        }
        session.requestObjectWaiters.clear()
    }

    private fun validateCompactRequestJwt(raw: String): Pair<String?, CreateSessionResult.BadRequest?> {
        val jwt = raw.trim()
        if (jwt.isEmpty()) {
            return null to CreateSessionResult.BadRequest(
                error = "invalid_request",
                description = "'requestJwt' must be a non-empty compact JWT/JWS string",
            )
        }
        if (jwt.length > MAX_OPENID4VP_REQUEST_JWT_CHARS) {
            return null to CreateSessionResult.BadRequest(
                error = "payload_too_large",
                description = "'requestJwt' exceeds $MAX_OPENID4VP_REQUEST_JWT_CHARS characters",
            )
        }
        if (!COMPACT_JWT_REGEX.matches(jwt)) {
            return null to CreateSessionResult.BadRequest(
                error = "invalid_request",
                description = "'requestJwt' must be a compact JWT/JWS string",
            )
        }
        return jwt to null
    }

    private fun generateToken(byteCount: Int): String {
        val bytes = ByteArray(byteCount)
        random.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    private fun constantTimeEquals(expected: String, actual: String): Boolean =
        MessageDigest.isEqual(
            expected.toByteArray(Charsets.UTF_8),
            actual.toByteArray(Charsets.UTF_8),
        )

    private fun estimateParamMapBytes(params: Map<String, String>): Long =
        params.entries.sumOf { (k, v) -> k.length.toLong() + v.length.toLong() + 16L }
}

/**
 * Registers OpenID4VP relay API endpoints under `/api/openid4vp`.
 */
internal fun Route.configureOpenId4VpRelayEndpoints(
    relayService: OpenId4VpRelayService,
    trustedProxies: Set<String>,
) {
    route("/api/openid4vp") {
        post("/sessions") {
            val clientIp = resolveClientIp(
                remoteHost = call.request.origin.remoteHost,
                xForwardedFor = call.request.headers["X-Forwarded-For"],
                trustedProxies = trustedProxies,
            )
            val reservation = when (val res = relayService.reserveCreateSession(clientIp)) {
                is OpenId4VpRelayService.CreateSessionReservationResult.Reserved -> res.reservation
                OpenId4VpRelayService.CreateSessionReservationResult.RateLimited -> {
                    call.response.header(HttpHeaders.RetryAfter, "60")
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.TooManyRequests,
                        "rate_limited",
                        "Session creation rate limit exceeded; retry in 60 seconds",
                    )
                    return@post
                }
                OpenId4VpRelayService.CreateSessionReservationResult.TooManySessions -> {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.ServiceUnavailable,
                        "server_busy",
                        "Maximum concurrent relay capacity reached; retry shortly",
                    )
                    return@post
                }
            }
            try {
                val bodyText = readBoundedUtf8Text(call, reservation.maxBytes)
                    ?: return@post
                val request = try {
                    Json.decodeFromString(CreateOpenId4VpSessionRequest.serializer(), bodyText)
                } catch (_: SerializationException) {
                    call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, "invalid_json", "Invalid JSON payload")
                    return@post
                } catch (_: IllegalArgumentException) {
                    call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, "invalid_json", "Invalid request fields")
                    return@post
                }

                when (val result = relayService.completeCreateSession(reservation, clientIp, request)) {
                    is OpenId4VpRelayService.CreateSessionResult.Created -> {
                        call.respondText(
                            Json.encodeToString(CreateOpenId4VpSessionResponse.serializer(), result.response),
                            ContentType.Application.Json,
                            HttpStatusCode.Created,
                        )
                    }
                    is OpenId4VpRelayService.CreateSessionResult.BadRequest -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, result.error, result.description)
                    }
                    OpenId4VpRelayService.CreateSessionResult.RateLimited -> {
                        call.response.header(HttpHeaders.RetryAfter, "60")
                        call.respondOpenId4VpJsonError(
                            HttpStatusCode.TooManyRequests,
                            "rate_limited",
                            "Session creation rate limit exceeded; retry in 60 seconds",
                        )
                    }
                    OpenId4VpRelayService.CreateSessionResult.TooManySessions -> {
                        call.respondOpenId4VpJsonError(
                            HttpStatusCode.ServiceUnavailable,
                            "server_busy",
                            "Maximum concurrent relay capacity reached; retry shortly",
                        )
                    }
                }
            } finally {
                relayService.releaseReservation(reservation)
            }
        }

        get("/s/{id}/request") {
            val sessionId = call.parameters["id"].orEmpty()
            when (val result = relayService.getRequestObject(sessionId)) {
                is OpenId4VpRelayService.WalletGetRequestResult.Found -> {
                    call.respondBytes(
                        bytes = result.requestJwt.toByteArray(Charsets.UTF_8),
                        contentType = ContentTypeOAuthAuthzReqJwt,
                        status = HttpStatusCode.OK,
                    )
                }
                is OpenId4VpRelayService.WalletGetRequestResult.MethodNotAllowed -> {
                    result.allowMethod?.let { call.response.header(HttpHeaders.Allow, it) }
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.MethodNotAllowed,
                        "method_not_allowed",
                        "GET is not enabled for this request_uri mode",
                    )
                }
                OpenId4VpRelayService.WalletGetRequestResult.NotFound -> {
                    call.respondOpenId4VpJsonError(HttpStatusCode.NotFound, "session_not_found", "Session not found or expired")
                }
            }
        }

        post("/s/{id}/request") {
            val sessionId = call.parameters["id"].orEmpty()
            val reservation = when (
                val res = relayService.reserveWalletPostRequest(
                    sessionId = sessionId,
                    isFormUrlEncoded = isFormUrlEncodedRequest(call),
                )
            ) {
                is OpenId4VpRelayService.WalletPostRequestReservationResult.Reserved -> res.reservation
                is OpenId4VpRelayService.WalletPostRequestReservationResult.MethodNotAllowed -> {
                    res.allowMethod?.let { call.response.header(HttpHeaders.Allow, it) }
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.MethodNotAllowed,
                        "method_not_allowed",
                        "POST is not enabled for this request_uri mode",
                    )
                    return@post
                }
                OpenId4VpRelayService.WalletPostRequestReservationResult.UnsupportedMediaType -> {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.UnsupportedMediaType,
                        "unsupported_media_type",
                        "Expected Content-Type: application/x-www-form-urlencoded",
                    )
                    return@post
                }
                OpenId4VpRelayService.WalletPostRequestReservationResult.NotFound -> {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.NotFound,
                        "session_not_found",
                        "Session not found or expired",
                    )
                    return@post
                }
                OpenId4VpRelayService.WalletPostRequestReservationResult.CapacityExceeded -> {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.TooManyRequests,
                        "queue_full",
                        "Session pending queue or relay buffer capacity is full",
                    )
                    return@post
                }
            }
            try {
                val bodyText = readBoundedUtf8Text(call, reservation.maxBytes)
                    ?: return@post
                val params = try {
                    parseStrictFormUrlEncoded(bodyText)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: IllegalArgumentException) {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.BadRequest,
                        "invalid_request",
                        e.message ?: "Malformed application/x-www-form-urlencoded payload",
                    )
                    return@post
                }

                when (val result = relayService.completePostRequestObjectParams(reservation, params)) {
                    is OpenId4VpRelayService.WalletPostRequestResult.Success -> {
                        call.respondBytes(
                            bytes = result.requestJwt.toByteArray(Charsets.UTF_8),
                            contentType = ContentTypeOAuthAuthzReqJwt,
                            status = HttpStatusCode.OK,
                        )
                    }
                    is OpenId4VpRelayService.WalletPostRequestResult.RequestError -> {
                        call.respondOpenId4VpJsonError(
                            HttpStatusCode.BadRequest,
                            result.error,
                            result.description ?: result.error,
                        )
                    }
                    is OpenId4VpRelayService.WalletPostRequestResult.BadRequest -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, result.error, result.description)
                    }
                    is OpenId4VpRelayService.WalletPostRequestResult.MethodNotAllowed -> {
                        result.allowMethod?.let { call.response.header(HttpHeaders.Allow, it) }
                        call.respondOpenId4VpJsonError(
                            HttpStatusCode.MethodNotAllowed,
                            "method_not_allowed",
                            "POST is not enabled for this request_uri mode",
                        )
                    }
                    OpenId4VpRelayService.WalletPostRequestResult.NotFound -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.NotFound, "session_not_found", "Session not found or expired")
                    }
                    OpenId4VpRelayService.WalletPostRequestResult.SessionGone -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.Gone, "session_closed", "Session closed before request negotiation completed")
                    }
                    OpenId4VpRelayService.WalletPostRequestResult.GatewayTimeout -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.GatewayTimeout, "timeout", "Verifier browser did not provide Request Object in time")
                    }
                    OpenId4VpRelayService.WalletPostRequestResult.CapacityExceeded -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.TooManyRequests, "queue_full", "Session pending queue is full")
                    }
                }
            } finally {
                relayService.releaseReservation(reservation)
            }
        }

        post("/s/{id}/response") {
            val sessionId = call.parameters["id"].orEmpty()
            val reservation = when (
                val res = relayService.reserveWalletDirectPost(
                    sessionId = sessionId,
                    isFormUrlEncoded = isFormUrlEncodedRequest(call),
                )
            ) {
                is OpenId4VpRelayService.WalletDirectPostReservationResult.Reserved -> res.reservation
                OpenId4VpRelayService.WalletDirectPostReservationResult.UnsupportedMediaType -> {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.UnsupportedMediaType,
                        "unsupported_media_type",
                        "Expected Content-Type: application/x-www-form-urlencoded",
                    )
                    return@post
                }
                OpenId4VpRelayService.WalletDirectPostReservationResult.NotFound -> {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.NotFound,
                        "session_not_found",
                        "Session not found or expired",
                    )
                    return@post
                }
                OpenId4VpRelayService.WalletDirectPostReservationResult.CapacityExceeded -> {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.TooManyRequests,
                        "queue_full",
                        "Session pending queue or relay buffer capacity is full",
                    )
                    return@post
                }
            }
            try {
                val bodyText = readBoundedUtf8Text(call, reservation.maxBytes)
                    ?: return@post
                val params = try {
                    parseStrictFormUrlEncoded(bodyText)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: IllegalArgumentException) {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.BadRequest,
                        "invalid_request",
                        e.message ?: "Malformed application/x-www-form-urlencoded payload",
                    )
                    return@post
                }

                when (val result = relayService.completePostWalletResponse(reservation, params)) {
                    OpenId4VpRelayService.WalletDirectPostResult.Accepted -> {
                        // Respond immediately to the wallet without waiting on the browser tab and without echoing redirect_uri.
                        call.respondText("{}", ContentType.Application.Json, HttpStatusCode.OK)
                    }
                    is OpenId4VpRelayService.WalletDirectPostResult.BadRequest -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, result.error, result.description)
                    }
                    OpenId4VpRelayService.WalletDirectPostResult.NotFound -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.NotFound, "session_not_found", "Session not found or expired")
                    }
                    OpenId4VpRelayService.WalletDirectPostResult.CapacityExceeded -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.TooManyRequests, "queue_full", "Session pending queue is full")
                    }
                }
            } finally {
                relayService.releaseReservation(reservation)
            }
        }

        get("/sessions/{id}/poll") {
            val bearer = extractBearerSecret(call)
            if (bearer == null) {
                call.respondOpenId4VpJsonError(HttpStatusCode.Unauthorized, "unauthorized", "Missing bearer token")
                return@get
            }
            val sessionId = call.parameters["id"].orEmpty()
            when (val result = relayService.pollSession(sessionId, bearer)) {
                is OpenId4VpRelayService.BrowserPollResult.Ok -> {
                    call.respondText(
                        Json.encodeToString(OpenId4VpPollResponse.serializer(), result.body),
                        ContentType.Application.Json,
                        HttpStatusCode.OK,
                    )
                }
                OpenId4VpRelayService.BrowserPollResult.Unauthorized -> {
                    call.respondOpenId4VpJsonError(HttpStatusCode.Unauthorized, "unauthorized", "Invalid bearer token")
                }
                OpenId4VpRelayService.BrowserPollResult.NotFound -> {
                    call.respondOpenId4VpJsonError(HttpStatusCode.NotFound, "session_not_found", "Session not found or expired")
                }
            }
        }

        put("/sessions/{id}/request-object") {
            val bearer = extractBearerSecret(call)
            if (bearer == null) {
                call.respondOpenId4VpJsonError(HttpStatusCode.Unauthorized, "unauthorized", "Missing bearer token")
                return@put
            }
            val sessionId = call.parameters["id"].orEmpty()
            val reservation = when (val res = relayService.reserveStageRequestObject(sessionId, bearer)) {
                is OpenId4VpRelayService.StageReservationResult.Reserved -> res.reservation
                OpenId4VpRelayService.StageReservationResult.Unauthorized -> {
                    call.respondOpenId4VpJsonError(HttpStatusCode.Unauthorized, "unauthorized", "Invalid bearer token")
                    return@put
                }
                OpenId4VpRelayService.StageReservationResult.NotFound -> {
                    call.respondOpenId4VpJsonError(HttpStatusCode.NotFound, "session_not_found", "Session not found or expired")
                    return@put
                }
                is OpenId4VpRelayService.StageReservationResult.Conflict -> {
                    call.respondOpenId4VpJsonError(HttpStatusCode.Conflict, "conflict", res.description)
                    return@put
                }
                OpenId4VpRelayService.StageReservationResult.CapacityExceeded -> {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.ServiceUnavailable,
                        "server_busy",
                        "Maximum relay buffer capacity reached",
                    )
                    return@put
                }
            }
            try {
                val bodyText = readBoundedUtf8Text(call, reservation.maxBytes)
                    ?: return@put
                val request = try {
                    Json.decodeFromString(StageOpenId4VpRequestObjectRequest.serializer(), bodyText)
                } catch (_: SerializationException) {
                    call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, "invalid_json", "Invalid JSON payload")
                    return@put
                } catch (_: IllegalArgumentException) {
                    call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, "invalid_json", "Invalid request fields")
                    return@put
                }

                when (val result = relayService.completeStageRequestObject(reservation, request.requestJwt)) {
                    OpenId4VpRelayService.StageRequestObjectResult.Staged -> {
                        call.respond(HttpStatusCode.NoContent)
                    }
                    is OpenId4VpRelayService.StageRequestObjectResult.BadRequest -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, result.error, result.description)
                    }
                    OpenId4VpRelayService.StageRequestObjectResult.Unauthorized -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.Unauthorized, "unauthorized", "Invalid bearer token")
                    }
                    OpenId4VpRelayService.StageRequestObjectResult.NotFound -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.NotFound, "session_not_found", "Session not found or expired")
                    }
                    is OpenId4VpRelayService.StageRequestObjectResult.Conflict -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.Conflict, "conflict", result.description)
                    }
                    OpenId4VpRelayService.StageRequestObjectResult.CapacityExceeded -> {
                        call.respondOpenId4VpJsonError(
                            HttpStatusCode.ServiceUnavailable,
                            "server_busy",
                            "Maximum relay buffer capacity reached",
                        )
                    }
                }
            } finally {
                relayService.releaseReservation(reservation)
            }
        }

        post("/sessions/{id}/request-object") {
            val bearer = extractBearerSecret(call)
            if (bearer == null) {
                call.respondOpenId4VpJsonError(HttpStatusCode.Unauthorized, "unauthorized", "Missing bearer token")
                return@post
            }
            val sessionId = call.parameters["id"].orEmpty()
            val reservation = when (val res = relayService.reserveRequestObjectReply(sessionId, bearer)) {
                is OpenId4VpRelayService.RequestObjectReplyReservationResult.Reserved -> res.reservation
                OpenId4VpRelayService.RequestObjectReplyReservationResult.Unauthorized -> {
                    call.respondOpenId4VpJsonError(HttpStatusCode.Unauthorized, "unauthorized", "Invalid bearer token")
                    return@post
                }
                OpenId4VpRelayService.RequestObjectReplyReservationResult.NotFound -> {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.NotFound,
                        "request_not_found",
                        "Session or pending request_uri POST event not found",
                    )
                    return@post
                }
                OpenId4VpRelayService.RequestObjectReplyReservationResult.CapacityExceeded -> {
                    call.respondOpenId4VpJsonError(
                        HttpStatusCode.ServiceUnavailable,
                        "server_busy",
                        "Maximum relay buffer capacity reached",
                    )
                    return@post
                }
            }
            try {
                val bodyText = readBoundedUtf8Text(call, reservation.maxBytes)
                    ?: return@post
                val request = try {
                    Json.decodeFromString(OpenId4VpRespondRequestUriRequest.serializer(), bodyText)
                } catch (_: SerializationException) {
                    call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, "invalid_json", "Invalid JSON payload")
                    return@post
                } catch (_: IllegalArgumentException) {
                    call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, "invalid_json", "Invalid request fields")
                    return@post
                }

                when (val result = relayService.completeRequestObjectReply(reservation, request)) {
                    OpenId4VpRelayService.BrowserRequestObjectReplyResult.Accepted -> {
                        call.respond(HttpStatusCode.NoContent)
                    }
                    is OpenId4VpRelayService.BrowserRequestObjectReplyResult.BadRequest -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, result.error, result.description)
                    }
                    OpenId4VpRelayService.BrowserRequestObjectReplyResult.Unauthorized -> {
                        call.respondOpenId4VpJsonError(HttpStatusCode.Unauthorized, "unauthorized", "Invalid bearer token")
                    }
                    OpenId4VpRelayService.BrowserRequestObjectReplyResult.NotFound -> {
                        call.respondOpenId4VpJsonError(
                            HttpStatusCode.NotFound,
                            "request_not_found",
                            "Session or pending request_uri POST event not found",
                        )
                    }
                }
            } finally {
                relayService.releaseReservation(reservation)
            }
        }

        delete("/sessions/{id}") {
            val bearer = extractBearerSecret(call)
            if (bearer == null) {
                call.respondOpenId4VpJsonError(HttpStatusCode.Unauthorized, "unauthorized", "Missing bearer token")
                return@delete
            }
            val sessionId = call.parameters["id"].orEmpty()
            when (relayService.deleteSession(sessionId, bearer)) {
                OpenId4VpRelayService.DeleteResult.Deleted -> {
                    call.respond(HttpStatusCode.NoContent)
                }
                OpenId4VpRelayService.DeleteResult.Unauthorized -> {
                    call.respondOpenId4VpJsonError(HttpStatusCode.Unauthorized, "unauthorized", "Invalid bearer token")
                }
                OpenId4VpRelayService.DeleteResult.NotFound -> {
                    call.respondOpenId4VpJsonError(HttpStatusCode.NotFound, "session_not_found", "Session not found or expired")
                }
            }
        }
    }
}

@Serializable
private data class OpenId4VpJsonError(
    val error: String,
    val error_description: String,
)

private suspend fun ApplicationCall.respondOpenId4VpJsonError(
    status: HttpStatusCode,
    error: String,
    description: String,
) {
    respondText(
        Json.encodeToString(OpenId4VpJsonError.serializer(), OpenId4VpJsonError(error = error, error_description = description)),
        ContentType.Application.Json,
        status,
    )
}

private fun extractBearerSecret(call: ApplicationCall): String? {
    val auth = call.request.headers[HttpHeaders.Authorization] ?: return null
    val prefix = "Bearer "
    if (!auth.startsWith(prefix, ignoreCase = true)) return null
    val token = auth.substring(prefix.length).trim()
    return token.ifEmpty { null }
}

private fun isFormUrlEncodedRequest(call: ApplicationCall): Boolean {
    val contentType = call.request.contentType()
    return contentType.contentType.equals(ContentType.Application.FormUrlEncoded.contentType, ignoreCase = true) &&
        contentType.contentSubtype.equals(ContentType.Application.FormUrlEncoded.contentSubtype, ignoreCase = true)
}

private suspend fun readBoundedUtf8Text(
    call: ApplicationCall,
    maxBytes: Int,
): String? {
    val allBytes = when (val res = readBoundedBody(call, maxBytes)) {
        is BoundedBodyResult.Ok -> res.bytes.toByteArray()
        is BoundedBodyResult.Error -> {
            val errCode = if (res.status == HttpStatusCode.PayloadTooLarge) {
                "payload_too_large"
            } else {
                "invalid_request"
            }
            call.respondOpenId4VpJsonError(res.status, errCode, res.message)
            return null
        }
    }
    val decoder = Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
    return try {
        decoder.decode(java.nio.ByteBuffer.wrap(allBytes)).toString()
    } catch (_: CharacterCodingException) {
        call.respondOpenId4VpJsonError(HttpStatusCode.BadRequest, "invalid_utf8", "Request body must be valid UTF-8")
        null
    }
}

internal fun parseStrictFormUrlEncoded(body: String): Map<String, String> {
    if (body.isEmpty()) return emptyMap()
    val result = LinkedHashMap<String, String>()
    val pairs = body.split('&')
    require(pairs.size <= MAX_OPENID4VP_FORM_PARAMS) {
        "Too many form parameters (max $MAX_OPENID4VP_FORM_PARAMS)"
    }
    for (pair in pairs) {
        require(pair.isNotEmpty()) { "Empty parameter segment in form body" }
        val eqIndex = pair.indexOf('=')
        val rawKey = if (eqIndex >= 0) pair.substring(0, eqIndex) else pair
        val rawValue = if (eqIndex >= 0) pair.substring(eqIndex + 1) else ""
        val key = decodeFormComponent(rawKey, "parameter name")
        val value = decodeFormComponent(rawValue, "parameter '$key'")
        require(key.isNotEmpty() && key.length <= MAX_OPENID4VP_FORM_KEY_CHARS) {
            "Form parameter name is empty or exceeds $MAX_OPENID4VP_FORM_KEY_CHARS characters"
        }
        require(!result.containsKey(key)) {
            "Duplicate form parameter '$key'"
        }
        result[key] = value
    }
    return result
}

private fun decodeFormComponent(raw: String, label: String): String {
    // Reject malformed % escapes deterministically rather than letting URLDecoder throw uncaught or coerce.
    var i = 0
    while (i < raw.length) {
        if (raw[i] == '%') {
            require(i + 2 < raw.length && isHexDigit(raw[i + 1]) && isHexDigit(raw[i + 2])) {
                "Invalid percent-encoding in $label"
            }
            i += 3
        } else {
            i++
        }
    }
    return URLDecoder.decode(raw, Charsets.UTF_8)
}

private fun isHexDigit(c: Char): Boolean =
    (c in '0'..'9') || (c in 'a'..'f') || (c in 'A'..'F')
