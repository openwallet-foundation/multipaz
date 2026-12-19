@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.admin

import io.ktor.http.Cookie
import io.ktor.http.CookieEncoding
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.plugins.origin
import io.ktor.server.response.respond
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.secureZero
import org.multipaz.tools.server.RateLimitExceededException
import org.multipaz.tools.server.issuer.IssuerKeyService
import org.multipaz.tools.server.issuer.OpaqueCodeType
import org.multipaz.util.toBase64Url
import java.security.MessageDigest
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Thrown when an admin API request lacks a valid authenticated session.
 */
class AdminUnauthorizedException(message: String = "Authentication required") : RuntimeException(message)

/**
 * Thrown when `ADMIN_PASSWORD` is not configured and admin endpoints are disabled.
 */
class AdminDisabledException(
    message: String = "Server Admin is disabled (ADMIN_PASSWORD is not configured)",
) : RuntimeException(message)

/**
 * Status payload returned by `GET /api/admin/status`.
 */
@Serializable
data class AdminStatusDto(
    val enabled: Boolean,
    val authenticated: Boolean,
    @SerialName("expires_at_epoch_seconds") val expiresAtEpochSeconds: Long? = null,
)

/**
 * Manages password-based authentication, brute-force rate limiting, and `HttpOnly; SameSite=Strict`
 * encrypted session cookies for `/admin` and admin API routes under `/api/admin/`.
 *
 * Fails closed when `ADMIN_PASSWORD` is unset or blank.
 */
class AdminAuthService(
    private val keyService: IssuerKeyService,
    adminPassword: String?,
    private val trustedProxies: Set<String> = emptySet(),
    private val clock: Clock = Clock.System,
    private val random: Random = Crypto.secureRandom,
) : AutoCloseable {
    private val expectedPasswordDigest: ByteArray? = adminPassword
        ?.trim()
        ?.takeIf { it.isNotEmpty() }
        ?.let { pw ->
            val pwBytes = pw.encodeToByteArray()
            try {
                MessageDigest.getInstance("SHA-256").digest(pwBytes)
            } finally {
                pwBytes.secureZero()
            }
        }

    /** Whether Server Admin authentication is enabled on this server instance. */
    val isEnabled: Boolean get() = expectedPasswordDigest != null

    private val mutex = Mutex()
    private val failedAttemptsByIp = mutableMapOf<String, MutableList<Instant>>()
    private val revokedSessions = mutableMapOf<String, Instant>()
    private val activeSessionExpirations = mutableMapOf<String, Instant>()

    /**
     * Checks whether [call] currently holds a valid, non-revoked admin session cookie.
     */
    suspend fun getStatus(call: ApplicationCall): AdminStatusDto {
        if (!isEnabled) {
            return AdminStatusDto(enabled = false, authenticated = false)
        }
        val session = resolveSession(call)
        return if (session != null) {
            AdminStatusDto(
                enabled = true,
                authenticated = true,
                expiresAtEpochSeconds = session.second.epochSeconds,
            )
        } else {
            AdminStatusDto(enabled = true, authenticated = false)
        }
    }

    /**
     * Verifies [password] in constant time (via SHA-256 digest comparison), applies per-IP
     * failed-attempt rate limiting, and sets an `HttpOnly; SameSite=Strict` session cookie.
     *
     * @throws AdminDisabledException if Server Admin is disabled.
     * @throws RateLimitExceededException if [clientIp] exceeded [MAX_FAILED_ATTEMPTS] within [ATTEMPT_WINDOW].
     * @throws AdminUnauthorizedException if [password] does not match.
     */
    suspend fun login(call: ApplicationCall, password: String, clientIp: String): AdminStatusDto {
        val expected = expectedPasswordDigest ?: throw AdminDisabledException()
        val now = clock.now()
        mutex.withLock {
            pruneLocked(now)
            val attempts = failedAttemptsByIp[clientIp]
            if (attempts != null && attempts.size >= MAX_FAILED_ATTEMPTS) {
                throw RateLimitExceededException("Too many failed login attempts. Try again later.")
            }
        }
        val candidateBytes = password.encodeToByteArray()
        val candidateDigest = try {
            MessageDigest.getInstance("SHA-256").digest(candidateBytes)
        } finally {
            candidateBytes.secureZero()
        }
        val matched = try {
            MessageDigest.isEqual(candidateDigest, expected)
        } finally {
            candidateDigest.secureZero()
        }
        if (!matched) {
            mutex.withLock {
                val list = failedAttemptsByIp.getOrPut(clientIp) { mutableListOf() }
                list.add(now)
                while (failedAttemptsByIp.size > MAX_TRACKED_IPS) {
                    val oldestKey = failedAttemptsByIp.minByOrNull { it.value.lastOrNull() ?: Instant.DISTANT_PAST }?.key
                        ?: break
                    failedAttemptsByIp.remove(oldestKey)
                }
            }
            throw AdminUnauthorizedException("Incorrect admin password")
        }
        val sessionId = ByteString(random.nextBytes(24)).toBase64Url()
        val expiresAt = now + SESSION_TTL
        val token = keyService.encryptOpaque(OpaqueCodeType.ADMIN_SESSION, sessionId, SESSION_TTL)
        mutex.withLock {
            failedAttemptsByIp.remove(clientIp)
            activeSessionExpirations[sessionId] = expiresAt
            while (activeSessionExpirations.size > MAX_ACTIVE_SESSIONS) {
                val oldest = activeSessionExpirations.minByOrNull { it.value }?.key ?: break
                activeSessionExpirations.remove(oldest)
            }
        }
        setSessionCookie(call, token, SESSION_TTL.inWholeSeconds.toInt())
        return AdminStatusDto(
            enabled = true,
            authenticated = true,
            expiresAtEpochSeconds = expiresAt.epochSeconds,
        )
    }

    /**
     * Revokes the current admin session (if present) and clears the session cookie.
     */
    suspend fun logout(call: ApplicationCall) {
        val cookie = call.request.cookies[COOKIE_NAME]
        if (!cookie.isNullOrBlank()) {
            try {
                val sessionId = keyService.decryptOpaque(OpaqueCodeType.ADMIN_SESSION, cookie)
                mutex.withLock {
                    activeSessionExpirations.remove(sessionId)
                    revokedSessions[sessionId] = clock.now() + SESSION_TTL
                }
            } catch (_: IllegalArgumentException) {
                // Ignore malformed/expired cookie on logout.
            }
        }
        setSessionCookie(call, "", 0)
    }

    /**
     * Asserts that [call] carries a valid, non-revoked admin session cookie.
     *
     * @throws AdminDisabledException if Server Admin is disabled.
     * @throws AdminUnauthorizedException if unauthenticated or session expired/revoked.
     */
    suspend fun requireAuthenticated(call: ApplicationCall): String {
        if (!isEnabled) throw AdminDisabledException()
        return resolveSession(call)?.first ?: throw AdminUnauthorizedException()
    }

    private suspend fun resolveSession(call: ApplicationCall): Pair<String, Instant>? {
        val cookie = call.request.cookies[COOKIE_NAME]?.takeIf { it.isNotBlank() } ?: return null
        val sessionId = try {
            keyService.decryptOpaque(OpaqueCodeType.ADMIN_SESSION, cookie)
        } catch (_: IllegalArgumentException) {
            return null
        }
        val now = clock.now()
        return mutex.withLock {
            pruneLocked(now)
            if (revokedSessions.containsKey(sessionId)) return@withLock null
            val exp = activeSessionExpirations[sessionId] ?: return@withLock null
            if (exp <= now) {
                activeSessionExpirations.remove(sessionId)
                return@withLock null
            }
            sessionId to exp
        }
    }

    private fun pruneLocked(now: Instant) {
        val cutoff = now - ATTEMPT_WINDOW
        val emptyIps = mutableListOf<String>()
        for ((ip, attempts) in failedAttemptsByIp) {
            attempts.removeAll { it < cutoff }
            if (attempts.isEmpty()) emptyIps.add(ip)
        }
        emptyIps.forEach { failedAttemptsByIp.remove(it) }

        val expiredRevoked = revokedSessions.entries.filter { it.value <= now }.map { it.key }
        expiredRevoked.forEach { revokedSessions.remove(it) }

        val expiredActive = activeSessionExpirations.entries.filter { it.value <= now }.map { it.key }
        expiredActive.forEach { activeSessionExpirations.remove(it) }
    }

    private fun setSessionCookie(call: ApplicationCall, value: String, maxAgeSeconds: Int) {
        val fromTrustedProxy = call.request.origin.remoteHost in trustedProxies
        val isHttps = (fromTrustedProxy &&
            call.request.headers["X-Forwarded-Proto"]?.equals("https", ignoreCase = true) == true) ||
            call.request.local.scheme.equals("https", ignoreCase = true)
        call.response.cookies.append(
            Cookie(
                name = COOKIE_NAME,
                value = value,
                encoding = CookieEncoding.RAW,
                maxAge = maxAgeSeconds,
                path = "/api/admin",
                httpOnly = true,
                secure = isHttps,
                extensions = mapOf("SameSite" to "Strict"),
            )
        )
    }

    override fun close() {
        expectedPasswordDigest?.secureZero()
    }

    companion object {
        const val COOKIE_NAME = "multipaz_tools_admin"
        const val CSRF_HEADER_NAME = "X-Requested-With"
        const val CSRF_HEADER_VALUE = "multipaz-tools"
        const val MAX_FAILED_ATTEMPTS = 5
        val ATTEMPT_WINDOW = 5.minutes
        val SESSION_TTL = 12.hours
        private const val MAX_TRACKED_IPS = 4096
        private const val MAX_ACTIVE_SESSIONS = 1024
    }
}
