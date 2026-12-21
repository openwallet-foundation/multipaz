@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.Crypto
import org.multipaz.util.toBase64Url
import org.multipaz.webtoken.ChallengeInvalidException
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Bounded, TTL-pruned, single-use nonce and JWT `jti` replay-protection store for OpenID4VCI.
 *
 * Replaces `BackendEnvironment`-backed `NonceManager` and `validateJwt`'s `jtiTable` so the
 * issuer service stays fully self-contained inside `multipaz-tools/server`.
 */
class IssuerNonceStore(
    private val clock: Clock = Clock.System,
    private val random: Random = Crypto.secureRandom,
    private val nonceTtl: Duration = 5.minutes,
    private val maxEntriesPerBucket: Int = 10_000,
) {
    private val mutex = Mutex()
    private val attestationChallenges = mutableMapOf<String, Instant>()
    private val asDPoPNonces = mutableMapOf<String, Instant>()
    private val rsDPoPNonces = mutableMapOf<String, Instant>()
    private val credentialNonces = mutableMapOf<String, Instant>()
    private val usedJtis = mutableMapOf<Pair<String, String>, Instant>()

    /** Issues a fresh single-use client attestation challenge. */
    suspend fun issueAttestationChallenge(): String = issue(attestationChallenges)

    /** Consumes a client attestation challenge, throwing [ChallengeInvalidException] if missing/expired/reused. */
    suspend fun consumeAttestationChallenge(nonce: String) = consume(attestationChallenges, nonce)

    /** Issues a fresh single-use Authorization Server DPoP nonce (`PAR`, `token`, `challenge`). */
    suspend fun issueAsDPoPNonce(): String = issue(asDPoPNonces)

    /** Consumes an AS DPoP nonce, throwing [ChallengeInvalidException] if missing/expired/reused. */
    suspend fun consumeAsDPoPNonce(nonce: String) = consume(asDPoPNonces, nonce)

    /** Issues a fresh single-use Resource Server DPoP nonce (`credential`). */
    suspend fun issueRsDPoPNonce(): String = issue(rsDPoPNonces)

    /** Consumes an RS DPoP nonce, throwing [ChallengeInvalidException] if missing/expired/reused. */
    suspend fun consumeRsDPoPNonce(nonce: String) = consume(rsDPoPNonces, nonce)

    /** Issues a fresh single-use credential proof `c_nonce`. */
    suspend fun issueCredentialNonce(): String = issue(credentialNonces)

    /** Consumes a `c_nonce`, throwing [ChallengeInvalidException] if missing/expired/reused. */
    suspend fun consumeCredentialNonce(nonce: String) = consume(credentialNonces, nonce)

    /**
     * Records `(namespace, jti)` until [expiresAt] and rejects duplicates.
     *
     * @throws IllegalArgumentException if [jti] is blank or was already consumed in [namespace].
     */
    suspend fun recordJti(namespace: String, jti: String, expiresAt: Instant) {
        require(jti.isNotBlank() && jti.length <= 512) { "JWT 'jti' is missing or invalid" }
        val now = clock.now()
        mutex.withLock {
            pruneMap(usedJtis, now)
            val key = namespace to jti
            if (usedJtis.containsKey(key)) {
                throw IllegalArgumentException("JWT 'jti' value was already used")
            }
            enforceCapacity(usedJtis)
            val boundedExp = minOf(expiresAt, now + MAX_JTI_RETENTION)
            usedJtis[key] = boundedExp
        }
    }

    private suspend fun issue(bucket: MutableMap<String, Instant>): String {
        val now = clock.now()
        val token = ByteString(random.nextBytes(24)).toBase64Url()
        mutex.withLock {
            pruneMap(bucket, now)
            enforceCapacity(bucket)
            bucket[token] = now + nonceTtl
        }
        return token
    }

    private suspend fun consume(bucket: MutableMap<String, Instant>, nonce: String) {
        if (nonce.isBlank()) throw ChallengeInvalidException()
        val now = clock.now()
        mutex.withLock {
            pruneMap(bucket, now)
            val exp = bucket.remove(nonce) ?: throw ChallengeInvalidException()
            if (exp <= now) {
                throw ChallengeInvalidException()
            }
        }
    }

    private fun <K> pruneMap(map: MutableMap<K, Instant>, now: Instant) {
        val expired = map.entries.filter { it.value <= now }.map { it.key }
        expired.forEach { map.remove(it) }
    }

    private fun <K> enforceCapacity(map: MutableMap<K, Instant>) {
        while (map.size >= maxEntriesPerBucket) {
            val oldest = map.minByOrNull { it.value }?.key ?: break
            map.remove(oldest)
        }
    }

    companion object {
        private val MAX_JTI_RETENTION = 24.hours
    }
}
