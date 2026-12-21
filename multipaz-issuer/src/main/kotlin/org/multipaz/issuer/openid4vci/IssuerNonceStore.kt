package org.multipaz.issuer.openid4vci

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
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * Bounded, TTL-pruned, single-use nonce and JWT `jti` replay-protection store for OpenID4VCI.
 *
 * Authorization Server DPoP nonces (`/par`, `/token`, `/challenge`), Resource Server DPoP nonces
 * (`/credential`), client attestation challenges, and credential proof `c_nonce` values are kept
 * in separate buckets so nonces cannot be replayed across endpoints.
 *
 * @param clock Clock source used to evaluate nonce and `jti` expiration.
 * @param random Cryptographically secure random source used to mint 192-bit nonce values.
 * @param nonceTtl Lifetime of issued nonces and attestation challenges.
 * @param maxEntriesPerBucket Maximum number of entries retained in each bucket before oldest eviction.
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

    init {
        require(nonceTtl > Duration.ZERO) { "nonceTtl must be positive" }
        require(maxEntriesPerBucket >= 1) { "maxEntriesPerBucket must be at least 1" }
    }

    /**
     * Issues a fresh single-use client attestation challenge.
     *
     * @return Base64url-encoded challenge string.
     */
    suspend fun issueAttestationChallenge(): String = issue(attestationChallenges)

    /**
     * Consumes a client attestation challenge.
     *
     * @param nonce Challenge value presented by the wallet.
     * @throws ChallengeInvalidException if [nonce] is blank, unknown, expired, or already used.
     */
    suspend fun consumeAttestationChallenge(nonce: String) {
        consume(attestationChallenges, nonce)
    }

    /**
     * Issues a fresh single-use Authorization Server DPoP nonce (`/par`, `/token`, `/challenge`).
     *
     * @return Base64url-encoded DPoP nonce string.
     */
    suspend fun issueAsDPoPNonce(): String = issue(asDPoPNonces)

    /**
     * Consumes an Authorization Server DPoP nonce.
     *
     * @param nonce DPoP nonce presented by the wallet.
     * @throws ChallengeInvalidException if [nonce] is blank, unknown, expired, or already used.
     */
    suspend fun consumeAsDPoPNonce(nonce: String) {
        consume(asDPoPNonces, nonce)
    }

    /**
     * Issues a fresh single-use Resource Server DPoP nonce (`/credential`).
     *
     * @return Base64url-encoded DPoP nonce string.
     */
    suspend fun issueRsDPoPNonce(): String = issue(rsDPoPNonces)

    /**
     * Consumes a Resource Server DPoP nonce.
     *
     * @param nonce DPoP nonce presented by the wallet.
     * @throws ChallengeInvalidException if [nonce] is blank, unknown, expired, or already used.
     */
    suspend fun consumeRsDPoPNonce(nonce: String) {
        consume(rsDPoPNonces, nonce)
    }

    /**
     * Issues a fresh single-use credential proof `c_nonce`.
     *
     * @return Base64url-encoded credential nonce string.
     */
    suspend fun issueCredentialNonce(): String = issue(credentialNonces)

    /**
     * Consumes a credential proof `c_nonce`.
     *
     * @param nonce `c_nonce` value presented inside a credential proof.
     * @throws ChallengeInvalidException if [nonce] is blank, unknown, expired, or already used.
     */
    suspend fun consumeCredentialNonce(nonce: String) {
        consume(credentialNonces, nonce)
    }

    /**
     * Records `(namespace, jti)` until [expiresAt] (capped at 24 hours) and rejects duplicates.
     *
     * @param namespace Replay-protection scope such as `"dpop:<client_id>"`.
     * @param jti JWT ID claim value (`1..512` characters, non-blank).
     * @param expiresAt Instant after which the `jti` entry may be pruned.
     * @throws IllegalArgumentException if [jti] is blank/oversized or was already consumed in [namespace].
     */
    suspend fun recordJti(namespace: String, jti: String, expiresAt: Instant) {
        require(jti.isNotBlank() && jti.length <= MAX_JTI_LENGTH) { "JWT 'jti' is missing or invalid" }
        val now = clock.now()
        mutex.withLock {
            pruneMap(usedJtis, now)
            val key = namespace to jti
            if (usedJtis.containsKey(key)) {
                throw IllegalArgumentException("JWT 'jti' value was already used")
            }
            enforceCapacity(usedJtis)
            // Retain strictly past expiresAt so JWTs with exp == now cannot be replayed at the same instant.
            val retainUntil = maxOf(expiresAt, now) + 1.seconds
            val boundedExp = minOf(retainUntil, now + MAX_JTI_RETENTION)
            usedJtis[key] = boundedExp
        }
    }

    private suspend fun issue(bucket: MutableMap<String, Instant>): String {
        val now = clock.now()
        val token = ByteString(random.nextBytes(NONCE_BYTES)).toBase64Url()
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
        private const val NONCE_BYTES = 24
        private const val MAX_JTI_LENGTH = 512
        private val MAX_JTI_RETENTION = 24.hours
    }
}
