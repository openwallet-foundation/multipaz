package org.multipaz.issuer.statuslist

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.putJsonArray
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.issuer.openid4vci.validateHttpBaseUrl
import org.multipaz.revocation.CompressedStatusList
import org.multipaz.util.toHex
import org.multipaz.util.zlibDeflate
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * Provides the X.509-certified signing key for a given status-list `groupKey`.
 */
fun interface StatusListSigner {
    /**
     * Returns the signing key matching [groupKey].
     *
     * @param groupKey Signing group / trust-root identifier stored on the status list.
     * @return Certified signing key whose certificate chain anchors to the expected root.
     */
    suspend fun getSigningKey(groupKey: String): AsymmetricKey.X509Certified
}

/**
 * Result returned by [StatusListService.getStatusList].
 */
sealed interface StatusListHttpResult {
    /**
     * Fresh or cached signed status-list token response (HTTP 200).
     *
     * @property bytes Signed `statuslist+cwt` or UTF-8 `statuslist+jwt` token bytes.
     * @property mediaType Response MIME type (`application/statuslist+cwt` or `application/statuslist+jwt`).
     * @property etag Strong ETag value identifying revision, format, signing certificate, and timestamp.
     * @property lastModified RFC 1123 `Last-Modified` timestamp string.
     */
    data class Ok(
        val bytes: ByteString,
        val mediaType: String,
        val etag: String,
        val lastModified: String,
    ) : StatusListHttpResult

    /**
     * Conditional cache hit matching `If-None-Match` (HTTP 304).
     *
     * @property etag Matching ETag value.
     * @property lastModified RFC 1123 `Last-Modified` timestamp string.
     */
    data class NotModified(
        val etag: String,
        val lastModified: String,
    ) : StatusListHttpResult

    /** Requested status list ID does not exist (HTTP 404). */
    data object NotFound : StatusListHttpResult

    /** Client `Accept` header excluded both `application/statuslist+cwt` and `application/statuslist+jwt` (HTTP 406). */
    data object NotAcceptable : StatusListHttpResult
}

/**
 * Builds, signs, caches, and serves IETF Token Status Lists (`application/statuslist+cwt` and
 * `application/statuslist+jwt`) and revocation aggregation manifests independently of OpenID4VCI.
 *
 * Signed tokens are cached per `(listId, format)` until the status list revision changes, the
 * signing certificate rotates, or half of [ttl] has elapsed.
 *
 * @param baseUrl Base URL prefix used to build `status_list.uri` and `aggregation_uri` claims.
 * @param signer Signing-key provider keyed by status-list `groupKey`.
 * @param store Persistent [StatusListStore] holding allocation and revocation state.
 * @param clock Clock source used for token timestamps and cache freshness.
 * @param ttl Token validity duration (defaults to 15 minutes).
 * @param extraListUrisProvider Optional provider returning additional revocation list URIs (such as
 *   ISO Identifier List URIs) to include alongside status lists in [buildAggregationManifestJson].
 */
class StatusListService(
    baseUrl: String,
    private val signer: StatusListSigner,
    private val store: StatusListStore,
    private val clock: Clock = Clock.System,
    private val ttl: Duration = DEFAULT_TTL,
    private val extraListUrisProvider: (suspend (groupKey: String) -> List<String>)? = null,
) {
    private val normalizedBaseUrl = validateHttpBaseUrl(baseUrl, "baseUrl")
    private val cacheMutex = Mutex()
    private val tokenCache = mutableMapOf<Pair<String, StatusListTokenFormat>, CachedSignedToken>()

    init {
        require(ttl >= 2.seconds) { "StatusListService ttl must be at least 2 seconds" }
    }

    private data class CachedSignedToken(
        val revision: Long,
        val certFingerprint: String,
        val signedAtEpochSeconds: Long,
        val expiresAtEpochSeconds: Long,
        val etag: String,
        val lastModified: String,
        val bytes: ByteString,
    )

    /**
     * Returns the canonical `status_list.uri` for [listId].
     *
     * @param listId Status list identifier.
     * @return Full HTTP(S) URI pointing to `/status-list/{listId}`.
     */
    fun statusListUri(listId: String): String = "$normalizedBaseUrl/status-list/$listId"

    /**
     * Returns the canonical `aggregation_uri` for [groupKey].
     *
     * @param groupKey Signing group / trust-root identifier.
     * @return Full HTTP(S) URI pointing to `/status-list/aggregation/{groupKey}`.
     */
    fun aggregationUri(groupKey: String): String = "$normalizedBaseUrl/status-list/aggregation/$groupKey"

    /**
     * Resolves a status-list GET request honoring RFC 9110 `Accept` content negotiation and
     * weak ETag `If-None-Match` conditional caching.
     *
     * @param listId Status list identifier.
     * @param acceptHeader Optional HTTP `Accept` request header value.
     * @param ifNoneMatchHeader Optional HTTP `If-None-Match` request header value.
     * @return [StatusListHttpResult] representing 200, 304, 404, or 406.
     */
    suspend fun getStatusList(
        listId: String,
        acceptHeader: String?,
        ifNoneMatchHeader: String?,
    ): StatusListHttpResult {
        val snapshot = store.getStatusListSnapshot(listId) ?: return StatusListHttpResult.NotFound
        val format = negotiateFormat(acceptHeader, snapshot.defaultFormat)
            ?: return StatusListHttpResult.NotAcceptable
        val cached = getOrSignToken(snapshot, format)
        return if (matchesIfNoneMatch(ifNoneMatchHeader, cached.etag)) {
            StatusListHttpResult.NotModified(
                etag = cached.etag,
                lastModified = cached.lastModified,
            )
        } else {
            StatusListHttpResult.Ok(
                bytes = cached.bytes,
                mediaType = format.mediaType,
                etag = cached.etag,
                lastModified = cached.lastModified,
            )
        }
    }

    /**
     * Builds the Token Status List aggregation manifest JSON listing all status-list URIs in
     * [groupKey] plus any distinct extra URIs returned by `extraListUrisProvider`.
     *
     * @param groupKey Signing group / trust-root identifier.
     * @return JSON string containing `{"status_lists": [...]}`.
     */
    suspend fun buildAggregationManifestJson(groupKey: String): String {
        val statusUris = store.listStatusListIdsForGroup(groupKey).map(::statusListUri)
        val extraUris = extraListUrisProvider?.invoke(groupKey).orEmpty()
        val combined = LinkedHashSet<String>(statusUris.size + extraUris.size).apply {
            addAll(statusUris)
            addAll(extraUris)
        }
        return buildJsonObject {
            putJsonArray("status_lists") {
                for (uri in combined) {
                    add(uri)
                }
            }
        }.toString()
    }

    private suspend fun getOrSignToken(
        snapshot: StatusListSnapshot,
        format: StatusListTokenFormat,
    ): CachedSignedToken {
        val signingKey = signer.getSigningKey(snapshot.groupKey)
        val certFingerprint = Crypto.digest(
            Algorithm.SHA256,
            signingKey.certChain.certificates.first().encoded,
        ).toHex()
        val cacheKey = snapshot.id to format
        val ttlSeconds = ttl.inWholeSeconds.coerceAtLeast(2L)
        val halfTtlSeconds = ttlSeconds / 2L

        return cacheMutex.withLock {
            val now = clock.now()
            val nowEpoch = now.epochSeconds
            val existing = tokenCache[cacheKey]
            val stillFresh = existing != null &&
                existing.revision == snapshot.revision &&
                existing.certFingerprint == certFingerprint &&
                nowEpoch >= existing.signedAtEpochSeconds &&
                (existing.expiresAtEpochSeconds - nowEpoch) > halfTtlSeconds
            if (stillFresh) {
                return@withLock existing
            }

            val packedBytes = packOneBitStatusList(snapshot.capacity, snapshot.revokedIndices)
            val compressedBytes = ByteString(packedBytes).zlibDeflate(9)
            val creationInstant = Instant.fromEpochSeconds(nowEpoch, 0)
            val expirationInstant = creationInstant + ttl
            val compressed = CompressedStatusList(
                bitsPerItem = 1,
                compressedStatusList = compressedBytes,
                creationTime = creationInstant,
                expirationTime = expirationInstant,
                aggregationUri = aggregationUri(snapshot.groupKey),
            )
            val subject = statusListUri(snapshot.id)
            val signedBytes = when (format) {
                StatusListTokenFormat.CWT -> compressed.serializeAsCwt(signingKey, subject)
                StatusListTokenFormat.JWT -> ByteString(compressed.serializeAsJwt(signingKey, subject).encodeToByteArray())
            }
            val certFp8 = certFingerprint.take(8)
            val etag = "\"v${snapshot.revision}-${format.tag}-$certFp8-$nowEpoch\""
            val lastModified = formatRfc1123(nowEpoch)
            val created = CachedSignedToken(
                revision = snapshot.revision,
                certFingerprint = certFingerprint,
                signedAtEpochSeconds = nowEpoch,
                expiresAtEpochSeconds = expirationInstant.epochSeconds,
                etag = etag,
                lastModified = lastModified,
                bytes = signedBytes,
            )
            tokenCache[cacheKey] = created
            created
        }
    }

    companion object {
        /** Default validity duration for signed status-list tokens. */
        val DEFAULT_TTL: Duration = 15.minutes

        internal fun packOneBitStatusList(capacity: Int, revokedIndices: List<Int>): ByteArray {
            val byteCount = (capacity + 7) / 8
            val out = ByteArray(byteCount)
            for (idx in revokedIndices) {
                if (idx in 0 until capacity) {
                    val byteIdx = idx shr 3
                    val bitMask = 1 shl (idx and 7)
                    out[byteIdx] = (out[byteIdx].toInt() or bitMask).toByte()
                }
            }
            return out
        }

        internal fun formatRfc1123(epochSeconds: Long): String {
            val zdt = ZonedDateTime.ofInstant(java.time.Instant.ofEpochSecond(epochSeconds), ZoneOffset.UTC)
            return DateTimeFormatter.RFC_1123_DATE_TIME.format(zdt)
        }

        internal fun matchesIfNoneMatch(header: String?, currentEtag: String): Boolean {
            if (header.isNullOrBlank()) return false
            val target = stripWeakPrefix(currentEtag.trim())
            for (raw in header.split(',')) {
                val trimmed = raw.trim()
                if (trimmed == "*") return true
                if (trimmed.isNotEmpty() && stripWeakPrefix(trimmed) == target) {
                    return true
                }
            }
            return false
        }

        private fun stripWeakPrefix(tag: String): String =
            if (tag.startsWith("W/", ignoreCase = false)) tag.substring(2) else tag

        internal fun negotiateFormat(
            acceptHeader: String?,
            defaultFormat: StatusListTokenFormat,
        ): StatusListTokenFormat? {
            if (acceptHeader.isNullOrBlank()) return defaultFormat
            var cwtQ = -1.0
            var cwtSpec = -1
            var jwtQ = -1.0
            var jwtSpec = -1

            for (rawRange in acceptHeader.split(',')) {
                val parts = rawRange.trim().split(';')
                val mediaRange = parts.firstOrNull()?.trim()?.lowercase().orEmpty()
                if (mediaRange.isEmpty()) continue
                var q = 1.0
                var invalidQ = false
                for (i in 1 until parts.size) {
                    val param = parts[i].trim()
                    val eqIdx = param.indexOf('=')
                    if (eqIdx <= 0) continue
                    val name = param.substring(0, eqIdx).trim().lowercase()
                    if (name == "q") {
                        val value = param.substring(eqIdx + 1).trim().toDoubleOrNull()
                        if (value == null || value.isNaN() || value < 0.0 || value > 1.0) {
                            invalidQ = true
                        } else {
                            q = value
                        }
                    }
                }
                if (invalidQ) continue
                when (mediaRange) {
                    StatusListTokenFormat.CWT.mediaType -> {
                        if (3 > cwtSpec || (3 == cwtSpec && q > cwtQ)) {
                            cwtSpec = 3
                            cwtQ = q
                        }
                    }
                    StatusListTokenFormat.JWT.mediaType -> {
                        if (3 > jwtSpec || (3 == jwtSpec && q > jwtQ)) {
                            jwtSpec = 3
                            jwtQ = q
                        }
                    }
                    "application/*" -> {
                        if (2 > cwtSpec) {
                            cwtSpec = 2
                            cwtQ = q
                        }
                        if (2 > jwtSpec) {
                            jwtSpec = 2
                            jwtQ = q
                        }
                    }
                    "*/*" -> {
                        if (1 > cwtSpec) {
                            cwtSpec = 1
                            cwtQ = q
                        }
                        if (1 > jwtSpec) {
                            jwtSpec = 1
                            jwtQ = q
                        }
                    }
                }
            }

            val effCwt = if (cwtQ > 0.0) cwtQ else 0.0
            val effJwt = if (jwtQ > 0.0) jwtQ else 0.0
            return when {
                effCwt == 0.0 && effJwt == 0.0 -> null
                effCwt > effJwt -> StatusListTokenFormat.CWT
                effJwt > effCwt -> StatusListTokenFormat.JWT
                else -> defaultFormat
            }
        }
    }
}
