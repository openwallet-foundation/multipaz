@file:OptIn(kotlin.time.ExperimentalTime::class)

package org.multipaz.tools.server.issuer

import io.ktor.http.ContentType
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.putJsonArray
import org.multipaz.revocation.CompressedStatusList
import org.multipaz.util.zlibDeflate
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

/**
 * Token wire formats served by `GET /issuer/status-list/{listId}`.
 */
enum class StatusListTokenFormat(
    val mediaType: String,
    val contentType: ContentType,
    val tag: String,
) {
    CWT(
        mediaType = "application/statuslist+cwt",
        contentType = ContentType("application", "statuslist+cwt"),
        tag = "cwt",
    ),
    JWT(
        mediaType = "application/statuslist+jwt",
        contentType = ContentType("application", "statuslist+jwt"),
        tag = "jwt",
    ),
}

/**
 * Result returned by [StatusListService.getStatusListHttpResponse].
 */
sealed interface StatusListHttpResult {
    data class Ok(
        val bytes: ByteString,
        val contentType: ContentType,
        val etag: String,
        val lastModified: String,
    ) : StatusListHttpResult

    data class NotModified(
        val etag: String,
        val lastModified: String,
    ) : StatusListHttpResult

    data object NotFound : StatusListHttpResult

    data object NotAcceptable : StatusListHttpResult
}

/**
 * Builds, signs, caches, and serves IETF Token Status Lists (both `application/statuslist+cwt`
 * and `application/statuslist+jwt`) as well as revocation aggregation manifests per IACA root.
 *
 * Each status list is signed by the DS key chaining to the exact same [IacaRootProfile] as the
 * credentials referencing it so verifiers (such as `CachingRevocationChecker`) validate trust
 * directly against the credential's trusted root.
 */
class StatusListService(
    issuerBaseUrl: String,
    private val keyService: IssuerKeyService,
    private val store: IssuedCredentialStore,
    private val clock: Clock = Clock.System,
    private val ttl: Duration = DEFAULT_TTL,
) {
    private val normalizedBaseUrl = issuerBaseUrl.trimEnd('/')
    private val cacheMutex = Mutex()
    private val tokenCache = mutableMapOf<Pair<String, StatusListTokenFormat>, CachedSignedToken>()

    private data class CachedSignedToken(
        val revision: Long,
        val certFingerprint: String,
        val signedAtEpochSeconds: Long,
        val expiresAtEpochSeconds: Long,
        val etag: String,
        val lastModified: String,
        val bytes: ByteString,
    )

    /** Returns the canonical `status_list.uri` embedded in credentials and token `sub` claims. */
    fun statusListUri(listId: String): String = "$normalizedBaseUrl/status-list/$listId"

    /** Returns the canonical `aggregation_uri` for [iacaRoot]. */
    fun aggregationUri(iacaRoot: IacaRootProfile): String =
        "$normalizedBaseUrl/status-list/aggregation/${iacaRoot.id}"

    /**
     * Resolves an HTTP request for `GET /issuer/status-list/{listId}` honoring `Accept` content
     * negotiation and `If-None-Match` conditional caching.
     */
    suspend fun getStatusListHttpResponse(
        listId: String,
        acceptHeader: String?,
        ifNoneMatchHeader: String?,
    ): StatusListHttpResult {
        val snapshot = store.getStatusListSnapshot(listId) ?: return StatusListHttpResult.NotFound
        val defaultFormat = if (snapshot.credentialFormat == IssuedCredentialStore.FORMAT_SDJWT) {
            StatusListTokenFormat.JWT
        } else {
            StatusListTokenFormat.CWT
        }
        val format = negotiateFormat(acceptHeader, defaultFormat) ?: return StatusListHttpResult.NotAcceptable
        val cached = getOrSignToken(snapshot, format)
        return if (matchesIfNoneMatch(ifNoneMatchHeader, cached.etag)) {
            StatusListHttpResult.NotModified(
                etag = cached.etag,
                lastModified = cached.lastModified,
            )
        } else {
            StatusListHttpResult.Ok(
                bytes = cached.bytes,
                contentType = format.contentType,
                etag = cached.etag,
                lastModified = cached.lastModified,
            )
        }
    }

    /**
     * Builds the revocation aggregation manifest JSON for [profile].
     */
    suspend fun buildAggregationManifestJson(profile: IacaRootProfile): String {
        val listIds = store.listStatusListIdsForRoot(profile.id)
        return buildJsonObject {
            putJsonArray("status_lists") {
                for (id in listIds) {
                    add(statusListUri(id))
                }
            }
        }.toString()
    }

    private suspend fun getOrSignToken(
        snapshot: StatusListSnapshot,
        format: StatusListTokenFormat,
    ): CachedSignedToken {
        val iacaProfile = IacaRootProfile.fromId(snapshot.iacaRoot)
            ?: error("Unknown IACA root '${snapshot.iacaRoot}' on status list '${snapshot.id}'")
        val dsKey = keyService.getDsSigningKey(
            iacaProfile = iacaProfile,
            dsAlgorithm = iacaProfile.defaultDsAlgorithm,
        )
        val certFingerprint = computeCertSha256Fingerprint(dsKey.certChain.certificates.first())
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

            // Pack 1-bit LSB-first array and compress using the injected clock for deterministic tokens.
            val packedBytes = packOneBitStatusList(snapshot.capacity, snapshot.revokedIndices)
            val compressedBytes = ByteString(packedBytes).zlibDeflate(9)
            val creationInstant = Instant.fromEpochSeconds(nowEpoch, 0)
            val expirationInstant = creationInstant + ttl
            val compressed = CompressedStatusList(
                bitsPerItem = 1,
                compressedStatusList = compressedBytes,
                creationTime = creationInstant,
                expirationTime = expirationInstant,
                aggregationUri = aggregationUri(iacaProfile),
            )
            val subject = statusListUri(snapshot.id)
            val signedBytes = when (format) {
                StatusListTokenFormat.CWT -> compressed.serializeAsCwt(dsKey, subject)
                StatusListTokenFormat.JWT -> ByteString(compressed.serializeAsJwt(dsKey, subject).encodeToByteArray())
            }
            val certFp8 = certFingerprint.replace(":", "").take(8)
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

        /**
         * RFC 9110 §13.1.2 weak ETag comparison for `If-None-Match`.
         */
        internal fun matchesIfNoneMatch(header: String?, currentEtag: String): Boolean {
            if (header.isNullOrBlank()) return false
            val target = stripWeakPrefix(currentEtag.trim())
            val candidates = header.split(',')
            for (raw in candidates) {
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

        /**
         * RFC 9110 §12.5.1 `Accept` negotiation between `application/statuslist+cwt` and
         * `application/statuslist+jwt`. Returns `null` when both are explicitly excluded (`406`).
         */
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
