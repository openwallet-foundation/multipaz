package org.multipaz.issuer.identifierlist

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
import org.multipaz.revocation.IdentifierList
import org.multipaz.util.toHex
import java.time.ZoneOffset
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * Provides the X.509-certified signing key for a given identifier-list `groupKey`.
 */
fun interface IdentifierListSigner {
    /**
     * Returns the signing key matching [groupKey].
     *
     * @param groupKey Signing group / trust-root identifier stored on the identifier list.
     * @return Certified signing key whose certificate chain anchors to the expected root.
     */
    suspend fun getSigningKey(groupKey: String): AsymmetricKey.X509Certified
}

/**
 * Result returned by [IdentifierListService.getIdentifierList].
 */
sealed interface IdentifierListHttpResult {
    /**
     * Fresh or cached signed identifier-list CWT response (HTTP 200).
     *
     * @property bytes Signed `application/identifierlist+cwt` bytes.
     * @property mediaType Response MIME type (`application/identifierlist+cwt`).
     * @property etag Strong ETag value identifying revision, signing certificate, and timestamp.
     * @property lastModified RFC 1123 `Last-Modified` timestamp string.
     */
    data class Ok(
        val bytes: ByteString,
        val mediaType: String,
        val etag: String,
        val lastModified: String,
    ) : IdentifierListHttpResult

    /**
     * Conditional cache hit matching `If-None-Match` (HTTP 304).
     *
     * @property etag Matching ETag value.
     * @property lastModified RFC 1123 `Last-Modified` timestamp string.
     */
    data class NotModified(
        val etag: String,
        val lastModified: String,
    ) : IdentifierListHttpResult

    /** Requested identifier list ID does not exist (HTTP 404). */
    data object NotFound : IdentifierListHttpResult

    /** Client `Accept` header excluded `application/identifierlist+cwt` (HTTP 406). */
    data object NotAcceptable : IdentifierListHttpResult
}

/**
 * Builds, signs, caches, and serves ISO/IEC 18013-5 Identifier Lists
 * (`application/identifierlist+cwt`) and optional aggregation manifests independently of OpenID4VCI.
 *
 * Signed CWT tokens are cached per `listId` until the identifier list revision changes, the
 * signing certificate rotates, or half of [ttl] has elapsed.
 *
 * @param baseUrl Base URL prefix used to build `identifier_list.uri` and default `aggregation_uri` claims.
 * @param signer Signing-key provider keyed by identifier-list `groupKey`.
 * @param store Persistent [IdentifierListStore] holding allocation and revocation state.
 * @param clock Clock source used for token timestamps and cache freshness.
 * @param ttl Token validity duration (defaults to 15 minutes).
 * @param aggregationUriProvider Optional hook returning the `aggregation_uri` for a `groupKey` (or `null` to omit).
 */
class IdentifierListService(
    baseUrl: String,
    private val signer: IdentifierListSigner,
    private val store: IdentifierListStore,
    private val clock: Clock = Clock.System,
    private val ttl: Duration = DEFAULT_TTL,
    private val aggregationUriProvider: ((groupKey: String) -> String?)? = null,
) {
    private val normalizedBaseUrl = validateHttpBaseUrl(baseUrl, "baseUrl")
    private val cacheMutex = Mutex()
    private val tokenCache = mutableMapOf<String, CachedSignedToken>()

    init {
        require(ttl.isFinite() && ttl >= 2.seconds) {
            "IdentifierListService ttl must be finite and at least 2 seconds"
        }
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
     * Returns the canonical `identifier_list.uri` for [listId].
     *
     * @param listId Identifier list ID.
     * @return Full HTTP(S) URI pointing to `/identifier-list/{listId}`.
     */
    fun identifierListUri(listId: String): String = "$normalizedBaseUrl/identifier-list/$listId"

    /**
     * Returns the resolved `aggregation_uri` for [groupKey], or `null` if omitted by
     * [aggregationUriProvider].
     *
     * @param groupKey Signing group / trust-root identifier.
     * @return Aggregation endpoint URI, or `null`.
     */
    fun aggregationUri(groupKey: String): String? =
        if (aggregationUriProvider != null) {
            aggregationUriProvider.invoke(groupKey)
        } else {
            "$normalizedBaseUrl/identifier-list/aggregation/$groupKey"
        }

    /**
     * Returns all identifier-list URIs belonging to [groupKey] in deterministic order.
     *
     * @param groupKey Signing group / trust-root identifier.
     * @return Ordered list of full identifier-list URIs.
     */
    suspend fun listIdentifierListUrisForGroup(groupKey: String): List<String> =
        store.listIdentifierListIdsForGroup(groupKey).map(::identifierListUri)

    /**
     * Resolves an identifier-list GET request honoring RFC 9110 `Accept` content negotiation and
     * strong/weak ETag `If-None-Match` conditional caching.
     *
     * @param listId Identifier list ID.
     * @param acceptHeader Optional HTTP `Accept` request header value.
     * @param ifNoneMatchHeader Optional HTTP `If-None-Match` request header value.
     * @return [IdentifierListHttpResult] representing 200, 304, 404, or 406.
     */
    suspend fun getIdentifierList(
        listId: String,
        acceptHeader: String?,
        ifNoneMatchHeader: String?,
    ): IdentifierListHttpResult {
        val snapshot = store.getIdentifierListSnapshot(listId) ?: return IdentifierListHttpResult.NotFound
        if (!acceptsCwt(acceptHeader)) {
            return IdentifierListHttpResult.NotAcceptable
        }
        val cached = getOrSignToken(snapshot)
        return if (matchesIfNoneMatch(ifNoneMatchHeader, cached.etag)) {
            IdentifierListHttpResult.NotModified(
                etag = cached.etag,
                lastModified = cached.lastModified,
            )
        } else {
            IdentifierListHttpResult.Ok(
                bytes = cached.bytes,
                mediaType = MEDIA_TYPE_CWT,
                etag = cached.etag,
                lastModified = cached.lastModified,
            )
        }
    }

    /**
     * Builds the revocation aggregation manifest JSON listing all identifier-list URIs in
     * [groupKey].
     *
     * @param groupKey Signing group / trust-root identifier.
     * @return JSON string containing `{"status_lists": [...]}`.
     */
    suspend fun buildAggregationManifestJson(groupKey: String): String {
        val listUris = listIdentifierListUrisForGroup(groupKey)
        return buildJsonObject {
            putJsonArray("status_lists") {
                for (uri in listUris) {
                    add(uri)
                }
            }
        }.toString()
    }

    private suspend fun getOrSignToken(snapshot: IdentifierListSnapshot): CachedSignedToken {
        val signingKey = signer.getSigningKey(snapshot.groupKey)
        val certFingerprint = Crypto.digest(
            Algorithm.SHA256,
            signingKey.certChain.certificates.first().encoded,
        ).toHex()
        val ttlSeconds = ttl.inWholeSeconds.coerceAtLeast(2L)
        val halfTtlSeconds = ttlSeconds / 2L

        return cacheMutex.withLock {
            val now = clock.now()
            val nowEpoch = now.epochSeconds
            val existing = tokenCache[snapshot.id]
            val stillFresh = existing != null &&
                existing.revision == snapshot.revision &&
                existing.certFingerprint == certFingerprint &&
                nowEpoch >= existing.signedAtEpochSeconds &&
                (existing.expiresAtEpochSeconds - nowEpoch) > halfTtlSeconds
            if (stillFresh) {
                return@withLock existing
            }

            val creationInstant = Instant.fromEpochSeconds(nowEpoch, 0)
            val expirationInstant = creationInstant + ttl
            val identifierList = IdentifierList(
                identifiers = snapshot.revokedIdentifiers.toSet(),
                creationTime = creationInstant,
                expirationTime = expirationInstant,
                aggregationUri = aggregationUri(snapshot.groupKey),
            )
            val subject = identifierListUri(snapshot.id)
            val signedBytes = identifierList.serializeAsCwt(signingKey, subject)
            val certFp8 = certFingerprint.take(8)
            val etag = "\"v${snapshot.revision}-idlist-$certFp8-$nowEpoch\""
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
            tokenCache[snapshot.id] = created
            created
        }
    }

    companion object {
        /** Standard media type for ISO/IEC 18013-5 Identifier List CWT tokens. */
        const val MEDIA_TYPE_CWT = "application/identifierlist+cwt"

        /** Default validity duration for signed identifier-list tokens. */
        val DEFAULT_TTL: Duration = 15.minutes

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

        internal fun acceptsCwt(acceptHeader: String?): Boolean {
            if (acceptHeader.isNullOrBlank()) return true
            var bestQ = 0.0
            var bestSpec = 0
            for (rawRange in acceptHeader.split(',')) {
                val parts = rawRange.trim().split(';')
                val mediaRange = parts.firstOrNull()?.trim()?.lowercase().orEmpty()
                if (mediaRange.isEmpty()) continue
                val q = parseQuality(parts) ?: continue
                val spec = when (mediaRange) {
                    MEDIA_TYPE_CWT -> 3
                    "application/*" -> 2
                    "*/*" -> 1
                    else -> 0
                }
                if (spec > bestSpec || (spec == bestSpec && spec > 0 && q > bestQ)) {
                    bestSpec = spec
                    bestQ = q
                }
            }
            return bestSpec > 0 && bestQ > 0.0
        }

        private fun parseQuality(parts: List<String>): Double? {
            var q = 1.0
            for (i in 1 until parts.size) {
                val param = parts[i].trim()
                val eqIdx = param.indexOf('=')
                if (eqIdx <= 0) continue
                val name = param.substring(0, eqIdx).trim().lowercase()
                if (name == "q") {
                    val value = param.substring(eqIdx + 1).trim().toDoubleOrNull()
                    if (value == null || value.isNaN() || value < 0.0 || value > 1.0) {
                        return null
                    }
                    q = value
                }
            }
            return q
        }
    }
}
