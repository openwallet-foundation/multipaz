package org.multipaz.revocation

import io.ktor.client.HttpClient
import io.ktor.client.plugins.HttpRequestTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.timeout
import io.ktor.client.request.prepareGet
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.http.etag
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.decodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.annotation.CborSerializable
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.rpc.handler.InvalidRequestException
import org.multipaz.storage.KeyExistsStorageException
import org.multipaz.storage.NoRecordStorageException
import org.multipaz.storage.Storage
import org.multipaz.storage.StorageTable
import org.multipaz.storage.StorageTableSpec
import org.multipaz.util.Logger
import org.multipaz.util.parseToJsonElementBounded
import org.multipaz.util.readBodyBounded
import org.multipaz.util.toBase64Url
import org.multipaz.webtoken.WebTokenCheck
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/**
 * Storage-backed implementation of [RevocationChecker] that caches downloaded data (status and
 * identifier lists) in a [StorageTable].
 *
 * Revocation data is validated at download time, when loaded from cache it is not re-validated.
 * When revocation data is found in cache, it is checked for freshness in the following manner:
 * - if revocation data server has used `ETag` or `Last-Modified` headers, a conditional HTTP GET
 *   request is sent to the server; HTTP status `304 Not Modified` means that non-expired cached data is
 *   fresh to be used, otherwise fresh data is sent from the server and replaces cached one.
 * - if revocation data server has not sent these headers, cached data is assumed fresh for its
 *   specified TTL / expiration time relative to the requested check time.
 * - if HTTP update fails or returns `304 Not Modified` for expired cached data, expired cached data is
 *   rejected (`UNKNOWN`); cache entries are purged after [cachingDuration].
 *
 * @param storage Storage instance used to persist revocation list caches.
 * @param httpClient Ktor [HttpClient] used to fetch revocation status and identifier lists over HTTP/HTTPS.
 * @param httpTimeout Timeout duration for network requests fetching revocation lists. Must be finite and at least 1 ms.
 * @param cachingDuration how long to keep revocation data in cache
 * @param useETag allow `ETag` header use, mostly exposed for testing only
 * @param useLastModified allow `Last-Modified` header use, mostly exposed for testing only
 * @throws IllegalArgumentException if [httpTimeout] is not finite or is less than 1 ms.
 */
class CachingRevocationChecker(
    private val storage: Storage,
    private val httpClient: HttpClient = HttpClient {
        install(HttpTimeout) {
            requestTimeoutMillis = DEFAULT_HTTP_TIMEOUT.inWholeMilliseconds
        }
    },
    private val httpTimeout: Duration = DEFAULT_HTTP_TIMEOUT,
    private val cachingDuration: Duration = 60.days,
    private val useETag: Boolean = true,
    private val useLastModified: Boolean = true
) : RevocationChecker {
    init {
        require(httpTimeout.isFinite() && httpTimeout >= 1.milliseconds) {
            "httpTimeout must be finite and at least 1ms, got $httpTimeout"
        }
    }

    private suspend fun <T> withRevocationTimeout(block: suspend () -> T): T =
        try {
            withContext(Dispatchers.Default) {
                withTimeout(httpTimeout) {
                    block()
                }
            }
        } catch (err: TimeoutCancellationException) {
            currentCoroutineContext().ensureActive()
            throw IllegalStateException("Revocation HTTP request timed out after $httpTimeout", err)
        } catch (err: HttpRequestTimeoutException) {
            throw IllegalStateException("Revocation HTTP request timed out after $httpTimeout", err)
        }

    private suspend fun getCacheTable(): StorageTable {
        return storage.getTable(cacheTableSpec)
    }

    override suspend fun clearCache() {
        try {
            getCacheTable().deleteAll()
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            Logger.w(TAG, "Failed to clear revocation cache", e)
        }
    }

    override suspend fun check(
        revocationStatus: RevocationStatus,
        issuerCert: X509Cert?,
        onlyTrusted: Boolean,
        atTime: Instant,
        bypassCache: Boolean,
        preferJwt: Boolean
    ): RevocationCheckResult {
        return when (revocationStatus) {
            is RevocationStatus.StatusList ->
                checkStatusList(revocationStatus, issuerCert, onlyTrusted, atTime, bypassCache, preferJwt)
            is RevocationStatus.IdentifierList ->
                checkIdentifierList(revocationStatus, issuerCert, onlyTrusted, atTime, bypassCache)
            is RevocationStatus.Combined ->
                checkCombined(revocationStatus, issuerCert, onlyTrusted, atTime, bypassCache, preferJwt)
            is RevocationStatus.Unknown -> RevocationCheckResult(
                state = RevocationCheckState.UNKNOWN,
                isTrusted = false,
                error = IllegalStateException("Unknown revocation status format")
            )
        }
    }

    /**
     * Fetches a revocation list aggregation manifest from [aggregationUri] (per ISO/IEC 18013-5
     * Second Edition Clause 11.3.6.3 and IETF Token Status List Section 9) and proactively
     * downloads, validates, and caches all advertised status or identifier lists.
     *
     * Does not follow `aggregation_uri` claims recursively inside the fetched lists. Never throws
     * exceptions for non-cancellation errors; manifest-level errors are reported in
     * [RevocationAggregationResult.error] and per-list errors in
     * [RevocationAggregationResult.failedUris].
     *
     * @param aggregationUri HTTP or HTTPS URI of the revocation list aggregation endpoint.
     * @param issuerCert trusted issuer root certificate used to verify fetched status/identifier lists.
     * @param onlyTrusted whether to require valid trusted signatures on fetched lists.
     * @param atTime reference point in time for signature, expiration, and freshness checks.
     * @param bypassCache if `true`, forces fetching fresh list payloads from the network.
     * @param preferJwt if `true`, prefers JWT over CWT in the `Accept` header when fetching lists.
     * @param maxLists maximum number of distinct list URIs accepted from `status_lists`.
     * @return [RevocationAggregationResult] describing discovered, fetched, and failed list URIs.
     */
    suspend fun prefetchFromAggregationUri(
        aggregationUri: String,
        issuerCert: X509Cert? = null,
        onlyTrusted: Boolean = true,
        atTime: Instant = Clock.System.now(),
        bypassCache: Boolean = false,
        preferJwt: Boolean = false,
        maxLists: Int = DEFAULT_MAX_AGGREGATED_LISTS,
    ): RevocationAggregationResult {
        if (maxLists <= 0) {
            return RevocationAggregationResult(
                aggregationUri = aggregationUri,
                error = IllegalArgumentException("maxLists must be positive, got $maxLists"),
            )
        }
        if (!isValidHttpUri(aggregationUri)) {
            return RevocationAggregationResult(
                aggregationUri = aggregationUri,
                error = IllegalArgumentException("Invalid revocation aggregation URI '$aggregationUri'"),
            )
        }
        if (onlyTrusted && issuerCert == null) {
            return RevocationAggregationResult(
                aggregationUri = aggregationUri,
                error = InvalidRequestException(
                    "Aggregation list verification requires a trusted issuerCert when onlyTrusted=true"
                ),
            )
        }

        val listUris = try {
            withRevocationTimeout {
                httpClient.prepareGet(aggregationUri) {
                    timeout {
                        requestTimeoutMillis = httpTimeout.inWholeMilliseconds
                    }
                    headers.append(HttpHeaders.Accept, ContentType.Application.Json.toString())
                }.execute { response ->
                    if (response.status != HttpStatusCode.OK) {
                        throw IllegalStateException("HTTP Status ${response.status} fetching aggregation manifest")
                    }

                    val contentType = response.contentType()?.withoutParameters()
                    if (contentType != null && contentType != ContentType.Application.Json) {
                        throw IllegalArgumentException("Unexpected aggregation Content-Type '$contentType'")
                    }

                    val rawBytes = response.readBodyBounded(
                        maxBytes = MAX_AGGREGATION_DOCUMENT_BYTES,
                        label = "Aggregation",
                    )
                    parseAggregationManifest(rawBytes.decodeToString())
                }
            }
        } catch (err: CancellationException) {
            throw err
        } catch (err: Exception) {
            return RevocationAggregationResult(aggregationUri = aggregationUri, error = err)
        }

        if (listUris.size > maxLists) {
            return RevocationAggregationResult(
                aggregationUri = aggregationUri,
                listUris = listUris.take(maxLists),
                error = IllegalArgumentException(
                    "Aggregation manifest contains ${listUris.size} entries, exceeding maximum of $maxLists"
                ),
            )
        }

        val acceptHeader = if (preferJwt) {
            "$STATUSLIST_JWT, $STATUSLIST_CWT;q=0.9, $IDENTIFIERLIST_CWT;q=0.9"
        } else {
            "$STATUSLIST_CWT, $IDENTIFIERLIST_CWT;q=0.9, $STATUSLIST_JWT;q=0.8"
        }

        val fetchedUris = mutableListOf<String>()
        val failedUris = linkedMapOf<String, Throwable>()
        for (listUri in listUris) {
            val cacheKey = buildCacheKey(listUri, trustedRootCert = issuerCert, onlyTrusted = onlyTrusted)
            val (item, error) = fetchOrGetCached(
                uri = listUri,
                cacheKey = cacheKey,
                atTime = atTime,
                acceptHeader = acceptHeader,
                bypassCache = bypassCache,
            ) { bytes, listContentType ->
                parseAggregatedListToken(
                    bytes = bytes,
                    contentType = listContentType,
                    uri = listUri,
                    cert = issuerCert,
                    onlyTrusted = onlyTrusted,
                    atTime = atTime,
                )
            }
            when {
                item == null -> {
                    failedUris[listUri] = error ?: IllegalStateException("Failed to fetch revocation list")
                }
                item.data.expirationTime <= atTime -> {
                    failedUris[listUri] = error ?: IllegalStateException("Revocation list is expired at $atTime")
                }
                onlyTrusted && !item.isTrusted -> {
                    failedUris[listUri] = error
                        ?: InvalidRequestException("Revocation list signature could not be verified")
                }
                else -> {
                    fetchedUris.add(listUri)
                }
            }
        }
        return RevocationAggregationResult(
            aggregationUri = aggregationUri,
            listUris = listUris,
            fetchedUris = fetchedUris,
            failedUris = failedUris,
        )
    }

    /**
     * Extracts the MSO revocation aggregation URI extension (`1.0.23220.4.2.1`) from [issuerCert]
     * and prefetches all advertised status and identifier lists via [prefetchFromAggregationUri].
     *
     * Returns `null` if [issuerCert] does not include the `1.0.23220.4.2.1` extension. Never
     * throws exceptions for non-cancellation errors.
     *
     * @param issuerCert issuer certificate (typically an IACA root certificate).
     * @param onlyTrusted whether to require valid trusted signatures on fetched lists.
     * @param atTime reference point in time for signature, expiration, and freshness checks.
     * @param bypassCache if `true`, forces fetching fresh list payloads from the network.
     * @param preferJwt if `true`, prefers JWT over CWT in the `Accept` header when fetching lists.
     * @param maxLists maximum number of distinct list URIs accepted from `status_lists`.
     * @return [RevocationAggregationResult], or `null` when the extension is not present.
     */
    suspend fun prefetchForIssuer(
        issuerCert: X509Cert,
        onlyTrusted: Boolean = true,
        atTime: Instant = Clock.System.now(),
        bypassCache: Boolean = false,
        preferJwt: Boolean = false,
        maxLists: Int = DEFAULT_MAX_AGGREGATED_LISTS,
    ): RevocationAggregationResult? {
        val aggregationUri = try {
            issuerCert.revocationAggregationUri
        } catch (err: CancellationException) {
            throw err
        } catch (err: Exception) {
            return RevocationAggregationResult(aggregationUri = "", error = err)
        } ?: return null
        return prefetchFromAggregationUri(
            aggregationUri = aggregationUri,
            issuerCert = issuerCert,
            onlyTrusted = onlyTrusted,
            atTime = atTime,
            bypassCache = bypassCache,
            preferJwt = preferJwt,
            maxLists = maxLists,
        )
    }

    private suspend fun buildCacheKey(
        uri: String,
        trustedRootCert: X509Cert?,
        onlyTrusted: Boolean,
    ): String {
        val rootFp = trustedRootCert?.let {
            Crypto.digest(Algorithm.SHA256, it.encoded).toBase64Url()
        } ?: "none"
        return "$uri|$rootFp|$onlyTrusted"
    }

    private suspend fun resolveTrustedRootCert(
        statusCert: X509Cert?,
        issuerCert: X509Cert?,
        onlyTrusted: Boolean,
        atTime: Instant,
    ): X509Cert? {
        if (issuerCert == null) {
            if (statusCert != null) {
                val message = "Embedded revocation certificate cannot be trusted without a caller-supplied issuerCert"
                if (onlyTrusted) {
                    throw InvalidRequestException(message)
                }
                Logger.w(TAG, message)
            }
            return null
        }
        if (statusCert != null && statusCert != issuerCert) {
            try {
                X509CertChain(listOf(statusCert, issuerCert)).validate(validateAt = atTime)
            } catch (err: Exception) {
                if (err is CancellationException) throw err
                val message = "Embedded revocation certificate does not chain to issuerCert: ${err.message}"
                if (onlyTrusted) {
                    throw InvalidRequestException(message)
                }
                Logger.w(TAG, message)
                return null
            }
        }
        return issuerCert
    }

    private suspend fun fetchOrGetCached(
        uri: String,
        cacheKey: String,
        atTime: Instant,
        acceptHeader: String? = null,
        bypassCache: Boolean = false,
        parser: suspend (bytes: ByteString, contentType: ContentType?) -> Pair<RevocationData, Boolean>
    ): Pair<StoredRevocationData?, Exception?> {
        val table = getCacheTable()
        val rawCachedData = if (bypassCache) {
            null
        } else {
            try {
                table.get(cacheKey)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Logger.e(TAG, "Error checking revocation cache for $uri", e)
                null
            }
        }

        val cachedData = rawCachedData?.let {
            try {
                StoredRevocationData.fromCbor(it)
            } catch (e: Exception) {
                Logger.e(TAG, "Error parsing revocation cache for $uri", e)
                null
            }
        }
        val freshCachedData = cachedData?.takeIf { it.data.expirationTime > atTime }

        if (freshCachedData != null
            && (!useLastModified || freshCachedData.lastModified == null)
            && (!useETag || freshCachedData.etag == null)) {
            // We have cached data, but the server does not support conditional fetches or they
            // are disabled in settings. Unconditional fetch on every check can be too expensive,
            // so just work off the expiration/ttl time in the revocation data.
            return Pair(freshCachedData, null)
        }

        return try {
            withRevocationTimeout {
                httpClient.prepareGet(uri) {
                    timeout {
                        requestTimeoutMillis = httpTimeout.inWholeMilliseconds
                    }
                    if (cachedData != null) {
                        if (useETag && cachedData.etag != null) {
                            headers.append(HttpHeaders.IfNoneMatch, cachedData.etag)
                        } else if (useLastModified && cachedData.lastModified != null) {
                            headers.append(HttpHeaders.IfModifiedSince, cachedData.lastModified)
                        }
                    }
                    if (acceptHeader != null) {
                        headers.append(HttpHeaders.Accept, acceptHeader)
                    }
                }.execute { response ->
                    if (response.status == HttpStatusCode.NotModified) {
                        return@execute if (freshCachedData != null) {
                            Pair(freshCachedData, null)
                        } else if (cachedData != null) {
                            Pair(null, IllegalStateException("Cached revocation data is expired at $atTime"))
                        } else {
                            Pair(null, IllegalStateException("Unexpected HTTP Status ${response.status}"))
                        }
                    }

                    if (response.status != HttpStatusCode.OK) {
                        return@execute Pair(freshCachedData, IllegalStateException("HTTP Status ${response.status}"))
                    }

                    val rawBytes = response.readBodyBounded(
                        maxBytes = MAX_REVOCATION_RESPONSE_BYTES,
                        label = "Revocation",
                    )
                    val (data, isTrusted) = parser.invoke(rawBytes, response.contentType())
                    val updatedCacheEntry = StoredRevocationData(
                        lastModified = response.headers[HttpHeaders.LastModified],
                        etag = response.etag(),
                        isTrusted = isTrusted,
                        data = data
                    )
                    saveCacheEntry(
                        table = table,
                        cacheKey = cacheKey,
                        entry = updatedCacheEntry,
                        entryExists = rawCachedData != null,
                    )
                    Pair(updatedCacheEntry, null)
                }
            }
        } catch (err: CancellationException) {
            throw err
        } catch (err: Exception) {
            Pair(freshCachedData, err)
        }
    }

    private suspend fun saveCacheEntry(
        table: StorageTable,
        cacheKey: String,
        entry: StoredRevocationData,
        entryExists: Boolean,
    ) {
        val serialized = entry.toCbor()
        val expiration = Clock.System.now() + cachingDuration
        if (!entryExists) {
            try {
                table.insert(cacheKey, serialized, expiration = expiration)
            } catch (_: KeyExistsStorageException) {
                try {
                    table.update(cacheKey, serialized, expiration = expiration)
                } catch (updateErr: NoRecordStorageException) {
                    Logger.w(TAG, "Cache entry vanished while updating existing entry", updateErr)
                }
            }
        } else {
            try {
                table.update(cacheKey, serialized, expiration = expiration)
            } catch (_: NoRecordStorageException) {
                try {
                    table.insert(cacheKey, serialized, expiration = expiration)
                } catch (insertErr: KeyExistsStorageException) {
                    Logger.w(TAG, "Cache entry already exists after concurrent recreation", insertErr)
                }
            }
        }
    }

    private suspend fun parseStatusListCwt(
        bytes: ByteString,
        uri: String,
        cert: X509Cert?,
        onlyTrusted: Boolean,
        atTime: Instant,
    ): Pair<CompressedStatusList, Boolean> {
        Logger.dCbor(TAG, "Status list (CWT) for $uri", bytes)
        return try {
            if (cert != null) {
                Pair(
                    first = CompressedStatusList.fromCwt(
                        cwt = bytes,
                        trustedRootCert = cert,
                        checks = mapOf(WebTokenCheck.SUB to uri),
                        atTime = atTime,
                        fetchedAt = atTime,
                    ),
                    second = true,
                )
            } else if (onlyTrusted) {
                throw InvalidRequestException("Status list (CWT) could not be validated, no trusted root")
            } else {
                Logger.w(TAG, "Status list (CWT) could not be validated, attempt using it anyway")
                Pair(
                    first = CompressedStatusList.fromCwtNoTrust(bytes, fetchedAt = atTime),
                    second = false,
                )
            }
        } catch (err: InvalidRequestException) {
            if (onlyTrusted) {
                throw err
            }
            Logger.w(TAG, "Status list (CWT) could not be validated, attempt using it anyway", err)
            Pair(
                first = CompressedStatusList.fromCwtNoTrust(bytes, fetchedAt = atTime),
                second = false,
            )
        }
    }

    private suspend fun parseStatusListJwt(
        jwtString: String,
        uri: String,
        cert: X509Cert?,
        onlyTrusted: Boolean,
        atTime: Instant,
    ): Pair<CompressedStatusList, Boolean> {
        Logger.d(TAG, "Status list (JWT) for $uri: $jwtString")
        return try {
            if (cert != null) {
                Pair(
                    first = CompressedStatusList.fromJwt(
                        jwt = jwtString,
                        trustedRootCert = cert,
                        checks = mapOf(WebTokenCheck.SUB to uri),
                        atTime = atTime,
                        fetchedAt = atTime,
                    ),
                    second = true,
                )
            } else if (onlyTrusted) {
                throw InvalidRequestException("Status list (JWT) could not be validated, no trusted root")
            } else {
                Logger.w(TAG, "Status list (JWT) could not be validated, attempt using it anyway")
                Pair(
                    first = CompressedStatusList.fromJwtNoTrust(jwtString, fetchedAt = atTime),
                    second = false,
                )
            }
        } catch (err: InvalidRequestException) {
            if (onlyTrusted) {
                throw err
            }
            Logger.w(TAG, "Status list (JWT) could not be validated, attempt using it anyway", err)
            Pair(
                first = CompressedStatusList.fromJwtNoTrust(jwtString, fetchedAt = atTime),
                second = false,
            )
        }
    }

    private suspend fun parseIdentifierListCwt(
        bytes: ByteString,
        uri: String,
        cert: X509Cert?,
        onlyTrusted: Boolean,
        atTime: Instant,
    ): Pair<IdentifierList, Boolean> {
        Logger.dCbor(TAG, "Identifier list (CWT) for $uri", bytes)
        return try {
            if (cert != null) {
                Pair(
                    first = IdentifierList.fromCwt(
                        cwt = bytes,
                        trustedRootCert = cert,
                        checks = mapOf(WebTokenCheck.SUB to uri),
                        atTime = atTime,
                        fetchedAt = atTime,
                    ),
                    second = true,
                )
            } else if (onlyTrusted) {
                throw InvalidRequestException("Identifier list could not be validated, no trusted root")
            } else {
                Logger.w(TAG, "Identifier list could not be validated, attempt using it anyway")
                Pair(first = IdentifierList.fromCwtNoTrust(bytes, fetchedAt = atTime), second = false)
            }
        } catch (err: InvalidRequestException) {
            if (onlyTrusted) {
                throw err
            }
            Logger.w(TAG, "Identifier list could not be validated, attempt using it anyway", err)
            Pair(first = IdentifierList.fromCwtNoTrust(bytes, fetchedAt = atTime), second = false)
        }
    }

    private suspend fun parseAggregatedListToken(
        bytes: ByteString,
        contentType: ContentType?,
        uri: String,
        cert: X509Cert?,
        onlyTrusted: Boolean,
        atTime: Instant,
    ): Pair<RevocationData, Boolean> {
        val mediaType = contentType?.withoutParameters()
        return when (mediaType) {
            IDENTIFIERLIST_CWT -> parseIdentifierListCwt(bytes, uri, cert, onlyTrusted, atTime)
            STATUSLIST_CWT -> parseStatusListCwt(bytes, uri, cert, onlyTrusted, atTime)
            STATUSLIST_JWT -> parseStatusListJwt(bytes.decodeToString(), uri, cert, onlyTrusted, atTime)
            else -> {
                val peekedCwt = peekCwtTypeAndBody(bytes)
                if (peekedCwt != null) {
                    val (typ, body) = peekedCwt
                    if (typ == IDENTIFIERLIST_CWT.toString() || (typ == null && body.hasKey(IDENTIFIER_LIST_CLAIM))) {
                        parseIdentifierListCwt(bytes, uri, cert, onlyTrusted, atTime)
                    } else {
                        parseStatusListCwt(bytes, uri, cert, onlyTrusted, atTime)
                    }
                } else {
                    parseStatusListJwt(bytes.decodeToString(), uri, cert, onlyTrusted, atTime)
                }
            }
        }
    }

    private fun peekCwtTypeAndBody(bytes: ByteString): Pair<String?, CborMap>? =
        try {
            val cbor = Cbor.decode(bytes)
            val unwrapped = if (cbor is Tagged && cbor.tagNumber == Tagged.COSE_SIGN1) {
                cbor.taggedItem
            } else {
                cbor
            }
            val sign1 = unwrapped.asCoseSign1
            val typ = (sign1.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_TYP)] as? Tstr)?.value
            val payload = sign1.payload ?: return null
            val body = Cbor.decode(payload) as? CborMap ?: return null
            typ to body
        } catch (_: IllegalArgumentException) {
            null
        }

    private fun parseAggregationManifest(jsonText: String): List<String> {
        val root = Json.parseToJsonElementBounded(jsonText) as? JsonObject
            ?: throw IllegalArgumentException("Aggregation manifest must be a JSON object")
        val statusLists = root["status_lists"] as? JsonArray
            ?: throw IllegalArgumentException("Aggregation manifest missing required 'status_lists' array")
        val uris = LinkedHashSet<String>()
        for (entry in statusLists) {
            val prim = entry as? JsonPrimitive
                ?: throw IllegalArgumentException("Aggregation 'status_lists' entries must be strings")
            require(prim.isString && isValidHttpUri(prim.content)) {
                "Invalid URI in aggregation 'status_lists': '${prim.content}'"
            }
            uris.add(prim.content)
        }
        return uris.toList()
    }

    private fun isValidHttpUri(uri: String): Boolean {
        if (uri.isEmpty() || uri != uri.trim()) {
            return false
        }
        val lower = uri.lowercase()
        if (!lower.startsWith("https://") && !lower.startsWith("http://")) {
            return false
        }
        val schemeEnd = uri.indexOf("://") + 3
        if (uri.length <= schemeEnd) {
            return false
        }
        return uri.none { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F }
    }

    private fun safeCertAggregationUri(issuerCert: X509Cert?): String? =
        try {
            issuerCert?.revocationAggregationUri
        } catch (_: IllegalArgumentException) {
            null
        }

    private suspend fun checkCombined(
        status: RevocationStatus.Combined,
        issuerCert: X509Cert?,
        onlyTrusted: Boolean,
        atTime: Instant,
        bypassCache: Boolean,
        preferJwt: Boolean,
    ): RevocationCheckResult {
        val statusRes = checkStatusList(status.statusList, issuerCert, onlyTrusted, atTime, bypassCache, preferJwt)
        val idRes = checkIdentifierList(status.identifierList, issuerCert, onlyTrusted, atTime, bypassCache)
        val aggUri = statusRes.aggregationUri ?: idRes.aggregationUri
        return when {
            statusRes.state == RevocationCheckState.INVALID || idRes.state == RevocationCheckState.INVALID -> {
                val trusted = (statusRes.state == RevocationCheckState.INVALID && statusRes.isTrusted) ||
                    (idRes.state == RevocationCheckState.INVALID && idRes.isTrusted)
                val err = listOfNotNull(
                    statusRes.error.takeIf { statusRes.state == RevocationCheckState.INVALID },
                    idRes.error.takeIf { idRes.state == RevocationCheckState.INVALID },
                    statusRes.error,
                    idRes.error,
                ).firstOrNull()
                RevocationCheckResult(RevocationCheckState.INVALID, trusted, err, aggUri)
            }
            statusRes.state == RevocationCheckState.SUSPENDED || idRes.state == RevocationCheckState.SUSPENDED -> {
                val trusted = (statusRes.state == RevocationCheckState.SUSPENDED && statusRes.isTrusted) ||
                    (idRes.state == RevocationCheckState.SUSPENDED && idRes.isTrusted)
                val err = listOfNotNull(
                    statusRes.error.takeIf { statusRes.state == RevocationCheckState.SUSPENDED },
                    idRes.error.takeIf { idRes.state == RevocationCheckState.SUSPENDED },
                    statusRes.error,
                    idRes.error,
                ).firstOrNull()
                RevocationCheckResult(RevocationCheckState.SUSPENDED, trusted, err, aggUri)
            }
            statusRes.state == RevocationCheckState.UNKNOWN || idRes.state == RevocationCheckState.UNKNOWN -> {
                val err = listOfNotNull(
                    statusRes.error.takeIf { statusRes.state == RevocationCheckState.UNKNOWN },
                    idRes.error.takeIf { idRes.state == RevocationCheckState.UNKNOWN },
                    statusRes.error,
                    idRes.error,
                ).firstOrNull()
                RevocationCheckResult(RevocationCheckState.UNKNOWN, false, err, aggUri)
            }
            else -> RevocationCheckResult(
                state = RevocationCheckState.VALID,
                isTrusted = statusRes.isTrusted && idRes.isTrusted,
                error = statusRes.error ?: idRes.error,
                aggregationUri = aggUri,
            )
        }
    }

    private suspend fun checkStatusList(
        status: RevocationStatus.StatusList,
        issuerCert: X509Cert?,
        onlyTrusted: Boolean,
        atTime: Instant,
        bypassCache: Boolean,
        preferJwt: Boolean
    ): RevocationCheckResult {
        val cert = try {
            resolveTrustedRootCert(
                statusCert = status.certificate,
                issuerCert = issuerCert,
                onlyTrusted = onlyTrusted,
                atTime = atTime,
            )
        } catch (err: InvalidRequestException) {
            return RevocationCheckResult(RevocationCheckState.UNKNOWN, false, err)
        }
        val cacheKey = buildCacheKey(status.uri, trustedRootCert = cert, onlyTrusted = onlyTrusted)
        return fetchOrGetCached(
            uri = status.uri,
            cacheKey = cacheKey,
            atTime = atTime,
            acceptHeader = if (preferJwt) {
                "$STATUSLIST_JWT, $STATUSLIST_CWT;q=0.9"
            } else {
                "$STATUSLIST_CWT, $STATUSLIST_JWT;q=0.9"
            },
            bypassCache = bypassCache
        ) { bytes, contentType ->
            val mediaType = contentType?.withoutParameters()
            if (mediaType != STATUSLIST_JWT) {
                try {
                    return@fetchOrGetCached parseStatusListCwt(bytes, status.uri, cert, onlyTrusted, atTime)
                } catch (err: IllegalArgumentException) {
                    if (mediaType == STATUSLIST_CWT) {
                        throw err
                    }
                }
            }
            parseStatusListJwt(bytes.decodeToString(), status.uri, cert, onlyTrusted, atTime)
        }.let { (item, error) ->
            if (item == null) {
                RevocationCheckResult(RevocationCheckState.UNKNOWN, false, error)
            } else if (item.data.expirationTime <= atTime) {
                RevocationCheckResult(
                    state = RevocationCheckState.UNKNOWN,
                    isTrusted = false,
                    error = error ?: IllegalStateException("Status list is expired at $atTime")
                )
            } else if (onlyTrusted && !item.isTrusted) {
                RevocationCheckResult(
                    state = RevocationCheckState.UNKNOWN,
                    isTrusted = false,
                    error = InvalidRequestException("Status list signature could not be verified")
                )
            } else {
                val compressedList = item.data as? CompressedStatusList
                    ?: return RevocationCheckResult(
                        state = RevocationCheckState.UNKNOWN,
                        isTrusted = false,
                        error = IllegalStateException(
                            "Cached revocation entry for ${status.uri} is not a StatusList"
                        ),
                    )
                val resolvedAggregationUri = if (item.isTrusted) {
                    compressedList.aggregationUri ?: safeCertAggregationUri(issuerCert)
                } else {
                    safeCertAggregationUri(issuerCert)
                }
                try {
                    val statusList = compressedList.decompress()
                    when (val code = statusList[status.idx]) {
                        0 -> RevocationCheckResult(
                            state = RevocationCheckState.VALID,
                            isTrusted = item.isTrusted,
                            error = error,
                            aggregationUri = resolvedAggregationUri,
                        )
                        1 -> RevocationCheckResult(
                            state = RevocationCheckState.INVALID,
                            isTrusted = item.isTrusted,
                            error = error,
                            aggregationUri = resolvedAggregationUri,
                        )
                        2 -> RevocationCheckResult(
                            state = RevocationCheckState.SUSPENDED,
                            isTrusted = item.isTrusted,
                            error = error,
                            aggregationUri = resolvedAggregationUri,
                        )
                        else -> RevocationCheckResult(
                            state = RevocationCheckState.UNKNOWN,
                            isTrusted = false,
                            error = IllegalStateException("Unknown revocation code $code")
                        )
                    }
                } catch (err: CancellationException) {
                    throw err
                } catch (err: Exception) {
                    RevocationCheckResult(RevocationCheckState.UNKNOWN, false, err)
                }
            }
        }
    }

    private suspend fun checkIdentifierList(
        status: RevocationStatus.IdentifierList,
        issuerCert: X509Cert?,
        onlyTrusted: Boolean,
        atTime: Instant,
        bypassCache: Boolean
    ): RevocationCheckResult {
        if (onlyTrusted && issuerCert == null) {
            Logger.e(TAG, "suspicious checkIdentifierList")
        }
        val cert = try {
            resolveTrustedRootCert(
                statusCert = status.certificate,
                issuerCert = issuerCert,
                onlyTrusted = onlyTrusted,
                atTime = atTime,
            )
        } catch (err: InvalidRequestException) {
            return RevocationCheckResult(RevocationCheckState.UNKNOWN, false, err)
        }
        val cacheKey = buildCacheKey(status.uri, trustedRootCert = cert, onlyTrusted = onlyTrusted)
        return fetchOrGetCached(
            uri = status.uri,
            cacheKey = cacheKey,
            atTime = atTime,
            acceptHeader = IDENTIFIERLIST_CWT.toString(),
            bypassCache = bypassCache
        ) { bytes, _ ->
            parseIdentifierListCwt(bytes, status.uri, cert, onlyTrusted, atTime)
        }.let { (item, error) ->
            if (item == null) {
                RevocationCheckResult(RevocationCheckState.UNKNOWN, false, error)
            } else if (item.data.expirationTime <= atTime) {
                RevocationCheckResult(
                    state = RevocationCheckState.UNKNOWN,
                    isTrusted = false,
                    error = error ?: IllegalStateException("Identifier list is expired at $atTime")
                )
            } else if (onlyTrusted && !item.isTrusted) {
                RevocationCheckResult(
                    state = RevocationCheckState.UNKNOWN,
                    isTrusted = false,
                    error = InvalidRequestException("Identifier list signature could not be verified")
                )
            } else {
                val identifierList = item.data as? IdentifierList
                    ?: return RevocationCheckResult(
                        state = RevocationCheckState.UNKNOWN,
                        isTrusted = false,
                        error = IllegalStateException(
                            "Cached revocation entry for ${status.uri} is not an IdentifierList"
                        ),
                    )
                val resolvedAggregationUri = if (item.isTrusted) {
                    identifierList.aggregationUri ?: safeCertAggregationUri(issuerCert)
                } else {
                    safeCertAggregationUri(issuerCert)
                }
                if (identifierList.contains(status.id)) {
                    RevocationCheckResult(
                        state = RevocationCheckState.INVALID,
                        isTrusted = item.isTrusted,
                        error = error,
                        aggregationUri = resolvedAggregationUri,
                    )
                } else {
                    RevocationCheckResult(
                        state = RevocationCheckState.VALID,
                        isTrusted = item.isTrusted,
                        error = error,
                        aggregationUri = resolvedAggregationUri,
                    )
                }
            }
        }
    }

    @CborSerializable
    internal data class StoredRevocationData(
        val lastModified: String?,
        val etag: String?,
        val isTrusted: Boolean,
        val data: RevocationData,
    ) {
        companion object
    }

    companion object {
        private const val TAG = "CachingRevocationChecker"
        private const val IDENTIFIER_LIST_CLAIM = 65530L
        private const val DEFAULT_MAX_AGGREGATED_LISTS = 64
        private const val MAX_REVOCATION_RESPONSE_BYTES = 16 * 1024 * 1024
        private const val MAX_AGGREGATION_DOCUMENT_BYTES = 2 * 1024 * 1024
        private val DEFAULT_HTTP_TIMEOUT: Duration = 10.seconds
        private val STATUSLIST_JWT = ContentType("application", "statuslist+jwt")
        private val STATUSLIST_CWT = ContentType("application", "statuslist+cwt")
        private val IDENTIFIERLIST_CWT = ContentType("application", "identifierlist+cwt")

        private val cacheTableSpec = StorageTableSpec(
            name = "RevocationCache",
            supportExpiration = true,
            supportPartitions = false
        )
    }
}
