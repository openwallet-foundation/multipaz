@file:OptIn(
    kotlin.time.ExperimentalTime::class,
    kotlin.js.ExperimentalWasmJsInterop::class,
    io.ktor.utils.io.InternalAPI::class,
)

package org.multipaz.tools.frontend.verifier

import io.ktor.client.engine.HttpClientEngineBase
import io.ktor.client.engine.HttpClientEngineCapability
import io.ktor.client.engine.HttpClientEngineConfig
import io.ktor.client.engine.callContext
import io.ktor.client.plugins.HttpTimeoutCapability
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import io.ktor.util.date.GMTDate
import io.ktor.utils.io.ByteReadChannel
import kotlinx.browser.window
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.await
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.Cdn
import org.multipaz.cbor.CdnGeneratorOptions
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.revocation.RevocationAggregationResult
import org.multipaz.revocation.RevocationCheckResult
import org.multipaz.revocation.RevocationStatus
import org.multipaz.trustmanagement.TrustResult
import org.multipaz.util.fromBase64
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toHex
import org.w3c.fetch.RequestInit
import kotlin.time.Clock
import kotlin.time.Instant

internal const val MAX_REVOCATION_ARTIFACT_BYTES = 2 * 1024 * 1024
internal const val MAX_REVOCATION_DIAGNOSTIC_CBOR_BYTES = 256 * 1024
internal const val MAX_REVOCATION_DIAGNOSTIC_TEXT_CHARS = 256 * 1024
internal const val MAX_REVOCATION_RAW_PREVIEW_CHARS = 128 * 1024
internal const val MAX_REVOCATION_HASH_LINK_BYTES = 65_536
private const val MAX_REVOCATION_SIGNER_CERTS = 16
private const val CWT_ISS_CLAIM = 1L
private const val CWT_SUB_CLAIM = 2L
private const val CWT_EXP_CLAIM = 4L
private const val CWT_IAT_CLAIM = 6L
private const val CWT_IDENTIFIER_LIST_CLAIM = 65530L
private const val CWT_STATUS_LIST_CLAIM = 65533L
private const val CWT_TTL_CLAIM = 65534L
private val COMPACT_JWS_REGEX = Regex("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*$")
private val PRETTY_REVOCATION_JSON = Json {
    prettyPrint = true
    ignoreUnknownKeys = true
}

internal enum class RevocationArtifactKind(val displayLabel: String) {
    STATUS_LIST_CWT("Token Status List (CWT)"),
    IDENTIFIER_LIST_CWT("ISO Identifier List (CWT)"),
    STATUS_LIST_JWT("Token Status List (JWT)"),
    AGGREGATION_MANIFEST("Revocation Aggregation Manifest (JSON)"),
    EMBEDDED_CERTIFICATE("Embedded Status Signing Certificate (X.509)"),
    UNKNOWN("Revocation Artifact"),
}

internal data class RevocationFetchedArtifact(
    val uri: String,
    val acceptHeader: String? = null,
    val statusCode: Int,
    val responseContentType: String? = null,
    val etag: String? = null,
    val lastModified: String? = null,
    val bodyBytes: ByteArray,
    val totalByteCount: Int = bodyBytes.size,
    val bodyTruncated: Boolean = false,
    val fetchedAt: Instant,
    val wasNotModified: Boolean = false,
    val kind: RevocationArtifactKind = RevocationArtifactKind.UNKNOWN,
    val embeddedCert: X509Cert? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RevocationFetchedArtifact) return false
        return uri == other.uri &&
            acceptHeader == other.acceptHeader &&
            statusCode == other.statusCode &&
            responseContentType == other.responseContentType &&
            etag == other.etag &&
            lastModified == other.lastModified &&
            bodyBytes.contentEquals(other.bodyBytes) &&
            totalByteCount == other.totalByteCount &&
            bodyTruncated == other.bodyTruncated &&
            fetchedAt == other.fetchedAt &&
            wasNotModified == other.wasNotModified &&
            kind == other.kind &&
            embeddedCert == other.embeddedCert
    }

    override fun hashCode(): Int {
        var result = uri.hashCode()
        result = 31 * result + (acceptHeader?.hashCode() ?: 0)
        result = 31 * result + statusCode
        result = 31 * result + (responseContentType?.hashCode() ?: 0)
        result = 31 * result + (etag?.hashCode() ?: 0)
        result = 31 * result + (lastModified?.hashCode() ?: 0)
        result = 31 * result + bodyBytes.contentHashCode()
        result = 31 * result + totalByteCount
        result = 31 * result + bodyTruncated.hashCode()
        result = 31 * result + fetchedAt.hashCode()
        result = 31 * result + wasNotModified.hashCode()
        result = 31 * result + kind.hashCode()
        result = 31 * result + (embeddedCert?.hashCode() ?: 0)
        return result
    }
}

internal data class RevocationArtifactReference(
    val sourceLabel: String,
    val statusUri: String? = null,
    val aggregationUri: String? = null,
    val prefetchedListUris: List<String> = emptyList(),
    val embeddedCertificate: X509Cert? = null,
    val liveState: LiveRevocationCheckState? = null,
)

internal data class RevocationArtifactDiagnostic(
    val summaryLines: List<String> = emptyList(),
    val diagnosticText: String = "",
    val isCborDiagnostic: Boolean = false,
    val cborByteCount: Int? = null,
    val signerCertChain: X509CertChain? = null,
    val warningMessage: String? = null,
)

internal data class RevocationDisplayItem(
    val artifact: RevocationFetchedArtifact,
    val referencedBy: List<String>,
)

internal data class RevocationMissingUriNotice(
    val uri: String,
    val referencedBy: List<String>,
    val reason: String,
)

internal data class RevocationDisplayCollection(
    val items: List<RevocationDisplayItem>,
    val uncapturedUris: List<RevocationMissingUriNotice>,
)

internal data class RevocationProxyFetchRequest(
    val url: String,
    val accept: String? = null,
    val ifNoneMatch: String? = null,
    val ifModifiedSince: String? = null,
)

internal data class RevocationProxyFetchResponse(
    val status: Int,
    val contentType: String? = null,
    val etag: String? = null,
    val lastModified: String? = null,
    val bodyBase64: String? = null,
)

internal data class LiveRevocationCheckState(
    val isLoading: Boolean = false,
    val result: RevocationCheckResult? = null,
    val checkedAt: Instant? = null,
    val issuerAggregationUri: String? = null,
    val aggregationPrefetching: Boolean = false,
    val aggregationResult: RevocationAggregationResult? = null,
    val errorMessage: String? = null,
    val fetchedArtifacts: Map<String, RevocationFetchedArtifact> = emptyMap(),
)

internal class RevocationArtifactStore(
    private val maxEntries: Int = 64,
    private val nowProvider: () -> Instant = { Clock.System.now() },
) {
    init {
        require(maxEntries > 0) { "maxEntries must be positive" }
    }

    private val entries = LinkedHashMap<String, RevocationFetchedArtifact>()

    fun record(
        uri: String,
        acceptHeader: String?,
        response: RevocationProxyFetchResponse,
        decodedBody: ByteArray,
    ): RevocationFetchedArtifact {
        val now = nowProvider()
        val prev = entries[uri]
        val artifact = if (response.status == 304) {
            if (prev != null && prev.bodyBytes.isNotEmpty()) {
                val mergedContentType = response.contentType?.takeIf { it.isNotBlank() } ?: prev.responseContentType
                val mergedAccept = acceptHeader ?: prev.acceptHeader
                RevocationFetchedArtifact(
                    uri = uri,
                    acceptHeader = mergedAccept,
                    statusCode = 304,
                    responseContentType = mergedContentType,
                    etag = response.etag?.takeIf { it.isNotBlank() } ?: prev.etag,
                    lastModified = response.lastModified?.takeIf { it.isNotBlank() } ?: prev.lastModified,
                    bodyBytes = prev.bodyBytes,
                    totalByteCount = prev.totalByteCount,
                    bodyTruncated = prev.bodyTruncated,
                    fetchedAt = now,
                    wasNotModified = true,
                    kind = classifyRevocationArtifact(
                        responseContentType = mergedContentType,
                        acceptHeader = mergedAccept,
                        bodyBytes = prev.bodyBytes,
                        statusCode = 304,
                    ),
                )
            } else {
                RevocationFetchedArtifact(
                    uri = uri,
                    acceptHeader = acceptHeader,
                    statusCode = 304,
                    responseContentType = response.contentType?.takeIf { it.isNotBlank() },
                    etag = response.etag?.takeIf { it.isNotBlank() },
                    lastModified = response.lastModified?.takeIf { it.isNotBlank() },
                    bodyBytes = ByteArray(0),
                    totalByteCount = 0,
                    bodyTruncated = false,
                    fetchedAt = now,
                    wasNotModified = true,
                    kind = classifyRevocationArtifact(
                        responseContentType = response.contentType,
                        acceptHeader = acceptHeader,
                        bodyBytes = ByteArray(0),
                        statusCode = 304,
                    ),
                )
            }
        } else {
            val truncated = decodedBody.size > MAX_REVOCATION_ARTIFACT_BYTES
            val storedBytes = if (truncated) decodedBody.copyOf(MAX_REVOCATION_ARTIFACT_BYTES) else decodedBody
            val contentType = response.contentType?.takeIf { it.isNotBlank() }
            RevocationFetchedArtifact(
                uri = uri,
                acceptHeader = acceptHeader,
                statusCode = response.status,
                responseContentType = contentType,
                etag = response.etag?.takeIf { it.isNotBlank() },
                lastModified = response.lastModified?.takeIf { it.isNotBlank() },
                bodyBytes = storedBytes,
                totalByteCount = decodedBody.size,
                bodyTruncated = truncated,
                fetchedAt = now,
                wasNotModified = false,
                kind = classifyRevocationArtifact(
                    responseContentType = contentType,
                    acceptHeader = acceptHeader,
                    bodyBytes = storedBytes,
                    statusCode = response.status,
                ),
            )
        }
        entries.remove(uri)
        entries[uri] = artifact
        while (entries.size > maxEntries) {
            val oldestKey = entries.keys.firstOrNull() ?: break
            entries.remove(oldestKey)
        }
        return artifact
    }

    fun get(uri: String): RevocationFetchedArtifact? = entries[uri]

    fun getAll(uris: Collection<String>): Map<String, RevocationFetchedArtifact> {
        val result = linkedMapOf<String, RevocationFetchedArtifact>()
        for (uri in uris) {
            entries[uri]?.let { result[uri] = it }
        }
        return result
    }

    fun snapshot(): Map<String, RevocationFetchedArtifact> = LinkedHashMap(entries)

    fun clear() {
        entries.clear()
    }
}

/**
 * Ktor [HttpClientEngineBase] that tunnels GET requests from [org.multipaz.revocation.CachingRevocationChecker]
 * through the same-origin `/api/verifier/revocation-fetch` SSRF-safe server proxy so issuers
 * without CORS headers remain checkable in-browser.
 */
internal class RevocationProxyHttpClientEngine(
    private val endpointUrl: String = "/api/verifier/revocation-fetch",
    private val artifactStore: RevocationArtifactStore? = null,
    private val fetcher: suspend (RevocationProxyFetchRequest) -> RevocationProxyFetchResponse = { req ->
        fetchViaWindowFetch(endpointUrl, req)
    },
) : HttpClientEngineBase("revocation-proxy") {
    override val config: HttpClientEngineConfig = HttpClientEngineConfig()
    override val supportedCapabilities: Set<HttpClientEngineCapability<*>> = setOf(HttpTimeoutCapability)

    override suspend fun execute(data: HttpRequestData): HttpResponseData {
        val context = callContext()
        if (data.method != HttpMethod.Get) {
            throw UnsupportedOperationException("Revocation proxy engine only supports GET requests")
        }
        val proxyRequest = RevocationProxyFetchRequest(
            url = data.url.toString(),
            accept = data.headers[HttpHeaders.Accept],
            ifNoneMatch = data.headers[HttpHeaders.IfNoneMatch],
            ifModifiedSince = data.headers[HttpHeaders.IfModifiedSince],
        )
        val proxyResponse = fetcher(proxyRequest)
        val headerMap = linkedMapOf<String, List<String>>()
        proxyResponse.contentType?.takeIf { it.isNotBlank() }?.let {
            headerMap[HttpHeaders.ContentType] = listOf(it)
        }
        proxyResponse.etag?.takeIf { it.isNotBlank() }?.let {
            headerMap[HttpHeaders.ETag] = listOf(it)
        }
        proxyResponse.lastModified?.takeIf { it.isNotBlank() }?.let {
            headerMap[HttpHeaders.LastModified] = listOf(it)
        }
        val headers = if (headerMap.isEmpty()) {
            Headers.Empty
        } else {
            headersOf(*headerMap.entries.map { it.key to it.value }.toTypedArray())
        }
        val bodyBytes = proxyResponse.bodyBase64?.takeIf { it.isNotEmpty() }?.fromBase64() ?: ByteArray(0)
        artifactStore?.record(
            uri = proxyRequest.url,
            acceptHeader = proxyRequest.accept,
            response = proxyResponse,
            decodedBody = bodyBytes,
        )
        val bodyChannel = if (bodyBytes.isEmpty()) ByteReadChannel.Empty else ByteReadChannel(bodyBytes)
        return HttpResponseData(
            statusCode = HttpStatusCode.fromValue(proxyResponse.status),
            requestTime = GMTDate(),
            headers = headers,
            version = HttpProtocolVersion.HTTP_1_1,
            body = bodyChannel,
            callContext = context,
        )
    }

    companion object {
        private val proxyJson = Json { ignoreUnknownKeys = true }

        private suspend fun fetchViaWindowFetch(
            endpointUrl: String,
            request: RevocationProxyFetchRequest,
        ): RevocationProxyFetchResponse {
            val init = js("({})").unsafeCast<RequestInit>()
            init.method = "POST"
            init.headers = org.w3c.fetch.Headers().apply {
                append("Content-Type", "application/json")
            }
            init.body = Json.encodeToString(
                buildJsonObject {
                    put("url", request.url)
                    request.accept?.let { put("accept", it) }
                    request.ifNoneMatch?.let { put("ifNoneMatch", it) }
                    request.ifModifiedSince?.let { put("ifModifiedSince", it) }
                }
            )
            val response = window.fetch(endpointUrl, init).await()
            val text = response.text().await()
            if (!response.ok) {
                val errMsg = try {
                    val obj = proxyJson.parseToJsonElement(text).jsonObject
                    obj["error"]?.jsonPrimitive?.content ?: obj["message"]?.jsonPrimitive?.content
                } catch (_: Throwable) {
                    null
                }
                throw IllegalStateException(errMsg ?: "Revocation proxy failed (HTTP ${response.status})")
            }
            val obj = proxyJson.parseToJsonElement(text).jsonObject
            return RevocationProxyFetchResponse(
                status = obj["status"]?.jsonPrimitive?.intOrNull
                    ?: throw IllegalStateException("Malformed revocation proxy response: missing status"),
                contentType = obj["contentType"]?.jsonPrimitive?.takeIf { it.isString }?.content,
                etag = obj["etag"]?.jsonPrimitive?.takeIf { it.isString }?.content,
                lastModified = obj["lastModified"]?.jsonPrimitive?.takeIf { it.isString }?.content,
                bodyBase64 = obj["bodyBase64"]?.jsonPrimitive?.takeIf { it.isString }?.content,
            )
        }
    }
}

/**
 * Returns the trusted root CA [X509Cert] only when [trustResult] explicitly verified trust.
 *
 * Security invariant: never returns an untrusted chain root certificate, because passing an
 * untrusted root into [org.multipaz.revocation.CachingRevocationChecker] would cause it to verify
 * status-list signatures against that untrusted root and report `isTrusted = true`.
 */
internal fun resolveTrustedIssuerRootCert(trustResult: TrustResult?): X509Cert? {
    if (trustResult == null || !trustResult.isTrusted) {
        return null
    }
    return trustResult.trustPoints.firstOrNull()?.certificate
}

/**
 * Extracts `1.0.23220.4.2.1` (`revocationAggregationUri`) strictly from a verified trusted root
 * certificate, returning `null` if absent, malformed, or untrusted.
 */
internal fun extractTrustedIssuerAggregationUri(trustResult: TrustResult?): String? {
    val trustedRoot = resolveTrustedIssuerRootCert(trustResult) ?: return null
    return try {
        trustedRoot.revocationAggregationUri
    } catch (e: CancellationException) {
        throw e
    } catch (_: IllegalArgumentException) {
        null
    }
}

internal fun revocationStatusUri(status: RevocationStatus?): String? = when (status) {
    is RevocationStatus.StatusList -> status.uri
    is RevocationStatus.IdentifierList -> status.uri
    else -> null
}

internal fun revocationStatusEmbeddedCert(status: RevocationStatus?): X509Cert? = when (status) {
    is RevocationStatus.StatusList -> status.certificate
    is RevocationStatus.IdentifierList -> status.certificate
    else -> null
}

internal fun isCompactJwsToken(text: String): Boolean =
    COMPACT_JWS_REGEX.matches(text.trim())

internal fun classifyRevocationArtifact(
    responseContentType: String?,
    acceptHeader: String?,
    bodyBytes: ByteArray,
    statusCode: Int = 200,
): RevocationArtifactKind {
    if (statusCode != 200 && statusCode != 304) {
        return RevocationArtifactKind.UNKNOWN
    }
    val mediaType = responseContentType?.substringBefore(';')?.trim()?.lowercase()
    when (mediaType) {
        "application/statuslist+cwt" -> return RevocationArtifactKind.STATUS_LIST_CWT
        "application/identifierlist+cwt" -> return RevocationArtifactKind.IDENTIFIER_LIST_CWT
        "application/statuslist+jwt", "application/jwt" -> return RevocationArtifactKind.STATUS_LIST_JWT
        "application/json", "text/json" -> return RevocationArtifactKind.AGGREGATION_MANIFEST
    }
    if (mediaType != null && mediaType.endsWith("+json")) {
        return RevocationArtifactKind.AGGREGATION_MANIFEST
    }

    if (bodyBytes.isNotEmpty()) {
        if (bodyBytes.size <= MAX_REVOCATION_DIAGNOSTIC_CBOR_BYTES) {
            val cwtKind = classifyCwtPayloadKind(bodyBytes)
            if (cwtKind != null) {
                return cwtKind
            }
        }
        if (bodyBytes.size <= MAX_REVOCATION_DIAGNOSTIC_TEXT_CHARS) {
            val text = try {
                bodyBytes.decodeToString().trim()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (_: Throwable) {
                ""
            }
            if (text.startsWith("{")) {
                val hasStatusLists = try {
                    validateJsonNestingDepth(text)
                    val obj = PRETTY_REVOCATION_JSON.parseToJsonElement(text) as? JsonObject
                    obj != null && (obj.containsKey("status_lists") || acceptHeader?.contains("application/json", ignoreCase = true) == true)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Error) {
                    throw e
                } catch (_: Throwable) {
                    false
                }
                if (hasStatusLists) {
                    return RevocationArtifactKind.AGGREGATION_MANIFEST
                }
            } else if (isCompactJwsToken(text)) {
                return RevocationArtifactKind.STATUS_LIST_JWT
            }
        }
    }

    val acceptLower = acceptHeader?.lowercase().orEmpty()
    return when {
        "application/identifierlist+cwt" in acceptLower -> RevocationArtifactKind.IDENTIFIER_LIST_CWT
        "application/statuslist+cwt" in acceptLower -> RevocationArtifactKind.STATUS_LIST_CWT
        "application/statuslist+jwt" in acceptLower -> RevocationArtifactKind.STATUS_LIST_JWT
        "application/json" in acceptLower -> RevocationArtifactKind.AGGREGATION_MANIFEST
        else -> RevocationArtifactKind.UNKNOWN
    }
}

private fun classifyCwtPayloadKind(bytes: ByteArray): RevocationArtifactKind? {
    val sign1 = decodeCoseSign1OrNull(bytes) ?: return null
    val typ = (sign1.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_TYP)] as? Tstr)?.value?.lowercase()
    if (typ == "application/identifierlist+cwt") return RevocationArtifactKind.IDENTIFIER_LIST_CWT
    if (typ == "application/statuslist+cwt") return RevocationArtifactKind.STATUS_LIST_CWT
    val payload = sign1.payload ?: return null
    val body = try {
        Cbor.decode(payload) as? CborMap
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (_: Throwable) {
        null
    } ?: return null
    return when {
        body.hasKey(CWT_IDENTIFIER_LIST_CLAIM) -> RevocationArtifactKind.IDENTIFIER_LIST_CWT
        body.hasKey(CWT_STATUS_LIST_CLAIM) -> RevocationArtifactKind.STATUS_LIST_CWT
        else -> null
    }
}

private fun decodeCoseSign1OrNull(bytes: ByteArray): CoseSign1? = try {
    val item = Cbor.decode(bytes)
    val unwrapped = if (item is Tagged && item.tagNumber == Tagged.COSE_SIGN1) {
        item.taggedItem
    } else {
        item
    }
    unwrapped.asCoseSign1
} catch (e: CancellationException) {
    throw e
} catch (e: Error) {
    throw e
} catch (_: Throwable) {
    null
}

internal fun extractRawArtifactText(artifact: RevocationFetchedArtifact): String {
    if (artifact.kind == RevocationArtifactKind.EMBEDDED_CERTIFICATE && artifact.embeddedCert != null) {
        return artifact.embeddedCert.toPem()
    }
    if (artifact.bodyBytes.isEmpty()) {
        return ""
    }
    return when (artifact.kind) {
        RevocationArtifactKind.STATUS_LIST_JWT,
        RevocationArtifactKind.AGGREGATION_MANIFEST -> artifact.bodyBytes.decodeToString().trim()
        RevocationArtifactKind.STATUS_LIST_CWT,
        RevocationArtifactKind.IDENTIFIER_LIST_CWT,
        RevocationArtifactKind.EMBEDDED_CERTIFICATE -> artifact.bodyBytes.toHex()
        RevocationArtifactKind.UNKNOWN -> {
            val mediaLower = artifact.responseContentType?.lowercase().orEmpty()
            if ("json" in mediaLower || "jwt" in mediaLower || "text/" in mediaLower) {
                artifact.bodyBytes.decodeToString().trim()
            } else {
                artifact.bodyBytes.toHex()
            }
        }
    }
}

internal fun buildRawArtifactDisplayText(artifact: RevocationFetchedArtifact): Pair<String, Boolean> {
    val raw = extractRawArtifactText(artifact)
    if (raw.isEmpty()) {
        return "" to false
    }
    return if (raw.length > MAX_REVOCATION_RAW_PREVIEW_CHARS) {
        val label = if (artifact.kind == RevocationArtifactKind.EMBEDDED_CERTIFICATE) {
            "full certificate"
        } else {
            "full payload"
        }
        raw.take(MAX_REVOCATION_RAW_PREVIEW_CHARS) + "\n... [truncated for display — $label copied via Copy]" to true
    } else {
        raw to false
    }
}

internal fun decodeRevocationArtifactDiagnostic(
    artifact: RevocationFetchedArtifact,
): RevocationArtifactDiagnostic {
    if (artifact.kind == RevocationArtifactKind.EMBEDDED_CERTIFICATE && artifact.embeddedCert != null) {
        val cert = artifact.embeddedCert
        return RevocationArtifactDiagnostic(
            summaryLines = listOf(
                "Subject: ${cert.subject.name}",
                "Issuer: ${cert.issuer.name}",
                "Validity: ${formatInstant(cert.validityNotBefore)} → ${formatInstant(cert.validityNotAfter)}",
            ),
            diagnosticText = cert.toPem(),
            isCborDiagnostic = false,
            signerCertChain = X509CertChain(listOf(cert)),
        )
    }
    if (artifact.bodyBytes.isEmpty()) {
        val msg = if (artifact.wasNotModified) {
            "HTTP 304 Not Modified — response body was served from browser cache before artifacts were captured in this session. Click 'Bypass Cache' to fetch and inspect the raw token."
        } else {
            "HTTP ${artifact.statusCode} response returned an empty body."
        }
        return RevocationArtifactDiagnostic(warningMessage = msg)
    }
    if (artifact.bodyTruncated) {
        return RevocationArtifactDiagnostic(
            warningMessage = "Payload (${artifact.totalByteCount} bytes) exceeds 2 MiB inline buffer limit.",
        )
    }

    return when (artifact.kind) {
        RevocationArtifactKind.STATUS_LIST_CWT,
        RevocationArtifactKind.IDENTIFIER_LIST_CWT -> decodeCwtRevocationDiagnostic(artifact)

        RevocationArtifactKind.STATUS_LIST_JWT -> decodeJwtRevocationDiagnostic(artifact)

        RevocationArtifactKind.AGGREGATION_MANIFEST -> decodeJsonRevocationDiagnostic(
            artifact = artifact,
            expectAggregationManifest = true,
        )

        RevocationArtifactKind.EMBEDDED_CERTIFICATE -> RevocationArtifactDiagnostic()

        RevocationArtifactKind.UNKNOWN -> {
            val mediaLower = artifact.responseContentType?.lowercase().orEmpty()
            if ("json" in mediaLower) {
                decodeJsonRevocationDiagnostic(artifact, expectAggregationManifest = false)
            } else if ("jwt" in mediaLower || "text/" in mediaLower) {
                val text = artifact.bodyBytes.decodeToString().trim()
                if (isCompactJwsToken(text)) {
                    decodeJwtRevocationDiagnostic(artifact)
                } else {
                    RevocationArtifactDiagnostic(
                        diagnosticText = text.take(MAX_REVOCATION_RAW_PREVIEW_CHARS),
                    )
                }
            } else {
                decodeCwtRevocationDiagnostic(artifact)
            }
        }
    }
}

private fun decodeCwtRevocationDiagnostic(artifact: RevocationFetchedArtifact): RevocationArtifactDiagnostic {
    if (artifact.bodyBytes.size > MAX_REVOCATION_DIAGNOSTIC_CBOR_BYTES) {
        return RevocationArtifactDiagnostic(
            cborByteCount = artifact.bodyBytes.size,
            warningMessage = "CBOR artifact is ${artifact.bodyBytes.size} bytes (> ${MAX_REVOCATION_DIAGNOSTIC_CBOR_BYTES / 1024} KiB inline diagnostic limit).",
        )
    }
    return try {
        val cbor = Cbor.decode(artifact.bodyBytes)
        val outerDiag = Cdn.encode(cbor, CdnGeneratorOptions.Pretty)
        val sign1 = decodeCoseSign1OrNull(artifact.bodyBytes)
        if (sign1 == null) {
            return RevocationArtifactDiagnostic(
                diagnosticText = outerDiag,
                isCborDiagnostic = true,
                cborByteCount = artifact.bodyBytes.size,
            )
        }
        val rawChain = (sign1.protectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
            ?: sign1.unprotectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel])?.let { item ->
            try {
                X509CertChain.fromDataItem(item)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (_: Throwable) {
                null
            }
        }
        val cappedChain = rawChain?.let { chain ->
            if (chain.certificates.size > MAX_REVOCATION_SIGNER_CERTS) {
                X509CertChain(chain.certificates.take(MAX_REVOCATION_SIGNER_CERTS))
            } else {
                chain
            }
        }
        val payloadBytes = sign1.payload
        val payloadItem = if (payloadBytes != null && payloadBytes.size <= MAX_REVOCATION_DIAGNOSTIC_CBOR_BYTES) {
            try {
                Cbor.decode(payloadBytes)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (_: Throwable) {
                null
            }
        } else {
            null
        }

        val summaryLines = mutableListOf<String>()
        val protectedTyp = (sign1.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_TYP)] as? Tstr)?.value
        if (!protectedTyp.isNullOrBlank()) {
            summaryLines += "COSE typ: $protectedTyp"
        }
        if (payloadItem is CborMap) {
            payloadItem.getOrNull(CWT_ISS_CLAIM)?.let { iss ->
                summaryLines += "iss: ${(iss as? Tstr)?.value ?: Cdn.encode(iss, CdnGeneratorOptions.Default)}"
            }
            payloadItem.getOrNull(CWT_SUB_CLAIM)?.let { sub ->
                summaryLines += "sub: ${(sub as? Tstr)?.value ?: Cdn.encode(sub, CdnGeneratorOptions.Default)}"
            }
            payloadItem.getOrNull(CWT_IAT_CLAIM)?.let { iat ->
                summaryLines += "iat: ${Cdn.encode(iat, CdnGeneratorOptions.Default)}"
            }
            payloadItem.getOrNull(CWT_EXP_CLAIM)?.let { exp ->
                summaryLines += "exp: ${Cdn.encode(exp, CdnGeneratorOptions.Default)}"
            }
            payloadItem.getOrNull(CWT_TTL_CLAIM)?.let { ttl ->
                summaryLines += "ttl: ${Cdn.encode(ttl, CdnGeneratorOptions.Default)}s"
            }
            val statusClaim = payloadItem.getOrNull(CWT_STATUS_LIST_CLAIM) as? CborMap
            if (statusClaim != null) {
                val bits = statusClaim.getOrNull("bits")?.let { Cdn.encode(it, CdnGeneratorOptions.Default) }
                val lstLen = (statusClaim.getOrNull("lst") as? org.multipaz.cbor.Bstr)?.value?.size
                val aggUri = (statusClaim.getOrNull("aggregation_uri") as? Tstr)?.value
                summaryLines += buildString {
                    append("status_list:")
                    if (bits != null) append(" bits=$bits")
                    if (lstLen != null) append(" lst=$lstLen bytes")
                }
                if (!aggUri.isNullOrBlank()) {
                    summaryLines += "aggregation_uri: $aggUri"
                }
            }
            val idClaim = payloadItem.getOrNull(CWT_IDENTIFIER_LIST_CLAIM) as? CborMap
            if (idClaim != null) {
                val count = (idClaim.getOrNull("identifiers") as? CborMap)?.items?.size
                val aggUri = (idClaim.getOrNull("aggregation_uri") as? Tstr)?.value
                if (count != null) {
                    summaryLines += "identifier_list: $count revoked identifier(s)"
                }
                if (!aggUri.isNullOrBlank()) {
                    summaryLines += "aggregation_uri: $aggUri"
                }
            }
        }

        val combinedDiag = buildString {
            if (sign1.protectedHeaders.isNotEmpty()) {
                appendLine("# COSE_Sign1 Protected Headers")
                appendLine(Cdn.encode(sign1.protectedHeaders.toCborMap(), CdnGeneratorOptions.Pretty))
                appendLine()
            }
            if (payloadItem != null) {
                appendLine("# CWT Claims Payload (decoded)")
                appendLine(Cdn.encode(payloadItem, CdnGeneratorOptions.Pretty))
                appendLine()
            }
            appendLine("# Full COSE_Sign1 Envelope")
            append(outerDiag)
        }.trimEnd()

        RevocationArtifactDiagnostic(
            summaryLines = summaryLines,
            diagnosticText = combinedDiag,
            isCborDiagnostic = true,
            cborByteCount = artifact.bodyBytes.size,
            signerCertChain = cappedChain,
        )
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: Throwable) {
        RevocationArtifactDiagnostic(
            warningMessage = "Failed to decode CBOR/CWT artifact: ${e.message ?: e.toString()}",
        )
    }
}

private fun decodeJwtRevocationDiagnostic(artifact: RevocationFetchedArtifact): RevocationArtifactDiagnostic {
    val text = try {
        artifact.bodyBytes.decodeToString().trim()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: Throwable) {
        return RevocationArtifactDiagnostic(
            warningMessage = "Failed to decode UTF-8 JWT payload: ${e.message ?: e.toString()}",
        )
    }
    if (text.length > MAX_REVOCATION_DIAGNOSTIC_TEXT_CHARS) {
        return RevocationArtifactDiagnostic(
            warningMessage = "JWT artifact is ${text.length} chars (> ${MAX_REVOCATION_DIAGNOSTIC_TEXT_CHARS / 1024} KiB inline diagnostic limit).",
        )
    }
    val parts = text.split('.')
    if (parts.size != 3 || !isCompactJwsToken(text)) {
        return RevocationArtifactDiagnostic(
            diagnosticText = text,
            warningMessage = if (artifact.statusCode >= 400) {
                "HTTP ${artifact.statusCode} non-JWT response body."
            } else {
                "Response is not a compact 3-part JWT; showing raw text."
            },
        )
    }
    return try {
        val headerStr = parts[0].fromBase64Url().decodeToString()
        val payloadStr = parts[1].fromBase64Url().decodeToString()
        validateJsonNestingDepth(headerStr)
        validateJsonNestingDepth(payloadStr)
        val headerEl = PRETTY_REVOCATION_JSON.parseToJsonElement(headerStr)
        val payloadEl = PRETTY_REVOCATION_JSON.parseToJsonElement(payloadStr)
        val headerObj = headerEl as? JsonObject
        val payloadObj = payloadEl as? JsonObject

        val rawChain = headerObj?.get("x5c")?.let { x5cEl ->
            try {
                X509CertChain.fromX5c(x5cEl)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Error) {
                throw e
            } catch (_: Throwable) {
                null
            }
        }
        val cappedChain = rawChain?.let { chain ->
            if (chain.certificates.size > MAX_REVOCATION_SIGNER_CERTS) {
                X509CertChain(chain.certificates.take(MAX_REVOCATION_SIGNER_CERTS))
            } else {
                chain
            }
        }

        val summaryLines = mutableListOf<String>()
        (headerObj?.get("typ") as? JsonPrimitive)?.takeIf { it.isString }?.content?.let {
            summaryLines += "typ: $it"
        }
        (headerObj?.get("alg") as? JsonPrimitive)?.takeIf { it.isString }?.content?.let {
            summaryLines += "alg: $it"
        }
        (payloadObj?.get("iss") as? JsonPrimitive)?.takeIf { it.isString }?.content?.let {
            summaryLines += "iss: $it"
        }
        (payloadObj?.get("sub") as? JsonPrimitive)?.takeIf { it.isString }?.content?.let {
            summaryLines += "sub: $it"
        }
        (payloadObj?.get("ttl") as? JsonPrimitive)?.longOrNull?.let { summaryLines += "ttl: ${it}s" }
        (payloadObj?.get("status_list") as? JsonObject)?.let { slObj ->
            val bits = (slObj["bits"] as? JsonPrimitive)?.intOrNull
            val lstLen = (slObj["lst"] as? JsonPrimitive)?.takeIf { it.isString }?.content?.length
            val aggUri = (slObj["aggregation_uri"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            summaryLines += buildString {
                append("status_list:")
                if (bits != null) append(" bits=$bits")
                if (lstLen != null) append(" lst=${lstLen} chars (base64url)")
            }
            if (!aggUri.isNullOrBlank()) {
                summaryLines += "aggregation_uri: $aggUri"
            }
        }

        val formatted = buildString {
            appendLine("// JWT Protected Header")
            appendLine(PRETTY_REVOCATION_JSON.encodeToString(JsonElement.serializer(), headerEl))
            appendLine()
            appendLine("// JWT Claims Payload")
            appendLine(PRETTY_REVOCATION_JSON.encodeToString(JsonElement.serializer(), payloadEl))
            appendLine()
            appendLine("// Signature")
            append("${parts[2].length} base64url chars")
        }.trimEnd()

        RevocationArtifactDiagnostic(
            summaryLines = summaryLines,
            diagnosticText = formatted,
            isCborDiagnostic = false,
            signerCertChain = cappedChain,
        )
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: Throwable) {
        RevocationArtifactDiagnostic(
            warningMessage = "Failed to decode JWT sections: ${e.message ?: e.toString()}",
            diagnosticText = text.take(MAX_REVOCATION_RAW_PREVIEW_CHARS),
        )
    }
}

private fun decodeJsonRevocationDiagnostic(
    artifact: RevocationFetchedArtifact,
    expectAggregationManifest: Boolean,
): RevocationArtifactDiagnostic {
    val text = try {
        artifact.bodyBytes.decodeToString().trim()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: Throwable) {
        return RevocationArtifactDiagnostic(
            warningMessage = "Failed to decode UTF-8 JSON payload: ${e.message ?: e.toString()}",
        )
    }
    if (text.length > MAX_REVOCATION_DIAGNOSTIC_TEXT_CHARS) {
        return RevocationArtifactDiagnostic(
            warningMessage = "JSON artifact is ${text.length} chars (> ${MAX_REVOCATION_DIAGNOSTIC_TEXT_CHARS / 1024} KiB inline diagnostic limit).",
        )
    }
    return try {
        validateJsonNestingDepth(text)
        val el = PRETTY_REVOCATION_JSON.parseToJsonElement(text)
        val summaryLines = mutableListOf<String>()
        val obj = el as? JsonObject
        val statusLists = obj?.get("status_lists") as? JsonArray
        if (expectAggregationManifest) {
            if (statusLists != null) {
                summaryLines += "Advertised lists: ${statusLists.size}"
            } else {
                summaryLines += "JSON response does not contain 'status_lists' array"
            }
        }
        RevocationArtifactDiagnostic(
            summaryLines = summaryLines,
            diagnosticText = PRETTY_REVOCATION_JSON.encodeToString(JsonElement.serializer(), el),
            isCborDiagnostic = false,
        )
    } catch (e: CancellationException) {
        throw e
    } catch (e: Error) {
        throw e
    } catch (e: Throwable) {
        RevocationArtifactDiagnostic(
            diagnosticText = text.take(MAX_REVOCATION_RAW_PREVIEW_CHARS),
            warningMessage = "Failed to parse JSON artifact: ${e.message ?: e.toString()}",
        )
    }
}

private fun Map<org.multipaz.cose.CoseLabel, org.multipaz.cbor.DataItem>.toCborMap(): org.multipaz.cbor.DataItem {
    val builder = CborMap.builder()
    for ((label, value) in this) {
        when (label) {
            is CoseNumberLabel -> builder.put(label.number, value)
            is org.multipaz.cose.CoseTextLabel -> builder.put(label.text, value)
        }
    }
    return builder.end().build()
}

private enum class RevocationUriRole {
    STATUS_LIST,
    AGGREGATION_MANIFEST,
    PREFETCHED_CHILD,
}

internal fun collectRevocationArtifactsForDisplay(
    references: List<RevocationArtifactReference>,
    store: RevocationArtifactStore?,
): RevocationDisplayCollection {
    val itemsByKey = linkedMapOf<String, Pair<RevocationFetchedArtifact, LinkedHashSet<String>>>()
    val uncapturedByUri = linkedMapOf<String, Pair<LinkedHashSet<String>, String>>()

    fun lookupArtifact(ref: RevocationArtifactReference, uri: String): RevocationFetchedArtifact? =
        ref.liveState?.fetchedArtifacts?.get(uri) ?: store?.get(uri)

    fun trackUri(ref: RevocationArtifactReference, rawUri: String?, role: RevocationUriRole) {
        val uri = rawUri?.trim()?.takeIf { it.isNotEmpty() } ?: return
        val artifact = lookupArtifact(ref, uri)
        if (artifact != null) {
            val existing = itemsByKey[uri]
            if (existing != null) {
                existing.second.add(ref.sourceLabel)
            } else {
                itemsByKey[uri] = artifact to linkedSetOf(ref.sourceLabel)
            }
            uncapturedByUri.remove(uri)
        } else if (ref.liveState != null || role != RevocationUriRole.STATUS_LIST) {
            val reason = when (role) {
                RevocationUriRole.STATUS_LIST -> {
                    if (ref.liveState?.result != null) {
                        "Cached locally before artifacts were recorded in this session. Click 'Bypass Cache' in Revocation / Status to capture live bytes."
                    } else {
                        "Live revocation check in progress or failed before an HTTP response was captured."
                    }
                }
                RevocationUriRole.AGGREGATION_MANIFEST -> {
                    if (ref.liveState?.aggregationResult == null) {
                        "Aggregation endpoint advertised; click 'Prefetch Aggregated Lists' in Revocation / Status to fetch the manifest and lists."
                    } else {
                        "Cached locally or failed before an HTTP response was captured during prefetch."
                    }
                }
                RevocationUriRole.PREFETCHED_CHILD -> {
                    "Cached locally or failed before an HTTP response was captured during prefetch."
                }
            }
            val existing = uncapturedByUri[uri]
            if (existing != null) {
                existing.first.add(ref.sourceLabel)
            } else {
                uncapturedByUri[uri] = linkedSetOf(ref.sourceLabel) to reason
            }
        }
    }

    for (ref in references) {
        trackUri(ref, ref.statusUri, RevocationUriRole.STATUS_LIST)
        val aggUri = ref.aggregationUri ?: ref.liveState?.result?.aggregationUri ?: ref.liveState?.issuerAggregationUri
        trackUri(ref, aggUri, RevocationUriRole.AGGREGATION_MANIFEST)
        val listUris = if (ref.prefetchedListUris.isNotEmpty()) {
            ref.prefetchedListUris
        } else {
            ref.liveState?.aggregationResult?.listUris.orEmpty()
        }
        for (childUri in listUris) {
            trackUri(ref, childUri, RevocationUriRole.PREFETCHED_CHILD)
        }
        ref.liveState?.fetchedArtifacts?.forEach { (uri, artifact) ->
            if (!itemsByKey.containsKey(uri)) {
                itemsByKey[uri] = artifact to linkedSetOf(ref.sourceLabel)
                uncapturedByUri.remove(uri)
            } else {
                itemsByKey[uri]?.second?.add(ref.sourceLabel)
            }
        }
        ref.embeddedCertificate?.let { cert ->
            val certKey = "embedded-cert:${cert.encoded.toByteArray().toHex()}"
            val existing = itemsByKey[certKey]
            if (existing != null) {
                existing.second.add(ref.sourceLabel)
            } else {
                val pemBytes = cert.toPem().encodeToByteArray()
                val synth = RevocationFetchedArtifact(
                    uri = ref.statusUri ?: "Embedded Credential Certificate",
                    statusCode = 200,
                    responseContentType = "application/x-pem-file",
                    bodyBytes = pemBytes,
                    totalByteCount = pemBytes.size,
                    fetchedAt = ref.liveState?.checkedAt ?: Clock.System.now(),
                    kind = RevocationArtifactKind.EMBEDDED_CERTIFICATE,
                    embeddedCert = cert,
                )
                itemsByKey[certKey] = synth to linkedSetOf(ref.sourceLabel)
            }
        }
    }

    return RevocationDisplayCollection(
        items = itemsByKey.values.map { (artifact, sources) ->
            RevocationDisplayItem(artifact = artifact, referencedBy = sources.toList())
        },
        uncapturedUris = uncapturedByUri.map { (uri, pair) ->
            RevocationMissingUriNotice(
                uri = uri,
                referencedBy = pair.first.toList(),
                reason = pair.second,
            )
        },
    )
}
